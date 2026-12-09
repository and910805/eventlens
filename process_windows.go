package main

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

var (
	getSystemDirectory = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	shellExecuteEx     = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteExW")
	coInitialize       = syscall.NewLazyDLL("ole32.dll").NewProc("CoInitializeEx")
	coUninitialize     = syscall.NewLazyDLL("ole32.dll").NewProc("CoUninitialize")
	openSCManager      = syscall.NewLazyDLL("advapi32.dll").NewProc("OpenSCManagerW")
	openService        = syscall.NewLazyDLL("advapi32.dll").NewProc("OpenServiceW")
	queryServiceStatus = syscall.NewLazyDLL("advapi32.dll").NewProc("QueryServiceStatus")
	closeSCHandle      = syscall.NewLazyDLL("advapi32.dll").NewProc("CloseServiceHandle")
)

const sysmonOperationalChannel = "Microsoft-Windows-Sysmon/Operational"

func windowsSystemDirectory() (string, error) {
	buf := make([]uint16, 32768)
	n, _, _ := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return "", errors.New("找不到 Windows 系統目錄。")
	}
	dir := syscall.UTF16ToString(buf[:n])
	if !filepath.IsAbs(dir) {
		return "", errors.New("Windows 系統目錄不是絕對路徑。")
	}
	return dir, nil
}

func windowsSysmonService() string {
	const scmConnect, serviceQueryStatus, serviceRunning = 0x0001, 0x0004, 0x0004
	scm, _, _ := openSCManager.Call(0, 0, scmConnect)
	if scm == 0 {
		return "unknown"
	}
	defer closeSCHandle.Call(scm)
	state := "absent"
	for _, name := range []string{"Sysmon", "Sysmon64", "Sysmon64a"} {
		value, _ := syscall.UTF16PtrFromString(name)
		h, _, err := openService.Call(scm, uintptr(unsafe.Pointer(value)), serviceQueryStatus)
		if h == 0 {
			if !errors.Is(err, syscall.Errno(1060)) {
				state = "unknown"
			}
			continue
		}
		var status [7]uint32 // SERVICE_STATUS is seven DWORDs; dwCurrentState is index 1.
		ok, _, _ := queryServiceStatus.Call(h, uintptr(unsafe.Pointer(&status[0])))
		closeSCHandle.Call(h)
		if ok != 0 && status[1] == serviceRunning {
			return "running"
		}
		if ok != 0 {
			state = "stopped"
		} else if state == "absent" {
			state = "unknown"
		}
	}
	return state
}

func checkSysmon(ctx context.Context) sysmonCheck {
	c := sysmonCheck{ServiceState: windowsSysmonService(), ChannelState: "unknown"}
	dir, err := windowsSystemDirectory()
	if err != nil {
		return c
	}
	wevt := filepath.Join(dir, "wevtutil.exe")
	cmd := exec.CommandContext(ctx, wevt, "el")
	hide(cmd)
	var channels bounded
	cmd.Stdout = &channels
	if cmd.Run() != nil {
		return c
	}
	c.ChannelState = "absent"
	for _, name := range strings.Split(string(xmlBytes(channels.Bytes())), "\n") {
		if strings.EqualFold(strings.TrimSpace(name), sysmonOperationalChannel) {
			c.ChannelState = "registered"
			break
		}
	}
	if c.ChannelState != "registered" {
		return c
	}
	// Listing a name is distinct from being allowed to query its configuration.
	// No event contents or configuration details are returned to the browser.
	cmd = exec.CommandContext(ctx, wevt, "gl", sysmonOperationalChannel, "/f:xml")
	hide(cmd)
	var meta bounded
	cmd.Stdout = &meta
	if cmd.Run() == nil {
		var config struct {
			XMLName xml.Name `xml:"channel"`
			Name    string   `xml:"name,attr"`
			Enabled string   `xml:"enabled,attr"`
		}
		if xml.Unmarshal(xmlBytes(meta.Bytes()), &config) == nil && strings.EqualFold(config.Name, sysmonOperationalChannel) {
			if strings.EqualFold(strings.TrimSpace(config.Enabled), "false") {
				c.ChannelState = "disabled"
				return c
			}
		}
	}
	// Verify the same fixed Event ID 3 query that the collector needs. Go discards stdout.
	// Exit 0 means the log can be opened, even if no matching event exists.
	cmd = exec.CommandContext(ctx, wevt, "qe", sysmonOperationalChannel, "/c:1", "/f:xml", "/q:*[System[EventID=3]]")
	hide(cmd)
	if err := cmd.Run(); err == nil {
		c.ChannelState = "readable"
	} else {
		var status *exec.ExitError
		if errors.As(err, &status) && ctx.Err() == nil {
			switch status.ExitCode() {
			case 5:
				c.ChannelState = "permission"
			case 4201:
				c.ChannelState = "unopenable"
			case 15007:
				c.ChannelState = "absent"
			}
		}
	}
	return c
}

// Exact-layout Windows SHELLEXECUTEINFOW; the uintptr fields follow the native pointer size.
type shellExecuteInfo struct {
	Size, Mask                  uint32
	Window                      uintptr
	Verb, File, Parameters, Dir *uint16
	Show                        int32
	Instance                    uintptr
	IDList                      uintptr
	ClassName                   *uint16
	ClassKey                    uintptr
	HotKey                      uint32
	IconOrMonitor               uintptr
	Process                     syscall.Handle
}

type windowsSysmonProcess struct{ handle syscall.Handle }

func (p windowsSysmonProcess) wait() (uint32, error) {
	event, err := syscall.WaitForSingleObject(p.handle, syscall.INFINITE)
	if err != nil || event != syscall.WAIT_OBJECT_0 {
		return 0, errors.New("unable to wait for owned Sysmon process")
	}
	var code uint32
	if err := syscall.GetExitCodeProcess(p.handle, &code); err != nil {
		return 0, err
	}
	return code, nil
}

func (p windowsSysmonProcess) close() { _ = syscall.CloseHandle(p.handle) }

func startSysmonInitialization() (sysmonOwnedProcess, error) {
	dir, err := windowsSystemDirectory()
	if err != nil {
		return nil, err
	}
	// Existing service state is read-only; fail closed if the service might already exist.
	switch windowsSysmonService() {
	case "absent":
	case "running", "stopped":
		return nil, errSysmonExisting
	default:
		return nil, errors.New("無法確認 Sysmon 是否已安裝，未執行初始化。")
	}

	binary := filepath.Join(dir, "Sysmon.exe")
	info, err := os.Lstat(binary)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("找不到內建 Sysmon。請先在 Windows 功能啟用。")
	}

	verb, _ := syscall.UTF16PtrFromString("runas")
	program, err := syscall.UTF16PtrFromString(binary)
	if err != nil {
		return nil, errors.New("Windows 系統目錄無法安全使用。")
	}
	// Fixed operation only. No shell, no configuration arguments, no automatic EULA acceptance.
	args, _ := syscall.UTF16PtrFromString("-i")
	work, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return nil, errors.New("Windows 系統目錄無法安全使用。")
	}
	handle, err := shellLaunchProcess(verb, program, args, work, 1)
	if err != nil {
		return nil, err
	}
	return windowsSysmonProcess{handle: handle}, nil
}

func shellLaunchProcess(verb, program, args, work *uint16, show int32) (syscall.Handle, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// STA and disable OLE1 DDE, as recommended for ShellExecuteEx. Never disable UAC or zone checks.
	hr, _, _ := coInitialize.Call(0, 0x2|0x4)
	if int32(hr) < 0 {
		return 0, errors.New("Windows 無法準備初始化終端機。")
	}
	defer coUninitialize.Call()
	// Return a real handle and wait until process creation has completed. Omitting NO_CONSOLE
	// lets Windows create the installer's own console instead of inheriting any user's shell.
	job := shellExecuteInfo{Mask: 0x00000040 | 0x00000100 | 0x00000400, Verb: verb, File: program, Parameters: args, Dir: work, Show: show}
	job.Size = uint32(unsafe.Sizeof(job))
	ok, _, err := shellExecuteEx.Call(uintptr(unsafe.Pointer(&job)))
	if ok == 0 {
		if job.Process != 0 {
			_ = syscall.CloseHandle(job.Process)
		}
		if errors.Is(err, syscall.Errno(1223)) {
			return 0, errSysmonCanceled
		}
		return 0, errors.New("無法開啟 Sysmon 的管理員初始化終端機。")
	}
	if job.Process == 0 {
		return 0, errSysmonUntracked
	}
	return job.Process, nil
}
