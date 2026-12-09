package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

var (
	getSystemDirectory = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	shellExecute       = syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")
)

func startSysmonInitialization() error {
	buf := make([]uint16, 32768)
	n, _, _ := getSystemDirectory.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return errors.New("找不到 Windows 系統目錄。")
	}
	dir := syscall.UTF16ToString(buf[:n])
	if strings.ContainsAny(dir, "\"%&|<>^!\r\n") {
		return errors.New("Windows 系統目錄無法安全傳給終端機。")
	}
	binary := filepath.Join(dir, "Sysmon.exe")
	info, err := os.Stat(binary)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("找不到內建 Sysmon。請先在 Windows 功能啟用。")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for _, name := range []string{"Sysmon", "Sysmon64"} {
		cmd := exec.CommandContext(ctx, filepath.Join(dir, "sc.exe"), "query", name)
		hide(cmd)
		err := cmd.Run()
		if err == nil {
			return errors.New("已找到 Sysmon 服務，不會再初始化或覆蓋現有設定。")
		}
		var e *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &e) || e.ExitCode() != 1060 {
			return errors.New("無法確認 Sysmon 是否已安裝，未執行初始化。")
		}
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	program, _ := syscall.UTF16PtrFromString(filepath.Join(dir, "cmd.exe"))
	// /D disables Command Prompt AutoRun. No browser input becomes an argument.
	args, _ := syscall.UTF16PtrFromString("/d /k \"\"" + binary + "\" -i\"")
	work, _ := syscall.UTF16PtrFromString(dir)
	r, _, _ := shellExecute.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(program)), uintptr(unsafe.Pointer(args)), uintptr(unsafe.Pointer(work)), 1)
	if r <= 32 {
		return errors.New("未能開啟管理員終端機，可能已取消 Windows 確認。")
	}
	return nil
}
