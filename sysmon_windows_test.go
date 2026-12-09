//go:build windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

const consoleFixtureFlag = "-test.run=^TestSysmonOwnedConsoleFixtureChild$"

func TestSysmonOwnedConsoleFixtureChild(t *testing.T) {
	for _, arg := range os.Args[1:] {
		if arg == consoleFixtureFlag {
			os.Exit(37)
		}
	}
}

func TestSysmonNativeOwnedHandleReadsRealExitCode(t *testing.T) {
	// Open only this test binary, hidden and without elevation. Never launch Sysmon in tests.
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := syscall.UTF16PtrFromString(binary)
	if err != nil {
		t.Fatal(err)
	}
	verb, _ := syscall.UTF16PtrFromString("open")
	args, _ := syscall.UTF16PtrFromString(consoleFixtureFlag)
	dir, err := syscall.UTF16PtrFromString(filepath.Dir(binary))
	if err != nil {
		t.Fatal(err)
	}
	h, err := shellLaunchProcess(verb, program, args, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := windowsSysmonProcess{handle: h}
	defer p.close()
	code, err := p.wait()
	if err != nil || code != 37 {
		t.Fatalf("got exit code %d, %v", code, err)
	}
}
