//go:build !windows

package main

import (
	"errors"
	"os/exec"
)

func hide(c *exec.Cmd) {}

func startSysmonInitialization() error { return errors.New("Sysmon 初始化只適用於 Windows。") }
