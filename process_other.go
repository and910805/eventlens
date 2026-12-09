//go:build !windows

package main

import (
	"context"
	"errors"
	"os/exec"
)

func hide(c *exec.Cmd) {}

func startSysmonInitialization() (sysmonOwnedProcess, error) {
	return nil, errors.New("Sysmon 初始化只適用於 Windows。")
}

func checkSysmon(context.Context) sysmonCheck {
	return sysmonCheck{ServiceState: "unsupported", ChannelState: "unknown"}
}
