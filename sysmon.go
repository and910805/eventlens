package main

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	errSysmonCanceled  = errors.New("Windows 已取消管理員確認。未執行初始化。")
	errSysmonExisting  = errors.New("已有 Sysmon 服務；不會重裝或覆蓋設定。")
	errSysmonUntracked = errors.New("Windows 未回傳可追蹤的初始化程序，不能確認結果。請先查看 Windows 終端機，不要再開一次。")
)

type sysmonCheck struct {
	ServiceState string `json:"serviceState"`
	ChannelState string `json:"channelState"`
}

func (c sysmonCheck) ready() bool {
	return c.ServiceState == "running" && c.ChannelState == "readable"
}

func (c sysmonCheck) describe() string {
	if c.ServiceState == "unsupported" {
		return "Sysmon 初始化只適用於 Windows。"
	}
	service := map[string]string{
		"running": "Sysmon 服務正在執行", "stopped": "Sysmon 服務已存在，但未執行",
		"absent": "未找到 Sysmon 服務",
	}[c.ServiceState]
	if service == "" {
		service = "無法確認 Sysmon 服務狀態"
	}
	channel := map[string]string{
		"readable":   "Operational 通道可讀取",
		"registered": "Operational 通道已註冊，但尚無法確認可讀",
		"permission": "Operational 通道已註冊，但目前帳號無讀取權限",
		"unopenable": "Operational 通道已註冊，但 Windows 目前無法開啟該日誌（4201）",
		"disabled":   "Operational 通道目前未啟用",
		"absent":     "找不到 Operational 通道",
	}[c.ChannelState]
	if channel == "" {
		channel = "無法確認 Operational 通道"
	}
	return service + "；" + channel + "。"
}

type sysmonStatus struct {
	ID      uint64 `json:"id"`
	State   string `json:"state"`
	Active  bool   `json:"active"`
	Message string `json:"message"`
}

type sysmonOwnedProcess interface {
	wait() (uint32, error)
	close()
}

type sysmonSetup struct {
	mu                sync.Mutex
	status            sysmonStatus
	launch            func() (sysmonOwnedProcess, error)
	inspect           func(context.Context) sysmonCheck
	warnAt, verifyFor time.Duration
}

func newSysmonSetup() *sysmonSetup {
	return &sysmonSetup{
		status: sysmonStatus{State: "idle"}, launch: startSysmonInitialization,
		inspect: checkSysmon, warnAt: 2 * time.Minute, verifyFor: 10 * time.Second,
	}
}

func (s *sysmonSetup) snapshot() sysmonStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *sysmonSetup) start() (sysmonStatus, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.Active {
		return s.status, false
	}
	s.status = sysmonStatus{
		ID: s.status.ID + 1, State: "starting", Active: true,
		Message: "請處理 Windows 的管理員和授權提示。初始化結束時，它自己的終端機會關閉。",
	}
	go s.run(s.status.ID)
	return s.status, true
}

func (s *sysmonSetup) transition(id uint64, state, message string, active bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.ID == id && s.status.Active {
		s.status = sysmonStatus{ID: id, State: state, Active: active, Message: message}
	}
}

func (s *sysmonSetup) run(id uint64) {
	timer := time.AfterFunc(s.warnAt, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		// Never kill the installer or close user windows if consent or initialization takes longer.
		if s.status.ID == id && s.status.Active && (s.status.State == "starting" || s.status.State == "running") {
			s.status.State = "waiting"
			s.status.Message = "等待超過 2 分鐘，尚未確認完成。若 Windows 還在等同意，請處理原本的提示；EventLens 不會關掉正在執行的程序或再開一次。"
		}
	})
	defer timer.Stop()

	p, err := s.launch()
	if err != nil {
		switch {
		case errors.Is(err, errSysmonCanceled):
			s.transition(id, "canceled", errSysmonCanceled.Error(), false)
		case errors.Is(err, errSysmonExisting):
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			check := s.inspect(ctx)
			cancel()
			s.transition(id, "existing", "沒有執行初始化或變更設定。"+check.describe(), false)
		case errors.Is(err, errSysmonUntracked):
			s.transition(id, "uncertain", errSysmonUntracked.Error(), true)
		default:
			s.transition(id, "failed", err.Error(), false)
		}
		return
	}
	defer p.close()
	// Keep an already displayed wait warning rather than overwriting it after UAC returns.
	s.mu.Lock()
	if s.status.ID == id && s.status.State == "starting" {
		s.status.State = "running"
		s.status.Message = "Sysmon 初始化中；只會等待這次開啟的終端機。"
	}
	s.mu.Unlock()

	code, err := p.wait()
	if err != nil {
		s.transition(id, "uncertain", "無法確認初始化程序是否結束。不會強制關閉終端機或重複啟動，請先檢查原本的 Windows 終端機。", true)
		return
	}
	if code == 0xC000013A || code == 1223 {
		s.transition(id, "canceled", "這次初始化已取消。終端機已結束。", false)
		return
	}
	if code != 0 {
		s.transition(id, "failed", fmt.Sprintf("初始化沒有成功（結束代碼 %d）。終端機已結束；若剛取消授權，請確認後再試。", code), false)
		return
	}

	s.transition(id, "verifying", "初始化程序已結束，正在核對 Sysmon 服務及 Operational 通道。", true)
	ctx, cancel := context.WithTimeout(context.Background(), s.verifyFor)
	defer cancel()
	var check sysmonCheck
	for {
		check = s.inspect(ctx)
		if check.ready() {
			s.transition(id, "success", "好了！"+check.describe()+"可回到 EventLens 重跑分析；是否有事件取決於 Sysmon 設定及之後的活動。", false)
			return
		}
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(400 * time.Millisecond):
		}
		if ctx.Err() != nil {
			break
		}
	}
	s.transition(id, "unverified", "初始化程序已正常結束，但尚不能確認可以採集。"+check.describe(), false)
}
