package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeSysmonOwnedProcess struct {
	done   <-chan struct{}
	closed chan struct{}
	code   uint32
	err    error
}

func (p fakeSysmonOwnedProcess) wait() (uint32, error) {
	<-p.done
	return p.code, p.err
}

func (p fakeSysmonOwnedProcess) close() { close(p.closed) }

func awaitSysmonState(t *testing.T, s *sysmonSetup, expected string) sysmonStatus {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := s.snapshot(); got.State == expected {
			return got
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("want %s, got %+v", expected, s.snapshot())
	return sysmonStatus{}
}

func TestSysmonOwnsWaitAndVerifiesBeforeSuccess(t *testing.T) {
	unblock, processClosed, verification := make(chan struct{}), make(chan struct{}), make(chan struct{})
	started := make(chan struct{})
	s := newSysmonSetup()
	s.launch = func() (sysmonOwnedProcess, error) {
		close(started)
		return fakeSysmonOwnedProcess{done: unblock, closed: processClosed}, nil
	}
	s.inspect = func(context.Context) sysmonCheck {
		<-verification
		return sysmonCheck{"running", "readable"}
	}
	first, accepted := s.start()
	<-started
	if !accepted || first.ID == 0 {
		t.Fatal("request not accepted")
	}
	awaitSysmonState(t, s, "running")
	if current, second := s.start(); second || current.ID != first.ID {
		t.Fatal("re-entry accepted during initialization")
	}
	close(unblock)
	waiting := awaitSysmonState(t, s, "verifying")
	if !waiting.Active || strings.Contains(waiting.Message, "好了！") {
		t.Fatal("success signaled before verification")
	}
	close(verification)
	final := awaitSysmonState(t, s, "success")
	if final.Active || !strings.Contains(final.Message, "好了！") {
		t.Fatal("success did not release setup lock")
	}
	select {
	case <-processClosed:
	case <-time.After(time.Second):
		t.Fatal("owned process handle was not released")
	}
}

func TestSysmonTimeoutDoesNotCancelOrReenter(t *testing.T) {
	unblock, processClosed := make(chan struct{}), make(chan struct{})
	s := newSysmonSetup()
	s.warnAt = time.Millisecond
	s.launch = func() (sysmonOwnedProcess, error) {
		return fakeSysmonOwnedProcess{done: unblock, closed: processClosed, code: 1223}, nil
	}
	s.inspect = func(context.Context) sysmonCheck {
		t.Error("verification called on cancellation")
		return sysmonCheck{}
	}
	s.start()
	if warning := awaitSysmonState(t, s, "waiting"); !warning.Active {
		t.Fatalf("timeout made another launch possible: %+v", warning)
	}
	if _, accepted := s.start(); accepted {
		t.Fatal("second launch was accepted while first waiting")
	}
	select {
	case <-processClosed:
		t.Fatal("owned handle released before installer completed")
	default:
	}
	close(unblock)
	if stopped := awaitSysmonState(t, s, "canceled"); stopped.Active {
		t.Fatal("completed cancellation stayed active")
	}
}

func TestSysmonFailureAndExistingAreNotSuccess(t *testing.T) {
	table := []struct {
		name       string
		launchErr  error
		waitErr    error
		code       uint32
		want       string
		wantActive bool
	}{
		{name: "user declined UAC", launchErr: errSysmonCanceled, want: "canceled"},
		{name: "already installed", launchErr: errSysmonExisting, want: "existing"},
		{name: "nonzero exit", code: 31, want: "failed"},
		{name: "wait error", waitErr: errors.New("failed wait"), want: "uncertain", wantActive: true},
		{name: "untracked launch", launchErr: errSysmonUntracked, want: "uncertain", wantActive: true},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			close(done)
			s := newSysmonSetup()
			s.launch = func() (sysmonOwnedProcess, error) {
				if tc.launchErr != nil {
					return nil, tc.launchErr
				}
				return fakeSysmonOwnedProcess{done: done, closed: make(chan struct{}), code: tc.code, err: tc.waitErr}, nil
			}
			s.inspect = func(context.Context) sysmonCheck {
				if tc.want != "existing" {
					t.Error("probe ran on failed process")
				}
				return sysmonCheck{"running", "registered"}
			}
			s.start()
			job := awaitSysmonState(t, s, tc.want)
			if job.Active != tc.wantActive || strings.Contains(job.Message, "好了！") {
				t.Fatalf("incorrect status %+v", job)
			}
		})
	}
}

func TestSysmonNormalExitWithMissingChannelStaysUnverified(t *testing.T) {
	done := make(chan struct{})
	close(done)
	s := newSysmonSetup()
	s.verifyFor = 2 * time.Millisecond
	s.launch = func() (sysmonOwnedProcess, error) {
		return fakeSysmonOwnedProcess{done: done, closed: make(chan struct{})}, nil
	}
	s.inspect = func(context.Context) sysmonCheck { return sysmonCheck{"running", "unopenable"} }
	s.start()
	got := awaitSysmonState(t, s, "unverified")
	if got.Active || !strings.Contains(got.Message, "服務正在執行") || !strings.Contains(got.Message, "4201") || strings.Contains(got.Message, "好了！") {
		t.Fatalf("status hid the distinction between service and channel: %+v", got)
	}
}
