package service

import (
	"testing"
	"time"
)

func TestSummarizeCoreHealth(t *testing.T) {
	cores := []CoreStatus{
		{Name: "xray", State: CoreRunning},
		{Name: "l2tp", State: CoreIdle},
		{Name: "openvpn", State: CoreStopped},
		{Name: "awg", State: CoreError},
		{Name: "pptp", State: CoreNotInstalled},
	}
	got := summarizeCoreHealth(cores)
	if got.Running != 1 || got.Idle != 1 || got.Stopped != 1 || got.Errors != 1 || got.NotInstalled != 1 {
		t.Fatalf("unexpected summary: %+v", got)
	}
}

func TestServiceHealthStartedAtIsNotFuture(t *testing.T) {
	if serviceHealthStartedAt.After(time.Now()) {
		t.Fatal("service health start time is in the future")
	}
}
