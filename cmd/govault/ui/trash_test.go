package ui

import (
	"errors"
	"testing"
	"time"

	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSoftDeleteActiveIgnoresRepeatedRequests(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.softDeleteGate = make(chan struct{})
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-trash", 2*time.Second)

	for range 3 {
		app.Press("id:detail-trash")
	}
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		return svc.softDeleteCalls == 1
	})
	if !m.TrashBusy.Get() || !app.Find("id:detail-trash").Props.Busy {
		t.Fatalf("trash action not busy while deleting: model=%v button busy=%v", m.TrashBusy.Get(), app.Find("id:detail-trash").Props.Busy)
	}
	app.Post(func() {
		m.SoftDeleteActive()
		m.SoftDeleteActive()
	})
	app.Settle()
	svc.mu.RLock()
	calls := svc.softDeleteCalls
	svc.mu.RUnlock()
	if calls != 1 {
		t.Fatalf("SoftDeleteCipher called %d times, want 1", calls)
	}

	// Selecting another item while the request is pending must survive the
	// callback and still receive only one notification for the deletion.
	app.Post(func() { m.SelectCipher(root, "c-note") })
	app.WaitUntil(2*time.Second, func() bool { return m.SelectedID.Get() == "c-note" && m.ActiveCipher.Get() != nil })
	close(svc.softDeleteGate)
	app.WaitUntil(2*time.Second, func() bool {
		if m.TrashBusy.Get() {
			return false
		}
		c, err := svc.GetCipher("c-github")
		return err == nil && c.DeletedDate != nil
	})
	if m.SelectedID.Get() != "c-note" || m.ActiveCipher.Get() == nil || m.ActiveCipher.Get().ID != "c-note" {
		t.Fatalf("pending delete cleared the new selection: selected=%q active=%v", m.SelectedID.Get(), m.ActiveCipher.Get())
	}
	title := locales.MovedToTrash(m.Scope)
	if got := len(app.Query("text:" + title)); got != 1 {
		t.Fatalf("move-to-trash toasts = %d, want 1", got)
	}

	app.Press("id:detail-trash")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		return svc.softDeleteCalls == 2 && svc.ciphers["c-note"].DeletedDate != nil
	})
	if m.TrashBusy.Get() {
		t.Fatal("trash action stayed busy after success")
	}
}

func TestSoftDeleteActiveFailureClearsBusy(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.softDeleteErr = errors.New("network down")
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-trash", 2*time.Second)

	app.Press("id:detail-trash")
	app.WaitUntil(2*time.Second, func() bool { return !m.TrashBusy.Get() })
	svc.mu.RLock()
	calls, err := svc.softDeleteCalls, svc.softDeleteErr
	svc.mu.RUnlock()
	if calls != 1 || err == nil {
		t.Fatalf("calls=%d err=%v, want one failed call", calls, err)
	}
	if m.SelectedID.Get() != "c-github" || m.ActiveCipher.Get() == nil {
		t.Fatalf("failed delete lost selection: selected=%q", m.SelectedID.Get())
	}
	if app.Find("id:detail-trash").Props.Busy {
		t.Fatal("trash button stayed busy after failure")
	}
	failure := locales.MoveToTrashFailed(m.Scope)
	if got := len(app.Query("text:" + failure)); got != 1 {
		t.Fatalf("move-to-trash failure toasts = %d, want 1", got)
	}

	svc.mu.Lock()
	svc.softDeleteErr = nil
	svc.mu.Unlock()
	app.Press("id:detail-trash")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("c-github")
		return err == nil && c.DeletedDate != nil && !m.TrashBusy.Get() && m.SelectedID.Get() == ""
	})
}
