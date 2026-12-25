package state

import (
	"context"
	"errors"
	"testing"
)

func TestServiceRestartUnlockRoundTripAndDisable(t *testing.T) {
	env := newVaultTestEnv(t)
	svc := loggedInTestService(t, env)
	id := svc.Account().ID
	keyName := restartUnlockPrefix + id

	if err := svc.SetAccountRestartUnlock(id, svc.AuthAttempt(), true); err != nil {
		t.Fatalf("enable restart unlock: %v", err)
	}
	if raw, ok, err := svc.cfg.Secrets.Get(keyName); err != nil || !ok || raw == "" {
		t.Fatalf("saved restart key = %q, %v, %v", raw, ok, err)
	}
	svc.Lock()
	if svc.Status() != StatusLocked {
		t.Fatalf("status after lock = %v", svc.Status())
	}
	if err := svc.UnlockWithRestartKey(context.Background()); err != nil {
		t.Fatalf("restart unlock: %v", err)
	}
	if got, err := svc.GetCipher("c-1"); err != nil || got.Name != "GitHub" {
		t.Fatalf("unlocked cipher = %+v, %v", got, err)
	}
	if err := svc.SetAccountRestartUnlock(id, svc.AuthAttempt(), false); err != nil {
		t.Fatalf("disable restart unlock: %v", err)
	}
	if _, ok, _ := svc.cfg.Secrets.Get(keyName); ok {
		t.Fatal("disable kept restart key")
	}
	svc.Lock()
	if err := svc.UnlockWithRestartKey(context.Background()); !errors.Is(err, ErrRestartUnlockUnavailable) {
		t.Fatalf("unlock after disable = %v, want unavailable", err)
	}
}

func TestServiceRestartUnlockStaleKeyAndLogoutCleanup(t *testing.T) {
	env := newVaultTestEnv(t)
	svc := loggedInTestService(t, env)
	id := svc.Account().ID
	keyName := restartUnlockPrefix + id
	if err := svc.SetAccountRestartUnlock(id, svc.AuthAttempt(), true); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	svc.mu.Lock()
	changed := *svc.snapshot
	changed.ProtectedKey += "x"
	svc.snapshot = &changed
	svc.mu.Unlock()
	if err := svc.UnlockWithRestartKey(context.Background()); !errors.Is(err, ErrRestartUnlockUnavailable) {
		t.Fatalf("stale restart unlock = %v, want unavailable", err)
	}
	if _, ok, _ := svc.cfg.Secrets.Get(keyName); ok {
		t.Fatal("stale restart key was not removed")
	}

	// Restore the valid snapshot, enable again, and check logout removes the key.
	svc.Lock()
	svc.mu.Lock()
	svc.snapshot = nil
	svc.mu.Unlock()
	if err := svc.UnlockWithPassword(context.Background(), env.password); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetAccountRestartUnlock(id, svc.AuthAttempt(), true); err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(context.Background(), svc.cfg.Secrets); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.cfg.Secrets.Get(keyName); ok {
		t.Fatal("logout kept restart key")
	}
}
