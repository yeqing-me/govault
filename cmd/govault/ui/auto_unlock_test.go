package ui

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestAutoUnlockOnRestartSetting(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{Secrets: noSecrets{}, PrefsKey: "govault.auto-unlock-setting-test"})
	app.Post(func() {
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct-1"; return p })
		m.Route.Set(RouteSettings)
	})
	app.WaitFor("id:settings-auto-unlock-on-restart", 2*time.Second)

	app.Press("id:settings-auto-unlock-on-restart")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.Lock()
		defer svc.mu.Unlock()
		return m.Prefs.Get().AutoUnlockOnRestart && svc.restartUnlock
	})

	app.Post(m.Lock)
	app.WaitFor("id:lock-screen", 2*time.Second)
	app.Settle()
	if svc.Status() != state.StatusLocked {
		t.Fatal("manual lock unlocked the vault")
	}

	app.Post(func() { m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AutoUnlockOnRestart = true; return p }) })
	app.Post(func() {
		m.LockState.Set(state.StatusUnlocked)
		svc.mu.Lock()
		svc.status = state.StatusUnlocked
		svc.mu.Unlock()
	})
	app.Post(func() { m.Route.Set(RouteSettings) })
	app.WaitFor("id:settings-auto-unlock-on-restart", 2*time.Second)
	app.Press("id:settings-auto-unlock-on-restart")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.Lock()
		defer svc.mu.Unlock()
		return !m.Prefs.Get().AutoUnlockOnRestart && !svc.restartUnlock
	})

	// A failed save leaves the preference off.
	app.Post(func() {
		svc.mu.Lock()
		svc.restartUnlockErr = errors.New("credential store unavailable")
		svc.mu.Unlock()
	})
	app.Press("id:settings-auto-unlock-on-restart")
	app.WaitFor("text:Save failed", 2*time.Second)
	if m.Prefs.Get().AutoUnlockOnRestart || svc.restartUnlock {
		t.Fatal("failed save changed restart unlock preference")
	}
}

func TestAutoUnlockOnRestartDoesNotShowPasswordPage(t *testing.T) {
	svc := newMockVaultService(state.StatusLocked)
	svc.restartUnlock = true
	started, gate := make(chan struct{}, 1), make(chan struct{})
	svc.restartUnlockStarted, svc.restartUnlockGate = started, gate
	var closeGate sync.Once
	release := func() { closeGate.Do(func() { close(gate) }) }
	t.Cleanup(release)
	const key = "govault.auto-unlock-no-flash-test"
	prefs := `{"version":1,"value":{"accountId":"acct-1","autoUnlockOnRestart":true}}`
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{PrefsKey: key, Secrets: noSecrets{}})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 760), nsgotest.Storage(map[string]string{key: prefs}))
	app.WaitUntil(2*time.Second, func() bool {
		select {
		case <-started:
			return true
		default:
			return false
		}
	})
	if app.Exists("id:lock-screen") || app.Exists("id:lock-password") {
		t.Fatal("password page shown while restart unlock is pending")
	}
	app.Find("id:startup-unlocking")
	release()
	app.WaitUntil(2*time.Second, func() bool {
		return m.LockState.Get() == state.StatusUnlocked && svc.Status() == state.StatusUnlocked
	})
	app.WaitFor("id:vault-shell", 2*time.Second)
	if app.Exists("id:startup-unlocking") {
		t.Fatal("startup placeholder remained after unlock")
	}
}

func TestAutoUnlockOnRestartAtStartup(t *testing.T) {
	for _, keyExists := range []bool{true, false} {
		name := "key missing"
		if keyExists {
			name = "key saved"
		}
		t.Run(name, func(t *testing.T) {
			svc := newMockVaultService(state.StatusLocked)
			svc.restartUnlock = keyExists
			const key = "govault.auto-unlock-startup-test"
			prefs := `{"version":1,"value":{"accountId":"acct-1","autoUnlockOnRestart":true}}`
			var m *AppModel
			app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
				m = NewAppModel(cx, svc, PlatformHooks{PrefsKey: key, Secrets: noSecrets{}})
				m.MainWinVisible.Set(true)
				return MainWindowView(cx, m)
			}, nsgotest.Size(1100, 760), nsgotest.Storage(map[string]string{key: prefs}))
			if keyExists {
				app.WaitUntil(2*time.Second, func() bool {
					return m.LockState.Get() == state.StatusUnlocked && svc.Status() == state.StatusUnlocked
				})
				app.Post(m.Lock)
				app.WaitFor("id:lock-screen", 2*time.Second)
				app.Settle()
				if svc.Status() != state.StatusLocked || m.LockState.Get() != state.StatusLocked {
					t.Fatal("manual lock unlocked the vault again")
				}
			} else {
				app.WaitFor("id:lock-screen", 2*time.Second)
				app.Settle()
				if svc.Status() != state.StatusLocked || m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() {
					t.Fatal("missing restart key did not fall back to the lock screen")
				}
			}
		})
	}
}
