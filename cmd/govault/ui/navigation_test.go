package ui

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestLockDoesNotAutoPromptTouchID(t *testing.T) {
	if DefaultUserPrefs().AutoPromptBiometric {
		t.Fatal("AutoPromptBiometric defaults to on")
	}
	svc := newMockVaultService(state.StatusUnlocked)
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{Secrets: noSecrets{}})
		model.UpdatePrefs(func(p UserPrefs) UserPrefs { p.AccountID = "acct"; return p })
		model.UpdatePrefs(func(p UserPrefs) UserPrefs {
			p.BiometricEnabled, p.AutoPromptBiometric = true, true
			return p
		})
		model.SetMainWindowVisible(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 700))
	app.BiometricAvailability = core.BiometricFingerprint
	app.BiometricAnswer = core.BiometricCancelled
	app.Post(model.RefreshBiometricAvailability)
	app.WaitUntil(2*time.Second, model.CanUseBiometric)

	app.Post(model.Lock)
	app.WaitFor("id:lock-screen", 2*time.Second)
	app.Settle()
	if n := len(app.AuthenticationReasons); n != 0 {
		t.Fatalf("locking prompted Touch ID %d times", n)
	}

	app.Post(func() { model.SetMainWindowVisible(false) })
	app.Post(func() { model.SetMainWindowVisible(true) })
	app.WaitUntil(2*time.Second, func() bool { return len(app.AuthenticationReasons) == 1 })
}

type noSecrets struct{}

func (noSecrets) Get(string) (string, bool, error) { return "", false, nil }
func (noSecrets) Set(string, string) error         { return nil }
func (noSecrets) Delete(string) error              { return nil }
