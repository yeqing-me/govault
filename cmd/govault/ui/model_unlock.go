package ui

import (
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"runtime"
	"sync"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

type RepromptModal struct {
	Open    bool
	Action  RepromptAction
	OnAllow func()
}

type IdleTimer struct {
	mu    sync.Mutex
	timer *time.Timer
}

func (it *IdleTimer) Reset(d time.Duration, fn func()) {
	it.mu.Lock()
	defer it.mu.Unlock()
	if it.timer != nil {
		it.timer.Stop()
		it.timer = nil
	}
	if d <= 0 {
		return
	}
	it.timer = time.AfterFunc(d, fn)
}

func (it *IdleTimer) Stop() {
	it.mu.Lock()
	defer it.mu.Unlock()
	if it.timer != nil {
		it.timer.Stop()
		it.timer = nil
	}
}

func (m *AppModel) ResetIdleTimer() {
	if m.LockState.Get() != state.StatusUnlocked {
		m.idleTimer.Stop()
		return
	}
	mins := m.Prefs.Get().AutoLockMinutes
	if mins <= 0 {
		m.idleTimer.Stop()
		return
	}
	m.idleTimer.Reset(time.Duration(mins)*time.Minute, func() {
		m.Scope.Post(func() {
			if m.LockState.Get() == state.StatusUnlocked {
				m.Lock()
				m.ShowToast(ui.ToastInfo, locales.VaultLocked(m.Scope), locales.VaultLockedInactivity(m.Scope))
			}
		})
	})
}

func (m *AppModel) CanUseBiometric() bool {
	k := m.BiometricKind.Get()
	return k == core.BiometricFingerprint || k == core.BiometricFace || k == core.BiometricWindowsHello
}

func (m *AppModel) BiometricLabel() string {
	if runtime.GOOS == "windows" || m.BiometricKind.Get() == core.BiometricWindowsHello {
		return "Windows Hello"
	}
	switch m.BiometricKind.Get() {
	case core.BiometricFace:
		return "Face ID"
	case core.BiometricFingerprint:
		return "Touch ID"
	default:
		return locales.BiometricGeneric(m.Scope)
	}
}

func (m *AppModel) RefreshBiometricAvailability() {
	m.Scope.BiometricAvailability(func(kind core.BiometricKind) {
		m.BiometricKind.Set(kind)
	})
}

// RefreshBiometricProtection updates whether macOS itself enforces Touch ID
// for the saved biometric key.
func (m *AppModel) RefreshBiometricProtection() {
	check := m.Hooks.BiometricHardwareBound
	accountID := m.Prefs.Get().AccountID
	if check == nil || accountID == "" || !m.Prefs.Get().BiometricEnabled {
		m.BiometricHardware.Set(false)
		return
	}
	attempt := m.Core.AuthAttempt()
	go func() {
		bound := check(accountID)
		m.Scope.Post(func() {
			if m.Core.AuthAttempt() == attempt && accountID == m.Prefs.Get().AccountID && m.Prefs.Get().BiometricEnabled {
				m.BiometricHardware.Set(bound)
			}
		})
	}()
}

func (m *AppModel) finishUnlock() {
	m.LockPassword.Set("")
	m.LockAutoFired = false
	m.LockState.Set(state.StatusUnlocked)
	m.RefreshVaultData()
	if prompt := m.sshApproval.Get(); prompt != nil && prompt.request.Locked {
		m.syncSSHAgent()
		prefs := m.Prefs.Get()
		m.finishSSHApproval(prefs.SSHAgentEnabled && prefs.SSHAgentFollowVault && m.Core.Status() == state.StatusUnlocked)
	}
	m.storeRestartUnlockKey()
	m.ResetIdleTimer()
	m.ReleaseSecureInput()
	m.SyncNow(true)
}

// tryRestartUnlock unlocks the account once at startup when the user chose
// to skip the password after restarting GoVault.
func (m *AppModel) tryRestartUnlock() {
	if m.restartUnlockTried || m.Hooks.Secrets == nil {
		if m.restartUnlocking != nil {
			m.restartUnlocking.Set(false)
		}
		return
	}
	m.restartUnlockTried = true
	if m.LockState.Get() != state.StatusLocked || m.Core.Status() != state.StatusLocked ||
		!m.Prefs.Get().AutoUnlockOnRestart || m.ReSignIn.Get() {
		m.restartUnlocking.Set(false)
		return
	}
	m.restartUnlocking.Set(true)
	m.ReleaseSecureInput()
	m.LockBusy.Set(true)
	m.LockError.Set("")
	gen, accountID := m.LockGeneration(), m.Prefs.Get().AccountID
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	go func() {
		err := m.Core.UnlockWithRestartKey(ctx)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() || accountID != m.Prefs.Get().AccountID {
				m.restartUnlocking.Set(false)
				return
			}
			m.LockBusy.Set(false)
			if err != nil {
				m.restartUnlocking.Set(false)
				return
			}
			m.finishUnlock()
			m.restartUnlocking.Set(false)
		})
	}()
}

func (m *AppModel) SetAutoUnlockOnRestart(on bool) {
	if m.LockState.Get() != state.StatusUnlocked || m.Hooks.Secrets == nil {
		return
	}
	id, attempt := m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	if id == "" {
		return
	}
	current := func() bool { return id == m.Prefs.Get().AccountID && attempt == m.Core.AuthAttempt() }
	go func() {
		err := m.Core.SetAccountRestartUnlock(id, attempt, on)
		m.Scope.Post(func() {
			if err == nil {
				m.UpdatePrefs(func(p UserPrefs) UserPrefs {
					if p.AccountID == id {
						p.AutoUnlockOnRestart = on
					} else if account, ok := p.OtherAccounts[id]; ok {
						p.OtherAccounts = maps.Clone(p.OtherAccounts)
						account.AutoUnlockOnRestart = on
						p.OtherAccounts[id] = account
					}
					return p
				})
			}
			if !current() {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.SaveFailed(m.Scope), m.errorText(err))
			}
		})
	}()
}

func (m *AppModel) storeRestartUnlockKey() {
	if !m.Prefs.Get().AutoUnlockOnRestart || m.Hooks.Secrets == nil {
		return
	}
	id := m.Prefs.Get().AccountID
	if id == "" {
		return
	}
	attempt := m.Core.AuthAttempt()
	go func() { _ = m.Core.SetAccountRestartUnlock(id, attempt, true) }()
}

func (m *AppModel) unlockFailed(msg string) {
	m.LockBusy.Set(false)
	if msg != "" && m.localUnlock != nil {
		m.switchLockCredential(true)
	}
	m.LockError.Set(msg)
	m.LockPasswordRef.Focus()
}

func (m *AppModel) biometricUnlockReady() bool {
	p := m.Prefs.Get()
	return m.CanUseBiometric() && p.BiometricEnabled && (p.PersistentHello && m.Hooks.UnlockHello != nil || m.Hooks.SessionKeyAvailable == nil || m.Hooks.SessionKeyAvailable(p.AccountID))
}

type biometricPrompt struct {
	window *core.Window
	cancel func()
}

func (m *AppModel) authenticate(cx *core.Scope, reason string, done func(core.BiometricResult)) {
	if m.pendingBiometric != nil || cx.Disposed() {
		return
	}
	prompt := &biometricPrompt{window: cx.CurrentWindow()}
	gen, id, attempt := m.LockGeneration(), m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	finish := func(result core.BiometricResult) {
		if m.pendingBiometric != prompt {
			return
		}
		m.pendingBiometric = nil
		if gen != m.LockGeneration() {
			return
		}
		if cx.Disposed() || id != m.Prefs.Get().AccountID || attempt != m.Core.AuthAttempt() {
			result = core.BiometricCancelled
		}
		done(result)
	}
	prompt.cancel = func() { finish(core.BiometricCancelled) }
	m.pendingBiometric = prompt
	cx.AuthenticateBiometric(reason, finish)
}

func (m *AppModel) UnlockWithBiometric(cx *core.Scope) {
	if m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || cx.Disposed() || m.pendingBiometric != nil || !m.biometricUnlockReady() || m.Hooks.Secrets == nil {
		return
	}
	accountID := m.Prefs.Get().AccountID
	if accountID == "" {
		return
	}
	m.ReleaseSecureInput()
	m.LockBusy.Set(true)
	m.LockError.Set("")

	secrets := m.Hooks.Secrets
	gen := m.LockGeneration()
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	var native *biometricPrompt
	postCurrent := func(fn func()) {
		m.Scope.Post(func() {
			if native != nil {
				if m.pendingBiometric != native {
					return
				}
				m.pendingBiometric = nil
			}
			if fn != nil && gen == m.LockGeneration() && accountID == m.Prefs.Get().AccountID {
				fn()
			}
		})
	}
	persistent := m.Prefs.Get().PersistentHello && m.Hooks.UnlockHello != nil
	reason := locales.BiometricUnlockReason(m.Scope)
	readKey := func() {
		go func() {
			var raw []byte
			if persistent {
				var err error
				raw, err = m.Hooks.UnlockHello(accountID, reason)
				if err != nil {
					postCurrent(func() {
						msg := locales.WindowsHelloRecovery(m.Scope)
						if errors.Is(err, ErrBiometricCancelled) {
							msg = ""
						}
						m.unlockFailed(msg)
					})
					return
				}
			} else if session, ok := secrets.(store.SessionUserKeys); ok {
				raw = session.CopyUserKey(accountID)
				if raw == nil {
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyUnavailable(m.Scope)) })
					return
				}
			} else {
				encoded, ok, err := secrets.Get("userkey:" + accountID)
				if errors.Is(err, ErrBiometricCancelled) {
					postCurrent(func() { m.unlockFailed("") })
					return
				}
				if err != nil || !ok || encoded == "" {
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyUnavailable(m.Scope)) })
					return
				}
				raw, err = base64.StdEncoding.DecodeString(encoded)
				if err != nil {
					crypto.ZeroBytes(raw)
					postCurrent(func() { m.unlockFailed(locales.BiometricKeyCorrupt(m.Scope)) })
					return
				}
			}
			key, err := crypto.SymmetricKeyFromBytes(raw)
			crypto.ZeroBytes(raw)
			if err != nil {
				postCurrent(func() { m.unlockFailed(locales.BiometricKeyInvalid(m.Scope)) })
				return
			}
			defer key.Zero()
			if persistent && gen != m.LockGeneration() {
				postCurrent(nil)
				return
			}
			err = m.Core.UnlockWithUserKey(ctx, key)
			postCurrent(func() {
				if err != nil {
					m.unlockFailed(m.errorText(err))
					return
				}
				m.LockBusy.Set(false)
				m.finishUnlock()
			})
		}()
	}

	if persistent {
		native = &biometricPrompt{window: cx.CurrentWindow()}
		native.cancel = func() {
			if m.pendingBiometric != native {
				return
			}
			m.pendingBiometric = nil
			if gen == m.LockGeneration() && accountID == m.Prefs.Get().AccountID {
				m.RevokePending()
				m.Core.RevokeAuthAttempts()
				m.LockBusy.Set(false)
			}
		}
		m.pendingBiometric = native
		readKey()
		return
	}
	if m.Hooks.BiometricHardwareBound != nil && m.Hooks.BiometricHardwareBound(accountID) {
		readKey()
		return
	}
	m.authenticate(cx, locales.BiometricUnlockReason(m.Scope), func(res core.BiometricResult) {
		if res != core.BiometricSuccess {
			msg := ""
			if res != core.BiometricCancelled {
				msg = locales.BiometricFailed(m.Scope)
			}
			m.unlockFailed(msg)
			return
		}
		readKey()
	})
}

func (m *AppModel) ToggleBiometric(cx *core.Scope, enable bool) {
	id, attempt := m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	current := func() bool { return id == m.Prefs.Get().AccountID && attempt == m.Core.AuthAttempt() }
	set := func(enabled bool) error {
		if m.Hooks.SetAccountBiometric != nil {
			return m.Hooks.SetAccountBiometric(id, attempt, enabled)
		}
		if enabled {
			return m.Core.EnableBiometricUnlock(m.Hooks.Secrets)
		}
		return m.Core.DisableBiometricUnlock(m.Hooks.Secrets)
	}
	if m.Hooks.Secrets == nil {
		m.ShowToast(ui.ToastError, locales.KeychainUnavailable(m.Scope), locales.KeychainUnavailableDetail(m.Scope))
		return
	}
	if m.Hooks.SessionKeyAvailable != nil {
		if !enable {
			m.helloChange++
			if m.Hooks.EnrollHello != nil {
				if err := set(false); err != nil {
					m.ShowToast(ui.ToastError, locales.BiometricDisableFailed(m.Scope), m.errorText(err))
					return
				}
			} else {
				m.Hooks.ClearSessionKey()
			}
			m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.PersistentHello = false; p.BiometricEnabled = false; return p })
		} else if m.CanUseBiometric() {
			fallback := func() {
				m.authenticate(cx, locales.BiometricEnableReason(m.Scope, m.BiometricLabel()), func(res core.BiometricResult) {
					if !current() {
						return
					}
					if res != core.BiometricSuccess {
						if res != core.BiometricCancelled {
							m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), "")
						}
						return
					}
					if err := set(true); err != nil {
						m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), m.errorText(err))
						return
					}
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
				})
			}
			if m.Hooks.EnrollHello == nil {
				fallback()
				return
			}
			if m.enrollingHello {
				return
			}
			m.enrollingHello = true
			change := m.helloChange
			p := m.Prefs.Get()
			attempt := m.Core.AuthAttempt()
			reason := locales.BiometricEnableReason(m.Scope, m.BiometricLabel())
			go func() {
				err := m.Hooks.EnrollHello(p.AccountID, attempt, reason)
				m.Scope.Post(func() {
					m.enrollingHello = false
					if m.helloChange != change || m.Core.AuthAttempt() != attempt || m.Prefs.Get().AccountID != p.AccountID {
						return
					}
					if errors.Is(err, ErrHelloUnsupported) && !p.PersistentHello {
						if cx.Disposed() {
							return
						}
						fallback()
						return
					}
					if err != nil {
						if !errors.Is(err, ErrBiometricCancelled) {
							m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), m.errorText(err))
						}
						return
					}
					m.Hooks.ClearSessionKey()
					m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.PersistentHello = true; p.BiometricEnabled = true; return p })
				})
			}()
		} else {
			m.ShowToast(ui.ToastError, locales.BiometricEnableFailed(m.Scope), "")
		}
		return
	}
	apply := func() {
		go func() {
			err := set(enable)
			m.Scope.Post(func() {
				if err == nil {
					m.UpdatePrefs(func(p UserPrefs) UserPrefs {
						if p.AccountID == id {
							p.BiometricEnabled = enable
						} else if account, ok := p.OtherAccounts[id]; ok {
							p.OtherAccounts = maps.Clone(p.OtherAccounts)
							account.BiometricEnabled = enable
							p.OtherAccounts[id] = account
						}
						return p
					})
				}
				if !current() {
					return
				}
				if err != nil {
					title := locales.BiometricDisableFailed(m.Scope)
					if enable {
						title = locales.BiometricEnableFailed(m.Scope)
					}
					m.ShowToast(ui.ToastError, title, m.errorText(err))
				} else if enable {
					m.RefreshBiometricProtection()
					m.ShowToast(ui.ToastSuccess, locales.BiometricEnabled(m.Scope, m.BiometricLabel()), locales.BiometricEnabledDetail(m.Scope, m.BiometricLabel()))
				} else {
					m.ShowToast(ui.ToastInfo, locales.BiometricDisabled(m.Scope, m.BiometricLabel()), "")
				}
			})
		}()
	}
	if !enable {
		apply()
		return
	}
	m.authenticate(cx, locales.BiometricEnableReason(m.Scope, m.BiometricLabel()), func(res core.BiometricResult) {
		if res == core.BiometricSuccess {
			apply()
		}
	})
}

func (m *AppModel) Lock() {
	m.RevokePending()
	m.Core.Lock()
	m.clearUnlockedUI()
	m.LockState.Set(m.Core.Status())
}

// ServiceLeftUnlocked runs when the vault service leaves the unlocked state
// on its own, such as a logout the server sent: the same cleanup as a
// local lock, and for a logout the account-scoped settings too.
func (m *AppModel) ServiceLeftUnlocked(st state.LockStatus) {
	if st == state.StatusUnlocked || (st == state.StatusLoggedOut && m.LockState.Get() == st && m.Prefs.Get().AccountID == "") {
		return
	}
	m.RevokePending()
	m.clearUnlockedUI()
	m.LockState.Set(st)
	if st == state.StatusLoggedOut {
		m.forgetAccount()
		m.refreshAccounts()
		if len(m.Accounts()) > 0 {
			m.switchToAccount(m.Accounts()[0].AccountID)
		}
	}
}

func (m *AppModel) forgetAccount() {
	m.resetAccountUI()
	m.clearAuthInputs()
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.NewDevice.Set(nil)
	m.TwoFactor.Set(nil)
	if f := m.Hooks.Favicons; f != nil {
		_ = f.ClearAccount(m.Prefs.Get().AccountID)
	}
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.AccountID = ""
		p.KDF = nil
		p.BiometricEnabled = false
		p.AutoUnlockOnRestart = false
		return p
	})
	m.Route.Set(RouteVault)
}

// clearUnlockedUI removes everything the unlocked vault put on screen or in
// memory: drafts, dialogs, revealed secrets, backups and lists.
func (m *AppModel) clearUnlockedUI() {
	if m.restartUnlocking != nil {
		m.restartUnlocking.Set(false)
	}
	m.cancelItemDrag()
	if m.SyncState.Get() == SyncInProgress {
		m.SyncState.Set(SyncIdle)
	}
	m.resetLocalUnlockUI()
	m.LockBusy.Set(false)
	m.FolderDialog.Set(FolderModal{})
	m.FolderError.Set("")
	m.FolderBusy.Set(false)
	m.CloseUsernameGenerator()
	m.itemListOffset, m.preSearchOffset, m.pendingListOffset = core.Point{}, core.Point{}, core.Point{}
	m.pendingSearchFocus = false
	m.GenResult.Set("")
	m.PasswordGenOpen.Set(false)
	m.EditBusy.Set(false)
	m.CloseReprompt()
	m.finishSSHApproval(false)
	if m.Hooks.SSHAgent != nil {
		if m.Core.Status() == state.StatusLocked {
			m.Hooks.SSHAgent.Lock()
		} else {
			m.Hooks.SSHAgent.Clear()
		}
	}
	m.AttachmentBusy.Set("")
	m.TrashBusy.Set(false)
	m.clearBackupState()
	if m.Route.Get() == RouteImport {
		m.Route.Set(RouteVault)
	}
	m.TOTPRevealedID.Set("")
	m.stopTOTP()
	m.idleTimer.Stop()
	// Locking stays quiet: Touch ID is offered again only once the window is
	// reopened or the app starts.
	m.LockAutoFired = true
	m.ClearSelection()
	m.BulkDialog.Set(nil)
	m.shareDialog.Set(nil)
	m.ActiveCipher.Set(nil)
	m.SelectedID.Set("")
	m.discardDraft()
	m.RevealPW.Set(false)
	m.RevealCard.Set(false)
	m.SearchQuery.Set("")
	m.SearchAll.Set(false)
	m.clearHistory()
	m.Folders.Set(nil)
	m.Organizations.Set(nil)
	m.Collections.Set(nil)
	m.FilteredItems.Replace(nil)
	m.AllCounts.Set(VaultCounts{ByFolder: map[string]int{}})
	m.ReleaseSecureInput()
}

func (m *AppModel) LockOnSystemEvent() bool {
	if !m.Prefs.Get().LockOnSleep {
		return false
	}
	if m.LockState.Get() != state.StatusUnlocked {
		// A sign-in or unlock still running must not finish after the
		// sleep, including a biometric prompt answered later.
		if m.restartUnlocking != nil {
			m.restartUnlocking.Set(false)
		}
		m.Core.RevokeAuthAttempts()
		m.RevokePending()
		m.clearAuthInputs()
		if m.Core.Status() == state.StatusLocked && (m.LockState.Get() == state.StatusLoggedOut || m.ReSignIn.Get()) {
			m.reconcileCommittedLockedSSO("")
		}
		return false
	}
	// The UI may show the vault while the unlock that opened it has not
	// reported back yet; nothing it typed or started survives either.
	m.Lock()
	m.clearAuthInputs()
	return true
}

// clearAuthInputs empties every password field and ends every sign-in or
// unlock the UI shows as running.
func (m *AppModel) clearAuthInputs() {
	m.finishSSHApproval(false)
	m.abortSSOUI()
	m.LockBusy.Set(false)
	m.LoginBusy.Set(false)
	m.RepromptBusy.Set(false)
	m.TwoFactorSending.Set(false)
	m.LockPassword.Set("")
	m.LoginPassword.Set("")
	m.RepromptPW.Set("")
	m.TwoFactorCode.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) Logout(cx *core.Scope) {
	id, attempt := m.Prefs.Get().AccountID, m.Core.AuthAttempt()
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.LogOutTitle(m.Scope),
		Message: locales.LogOutMessage(m.Scope),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.LogOut(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 || id != m.Prefs.Get().AccountID || attempt != m.Core.AuthAttempt() {
			return
		}
		m.RevokePending()
		if m.Hooks.SSHAgent != nil {
			m.Hooks.SSHAgent.Clear()
		}
		secrets := m.Hooks.Secrets
		ctx := state.WithAuthAttempt(context.Background(), attempt)
		go func() {
			err := m.Core.Logout(ctx, secrets)
			m.Scope.Post(func() {
				if m.Prefs.Get().AccountID == id {
					m.finishLogout(err)
				}
			})
		}()
	})
}

func (m *AppModel) GateReprompt(cx *core.Scope, cipher *state.Cipher, action RepromptAction, allow func()) {
	if cipher != nil && cipher.ID != "" && action != RepromptArchiveItem && action != RepromptUnarchiveItem {
		run := allow
		allow = func() {
			if m.LockState.Get() != state.StatusUnlocked || m.SelectedID.Get() != cipher.ID || m.ActiveCipher.Get() != cipher || m.PasswordHidden(cipher) {
				return
			}
			current, err := m.Core.GetCipher(cipher.ID)
			if err != nil || current.Type != cipher.Type || current.Reprompt != cipher.Reprompt || m.PasswordHidden(current) {
				return
			}
			if a, b := cipher.RevisionDate, current.RevisionDate; (a == nil) != (b == nil) || a != nil && !a.Equal(*b) {
				return
			}
			if action == RepromptCloneItem && (m.EditMode.Get() || !m.CanClone(current)) {
				return
			}
			if action == RepromptEditItem && (m.EditMode.Get() || current.DeletedDate != nil || m.CipherReadOnly(current) || m.CipherReadOnly(cipher)) {
				return
			}
			run()
		}
	}
	if cipher == nil || cipher.Reprompt != 1 {
		allow()
		return
	}
	gen, id := m.LockGeneration(), m.Prefs.Get().AccountID
	onAllow := sync.OnceFunc(func() {
		if m.StillUnlocked(gen) && id == m.Prefs.Get().AccountID {
			allow()
		}
	})
	if m.CanUseBiometric() && m.Prefs.Get().BiometricEnabled {
		if m.pendingBiometric != nil {
			return
		}
		seq := m.repromptSeq
		m.authenticate(cx, locales.RepromptBiometricReason(m.Scope, string(action)), func(res core.BiometricResult) {
			if seq != m.repromptSeq || !m.StillUnlocked(gen) {
				return
			}
			m.repromptBiometric = nil
			if res == core.BiometricSuccess {
				onAllow()
			} else if res != core.BiometricCancelled {
				m.openRepromptDialog(action, onAllow)
			}
		})
		m.repromptBiometric = m.pendingBiometric
		return
	}
	m.openRepromptDialog(action, onAllow)
}

func (m *AppModel) openRepromptDialog(action RepromptAction, onAllow func()) {
	m.repromptSeq++
	seq, gen := m.repromptSeq, m.LockGeneration()
	m.RepromptBusy.Set(false)
	m.RepromptPW.Set("")
	m.RepromptError.Set("")
	m.Reprompt.Set(RepromptModal{
		Open:   true,
		Action: action,
		OnAllow: func() {
			if seq != m.repromptSeq || !m.StillUnlocked(gen) {
				return
			}
			m.CloseReprompt()
			if onAllow != nil {
				onAllow()
			}
		},
	})
}

func (m *AppModel) CloseReprompt() {
	m.repromptSeq++
	if prompt := m.repromptBiometric; prompt != nil {
		m.repromptBiometric = nil
		prompt.cancel()
	}
	m.RepromptBusy.Set(false)
	m.RepromptPW.Set("")
	m.RepromptError.Set("")
	m.Reprompt.Set(RepromptModal{})
	m.ReleaseSecureInput()
}

func (m *AppModel) SubmitReprompt() {
	if !m.Reprompt.Get().Open || m.RepromptBusy.Get() {
		return
	}
	pw := m.RepromptPW.Get()
	if pw == "" {
		m.RepromptError.Set(locales.MasterPasswordRequired(m.Scope))
		return
	}
	if m.Hooks.VerifyMasterPassword == nil {
		m.RepromptError.Set(locales.RepromptUnavailable(m.Scope))
		return
	}
	m.ReleaseSecureInput()
	m.RepromptBusy.Set(true)
	m.RepromptError.Set("")
	pwBytes := []byte(pw)
	seq, gen := m.repromptSeq, m.LockGeneration()
	cb := m.Reprompt.Get().OnAllow
	accountID := m.Core.Account().ID

	go func() {
		defer crypto.ZeroBytes(pwBytes)
		err := m.Hooks.VerifyMasterPassword(accountID, pwBytes)
		m.Scope.Post(func() {
			if seq != m.repromptSeq || !m.StillUnlocked(gen) {
				return
			}
			m.RepromptBusy.Set(false)
			if err != nil {
				m.RepromptError.Set(locales.IncorrectMasterPassword(m.Scope))
				return
			}
			cb()
		})
	}()
}
