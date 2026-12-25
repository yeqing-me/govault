package ui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type TwoFactorPrompt struct {
	Providers               []api.TwoFactorProvider
	EmailHint               string
	Email                   string
	SSOEmail2FASessionToken string
}

type pendingSSOLogin struct {
	attemptID    uint64
	serverURL    string
	email        string
	code         string
	codeVerifier string
	redirectURI  string
	sameAccount  *state.Account
}

func (p *TwoFactorPrompt) Has(provider api.TwoFactorProvider) bool {
	return p != nil && slices.Contains(p.Providers, provider)
}

func (m *AppModel) ssoLoginTarget() (serverURL, email string, sameAccount *state.Account, ok bool) {
	serverURL = strings.TrimSpace(m.LoginServer.Get())
	email = strings.TrimSpace(m.LoginEmail.Get())
	if m.signInPinned() {
		acct := m.Core.Account()
		if trusted := m.ReSignInServer.Get(); trusted != "" {
			serverURL = trusted
		}
		acct.ServerURL = serverURL
		email, sameAccount = acct.Email, &acct
	}
	return serverURL, email, sameAccount, serverURL != ""
}

// cancelSSOContext advances the SSO attempt ID and stops any active browser
// callback listener. Safe to call from any goroutine.
func (m *AppModel) cancelSSOContext() uint64 {
	m.ssoMu.Lock()
	m.ssoAttemptID++
	id := m.ssoAttemptID
	cancel := m.ssoCancel
	m.ssoCancel = nil
	m.ssoURL = ""
	m.ssoMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return id
}

func (m *AppModel) isSSOAttempt(id uint64) bool {
	m.ssoMu.Lock()
	defer m.ssoMu.Unlock()
	return m.ssoAttemptID == id
}

// clearSSOWaiterIfCurrent stops and clears the listener only if attemptID
// is still the active SSO attempt, so an old waiter exiting after Cancel +
// Restart never interferes with the new attempt.
func (m *AppModel) clearSSOWaiterIfCurrent(attemptID uint64) {
	m.ssoMu.Lock()
	var cancel context.CancelFunc
	if m.ssoAttemptID == attemptID {
		cancel = m.ssoCancel
		m.ssoCancel = nil
		m.ssoURL = ""
	}
	m.ssoMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (m *AppModel) abortSSOUI() {
	m.cancelSSOContext()
	wasSSO := m.pendingSSO != nil
	m.pendingSSO = nil
	m.SSOWaiting.Set(false)
	m.TwoFactorSending.Set(false)
	if wasSSO {
		m.TwoFactor.Set(nil)
		m.TwoFactorCode.Set("")
		m.TwoFactorNotice.Set("")
	}
}

func (m *AppModel) openBrowser(cx *core.Scope, rawURL string, attemptID uint64) {
	if m.Hooks.OpenURL != nil {
		m.Hooks.OpenURL(rawURL)
		return
	}
	if cx != nil {
		cx.OpenURL(rawURL, func(opened bool) {
			if !opened {
				m.Scope.Post(func() {
					if m.isSSOAttempt(attemptID) && m.SSOWaiting.Get() {
						m.abortSSOUI()
						m.LoginError.Set(locales.SsoBrowserFailed(m.Scope))
					}
				})
			}
		})
	}
}

// LoginWithSSO starts an OAuth2 + PKCE single sign-on flow in the user's
// browser and waits on a localhost callback port (8065..8070).
func (m *AppModel) LoginWithSSO(cx *core.Scope) {
	if m.LoginBusy.Get() || m.SSOWaiting.Get() {
		return
	}
	serverURL, email, sameAccount, ok := m.ssoLoginTarget()
	if !ok {
		m.LoginError.Set(locales.SsoServerRequired(m.Scope))
		return
	}
	formatted := api.FormatServerURL(serverURL)
	if _, err := api.ResolveEndpoints(formatted); err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	if formatted != "" {
		serverURL = formatted
	} else {
		serverURL = "https://vault.bitwarden.com"
	}
	if sameAccount != nil {
		sameAccount.ServerURL = serverURL
	}
	webVaultURL := api.WebVaultURL(formatted)
	pkce, err := api.NewSSOPKCE()
	if err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	cb, err := api.StartSSOCallback(pkce.State, api.SSOCallbackPortMin, api.SSOCallbackPortMax)
	if err != nil {
		m.LoginError.Set(m.errorText(err))
		return
	}
	ssoURL, err := api.BuildSSOURL(webVaultURL, "desktop", cb.RedirectURI(), pkce, email, "")
	if err != nil {
		cb.Close()
		m.LoginError.Set(m.errorText(err))
		return
	}

	m.ReleaseSecureInput()
	m.LoginError.Set("")
	m.pendingSSO = nil
	m.SSOWaiting.Set(true)

	waitCtx, cancel := context.WithTimeout(context.Background(), api.DefaultSSOWaitTimeout)
	attemptID := m.cancelSSOContext()
	m.ssoMu.Lock()
	m.ssoCancel = cancel
	m.ssoURL = ssoURL
	m.ssoMu.Unlock()

	gen := m.LockGeneration()
	m.openBrowser(cx, ssoURL, attemptID)

	go func() {
		res, err := cb.Wait(waitCtx)
		m.Scope.Post(func() {
			m.clearSSOWaiterIfCurrent(attemptID)
			if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
				return
			}
			m.SSOWaiting.Set(false)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					return
				}
				m.LoginError.Set(m.errorText(err))
				return
			}
			m.pendingSSO = &pendingSSOLogin{
				attemptID:    attemptID,
				serverURL:    serverURL,
				email:        email,
				code:         res.Code,
				codeVerifier: pkce.CodeVerifier,
				redirectURI:  cb.RedirectURI(),
				sameAccount:  sameAccount,
			}
			m.submitSSOLogin(attemptID, state.SSOLoginRequest{
				ServerURL:    serverURL,
				Code:         res.Code,
				CodeVerifier: pkce.CodeVerifier,
				RedirectURI:  cb.RedirectURI(),
				Email:        email,
				SameAccount:  sameAccount,
			})
		})
	}()
}

func (m *AppModel) ReopenSSOBrowser(cx *core.Scope) {
	m.ssoMu.Lock()
	u, attemptID := m.ssoURL, m.ssoAttemptID
	m.ssoMu.Unlock()
	if u != "" {
		m.openBrowser(cx, u, attemptID)
	}
}

func (m *AppModel) CancelSSO() {
	m.abortSSOUI()
	m.LoginError.Set("")
}

func (m *AppModel) submitSSOLogin(attemptID uint64, req state.SSOLoginRequest) {
	if !m.isSSOAttempt(attemptID) {
		return
	}
	m.ReleaseSecureInput()
	m.LoginBusy.Set(true)
	m.LoginError.Set("")
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()
	viewGen := m.signInViewGen

	go func() {
		err := m.Core.LoginSSO(ctx, req)
		m.Scope.Post(func() { m.completeSSOLogin(attemptID, gen, viewGen, req, err) })
	}()
}

func (m *AppModel) completeSSOLogin(attemptID, gen, viewGen uint64, req state.SSOLoginRequest, err error) {
	if viewGen != m.signInViewGen {
		return
	}
	if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
		// A login committed just before sleep may still need to put the
		// current sign-in view on the lock screen.
		if err == nil && m.Core.Status() == state.StatusLocked && (m.LockState.Get() == state.StatusLoggedOut || m.ReSignIn.Get()) {
			m.reconcileCommittedLockedSSO(req.ServerURL)
		}
		return
	}
	m.LoginBusy.Set(false)
	if err != nil {
		m.loginFailed(err, req.TwoFactorCode != "", req.TwoFactorProvider)
		if m.TwoFactor.Get() == nil {
			m.pendingSSO = nil
		}
		return
	}
	m.finishSSOLogin(req.ServerURL)
}

// reconcileCommittedLockedSSO aligns the UI with an account that LoginSSO
// already persisted before a concurrent sleep/revocation cancelled the
// completion callback.
func (m *AppModel) reconcileCommittedLockedSSO(serverURL string) {
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		if serverURL != "" {
			p.ServerURL = strings.TrimRight(serverURL, "/")
		} else if trusted := m.Core.TrustedServerURL(acct.ID); trusted != "" {
			p.ServerURL = strings.TrimRight(trusted, "/")
		}
		if acct.Email != "" {
			p.Email = acct.Email
		}
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LockState.Set(state.StatusLocked)
}

func (m *AppModel) finishSSOLogin(serverURL string) {
	m.cancelSSOContext()
	m.pendingSSO = nil
	m.SSOWaiting.Set(false)
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LoginPassword.Set("")
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LockPassword.Set("")
	m.LockError.Set("")
	m.LockBusy.Set(false)
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ServerURL = strings.TrimRight(serverURL, "/")
		if acct.Email != "" {
			p.Email = acct.Email
		}
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.LastSync.Set(time.Now())
	m.SyncState.Set(SyncIdle)
	m.LocalOnly.Set(false)
	m.CredentialsNotSaved.Set(false)
	m.LockState.Set(state.StatusLocked)
	m.ReleaseSecureInput()
}

func (m *AppModel) loginRequest() (state.LoginRequest, bool) {
	req := state.LoginRequest{
		ServerURL: strings.TrimSpace(m.LoginServer.Get()),
		Email:     strings.TrimSpace(m.LoginEmail.Get()),
	}
	if m.signInPinned() {
		// Sign In Again renews the vault on this device: its account only,
		// at its trusted server when one is recorded.
		acct := m.Core.Account()
		if trusted := m.ReSignInServer.Get(); trusted != "" {
			req.ServerURL = trusted
		}
		acct.ServerURL = req.ServerURL
		req.Email, req.SameAccount = acct.Email, &acct
	}
	password := m.LoginPassword.Get()
	if req.ServerURL == "" || req.Email == "" || password == "" {
		return req, false
	}
	req.MasterPassword = []byte(password)
	return req, true
}

func (m *AppModel) Login() {
	if m.LoginBusy.Get() {
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.LoginError.Set(locales.SignInFieldsRequired(m.Scope))
		return
	}
	m.submitLogin(req)
}

func (m *AppModel) VerifyTwoFactor() {
	if m.LoginBusy.Get() || m.TwoFactor.Get() == nil {
		return
	}
	provider := m.TwoFactorProvider.Get()
	code := strings.Join(strings.Fields(m.TwoFactorCode.Get()), "")
	if provider == api.TwoFactorYubiKey {
		// The key types its OTP and Enter; a malformed one never reaches
		// the server, and the field is emptied for the next touch.
		otp, valid := api.NormalizeYubiKeyOTP(code)
		switch {
		case otp == "":
			m.LoginError.Set(locales.TwoFactorYubiKeyRequired(m.Scope))
			return
		case !valid:
			m.TwoFactorCode.Set("")
			m.LoginError.Set(locales.TwoFactorYubiKeyMalformed(m.Scope))
			return
		}
		code = otp
	}
	if code == "" {
		m.LoginError.Set(locales.TwoFactorCodeRequired(m.Scope))
		return
	}
	if sso := m.pendingSSO; sso != nil {
		m.submitSSOLogin(sso.attemptID, state.SSOLoginRequest{
			ServerURL:         sso.serverURL,
			Code:              sso.code,
			CodeVerifier:      sso.codeVerifier,
			RedirectURI:       sso.redirectURI,
			Email:             sso.email,
			TwoFactorProvider: provider,
			TwoFactorCode:     code,
			RememberDevice:    m.TwoFactorRemember.Get(),
			SameAccount:       sso.sameAccount,
		})
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelTwoFactor()
		return
	}
	req.TwoFactorProvider = provider
	req.TwoFactorCode = code
	req.RememberDevice = m.TwoFactorRemember.Get()
	m.submitLogin(req)
}

// twoFactorSupported lists the two-step login methods GoVault can sign
// in with, from the most preferred: the order Bitwarden's clients pick a
// default in (TwoFactorProviders priority, libs/common two-factor.service.ts).
var twoFactorSupported = []api.TwoFactorProvider{api.TwoFactorYubiKey, api.TwoFactorAuthenticator, api.TwoFactorEmail}

func (m *AppModel) submitLogin(req state.LoginRequest) {
	m.ReleaseSecureInput()
	m.LoginBusy.Set(true)
	m.LoginError.Set("")
	verifying := req.TwoFactorCode != ""
	provider := req.TwoFactorProvider
	verifyingDevice := req.NewDeviceOTP != ""
	email := req.Email
	ctx := state.WithAuthAttempt(context.Background(), m.Core.AuthAttempt())
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.Login(ctx, req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.LoginBusy.Set(false)
			if err != nil && (verifyingDevice || errors.Is(err, api.ErrNewDeviceVerificationRequired)) {
				m.newDeviceFailed(err, email)
				return
			}
			if err != nil {
				m.loginFailed(err, verifying, provider)
				return
			}
			m.finishLogin(req.ServerURL, req.Email)
		})
	}()
}

func (m *AppModel) loginFailed(err error, verifying bool, provider api.TwoFactorProvider) {
	var tfErr *api.TwoFactorRequiredError
	var apiErr *api.APIError
	switch {
	case verifying && (errors.As(err, &tfErr) || errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusBadRequest):
		m.TwoFactorCode.Set("")
		m.LoginError.Set(m.twoFactorRejected(provider, apiErr))
	case errors.As(err, &tfErr):
		m.enterTwoFactor(tfErr.Challenge)
	default:
		m.LoginError.Set(m.errorText(err))
	}
}

// twoFactorRejected says why the server refused a two-step code.
// Vaultwarden answers a YubiKey OTP that is not one of the account's keys
// with "Given Yubikey is not registered", and one YubiCloud refuses, as a
// replayed OTP, with "Failed to verify Yubikey against OTP server"
// (src/api/core/two_factor/yubikey.rs, validate_yubikey_login).
func (m *AppModel) twoFactorRejected(provider api.TwoFactorProvider, apiErr *api.APIError) string {
	if provider != api.TwoFactorYubiKey {
		return locales.TwoFactorCodeInvalid(m.Scope)
	}
	if apiErr != nil && strings.Contains(strings.ToLower(apiErr.Message), "not registered") {
		return locales.TwoFactorYubiKeyNotRegistered(m.Scope)
	}
	return locales.TwoFactorYubiKeyInvalid(m.Scope)
}

func (m *AppModel) enterTwoFactor(ch api.TwoFactorChallenge) {
	prompt := &TwoFactorPrompt{
		EmailHint:               ch.EmailHint(),
		Email:                   ch.Email,
		SSOEmail2FASessionToken: ch.SSOEmail2FASessionToken,
	}
	for _, p := range ch.Providers {
		if slices.Contains(twoFactorSupported, p) {
			prompt.Providers = append(prompt.Providers, p)
		}
	}
	if len(prompt.Providers) == 0 {
		names := make([]string, len(ch.Providers))
		for i, p := range ch.Providers {
			names[i] = twoFactorProviderName(m.Scope, p)
		}
		m.LoginError.Set(locales.TwoFactorUnsupported(m.Scope, joinList(names)))
		return
	}
	for _, p := range twoFactorSupported {
		if prompt.Has(p) {
			m.TwoFactorProvider.Set(p)
			break
		}
	}
	m.TwoFactorCode.Set("")
	m.TwoFactorRemember.Set(false)
	m.TwoFactorNotice.Set("")
	// During password login, servers auto-send the email code when email is
	// the only provider. During SSO login, Vaultwarden builds the redacted
	// hint without sending an email, so wait for an explicit send.
	if m.pendingSSO == nil && len(ch.Providers) == 1 && ch.Providers[0] == api.TwoFactorEmail {
		m.TwoFactorNotice.Set(m.emailSentNotice(prompt.EmailHint))
	}
	m.LoginError.Set("")
	m.TwoFactor.Set(prompt)
}

func (m *AppModel) SelectTwoFactorProvider(p api.TwoFactorProvider) {
	if !m.TwoFactor.Get().Has(p) || m.TwoFactorProvider.Get() == p {
		return
	}
	m.TwoFactorProvider.Set(p)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
}

func (m *AppModel) SendTwoFactorEmail() {
	prompt := m.TwoFactor.Get()
	if m.TwoFactorSending.Get() || !prompt.Has(api.TwoFactorEmail) {
		return
	}
	hint := prompt.EmailHint
	if sso := m.pendingSSO; sso != nil {
		m.TwoFactorSending.Set(true)
		m.LoginError.Set("")
		m.TwoFactorNotice.Set("")
		gen := m.LockGeneration()
		attemptID := sso.attemptID
		email := prompt.Email
		if email == "" {
			email = sso.email
		}
		serverURL, ssoToken := sso.serverURL, prompt.SSOEmail2FASessionToken
		go func() {
			err := m.Core.SendEmailTwoFactorCodeSSO(context.Background(), serverURL, email, ssoToken)
			m.Scope.Post(func() {
				if !m.isSSOAttempt(attemptID) || gen != m.LockGeneration() {
					return
				}
				m.TwoFactorSending.Set(false)
				if err != nil {
					m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
					return
				}
				m.TwoFactorNotice.Set(m.emailSentNotice(hint))
			})
		}()
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelTwoFactor()
		return
	}
	m.TwoFactorSending.Set(true)
	m.LoginError.Set("")
	m.TwoFactorNotice.Set("")
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.SendEmailTwoFactorCode(context.Background(), req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.TwoFactorSending.Set(false)
			if err != nil {
				m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
				return
			}
			m.TwoFactorNotice.Set(m.emailSentNotice(hint))
		})
	}()
}

// NewDevicePrompt is the new device verification step: Bitwarden emailed
// a code because it does not recognize this device.
type NewDevicePrompt struct {
	Email string
}

func (m *AppModel) newDeviceFailed(err error, email string) {
	var tfErr *api.TwoFactorRequiredError
	switch {
	case errors.Is(err, api.ErrNewDeviceVerificationRequired):
		m.enterNewDevice(email)
	case errors.Is(err, api.ErrInvalidNewDeviceOTP):
		m.TwoFactorCode.Set("")
		m.LoginError.Set(locales.NewDeviceCodeInvalid(m.Scope))
	case errors.As(err, &tfErr):
		m.NewDevice.Set(nil)
		m.enterTwoFactor(tfErr.Challenge)
	default:
		m.LoginError.Set(m.errorText(err))
	}
}

func (m *AppModel) enterNewDevice(email string) {
	m.TwoFactor.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.NewDevice.Set(&NewDevicePrompt{Email: email})
}

func (m *AppModel) VerifyNewDevice() {
	if m.LoginBusy.Get() || m.NewDevice.Get() == nil {
		return
	}
	code := strings.Join(strings.Fields(m.TwoFactorCode.Get()), "")
	if code == "" {
		m.LoginError.Set(locales.TwoFactorCodeRequired(m.Scope))
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelNewDevice()
		return
	}
	req.NewDeviceOTP = code
	m.submitLogin(req)
}

func (m *AppModel) ResendNewDeviceCode() {
	prompt := m.NewDevice.Get()
	if m.TwoFactorSending.Get() || prompt == nil {
		return
	}
	req, ok := m.loginRequest()
	if !ok {
		m.CancelNewDevice()
		return
	}
	m.TwoFactorSending.Set(true)
	m.LoginError.Set("")
	m.TwoFactorNotice.Set("")
	gen := m.LockGeneration()

	go func() {
		defer crypto.ZeroBytes(req.MasterPassword)
		err := m.Core.ResendNewDeviceOTP(context.Background(), req)
		m.Scope.Post(func() {
			if gen != m.LockGeneration() {
				return
			}
			m.TwoFactorSending.Set(false)
			if m.NewDevice.Get() != prompt {
				return
			}
			if err != nil {
				m.LoginError.Set(locales.TwoFactorEmailFailed(m.Scope, m.errorText(err)))
				return
			}
			m.TwoFactorNotice.Set(m.emailSentNotice(prompt.Email))
		})
	}()
}

func (m *AppModel) CancelNewDevice() {
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) CancelTwoFactor() {
	m.abortSSOUI()
	m.TwoFactorSending.Set(false)
	m.TwoFactor.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	m.LoginError.Set("")
	m.ReleaseSecureInput()
}

func (m *AppModel) emailSentNotice(hint string) string {
	if hint == "" {
		return locales.TwoFactorEmailSent(m.Scope)
	}
	return locales.TwoFactorEmailSentTo(m.Scope, hint)
}

// SignInAgain shows the sign-in form over a locked vault without removing
// the local copy; signing in replaces the saved sign-in.
func (m *AppModel) SignInAgain() {
	m.signInViewGen++
	acct := m.Core.Account()
	trusted := m.Core.TrustedServerURL(acct.ID)
	m.ReSignIn.Set(true)
	m.AddingAccount.Set(false)
	m.Lock()
	// Only the trusted sign-in record says where to sign in. Without one
	// the user enters the server; the editable snapshot never fills it.
	m.ReSignInServer.Set(trusted)
	m.LoginServer.Set(trusted)
	m.LoginEmail.Set(acct.Email)
	m.LoginError.Set("")
}

// CanReturnToUnlock reports a sign-in form shown over a locked local vault,
// not a first sign-in.
func (m *AppModel) CanReturnToUnlock() bool {
	return m.ReSignIn.Get() && (m.AddingAccount.Get() || m.LockState.Get() == state.StatusLocked)
}

// BackToUnlock leaves the sign-in form for the lock screen, ending a
// sign-in still running; the local vault is untouched.
func (m *AppModel) BackToUnlock() {
	if !m.CanReturnToUnlock() {
		return
	}
	m.signInViewGen++
	m.Core.RevokeAuthAttempts()
	m.RevokePending()
	m.abortSSOUI()
	if m.AddingAccount.Get() && m.addFromAccountID != "" {
		m.refreshAccounts()
		m.switchToAccount(m.addFromAccountID)
		return
	}
	m.LoginBusy.Set(false)
	m.LoginPassword.Set("")
	m.LoginError.Set("")
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.ReleaseSecureInput()
}

// signInPinned reports Sign In Again, which renews the locked account only.
func (m *AppModel) signInPinned() bool {
	return m.CanReturnToUnlock() && !m.AddingAccount.Get()
}

func (m *AppModel) finishLogin(serverURL, email string) {
	m.ReSignIn.Set(false)
	m.AddingAccount.Set(false)
	m.LoginPassword.Set("")
	m.TwoFactor.Set(nil)
	m.NewDevice.Set(nil)
	m.TwoFactorCode.Set("")
	m.TwoFactorNotice.Set("")
	// Who just signed in comes from the service, never from settings left
	// by an earlier account.
	acct := m.Core.Account()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ServerURL = strings.TrimRight(serverURL, "/")
		p.Email = email
		if acct.ID != "" {
			p.AccountID = acct.ID
		}
		return p
	})
	m.SyncAccountMetaFromSnapshot()
	m.LastSync.Set(time.Now())
	m.SyncState.Set(SyncIdle)
	m.LockState.Set(state.StatusUnlocked)
	m.Route.Set(RouteVault)
	m.RefreshVaultData()
	m.storeRestartUnlockKey()
	m.ResetIdleTimer()
	m.ReleaseSecureInput()
}
