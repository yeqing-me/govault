package ui

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/clitool"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

type MainRoute int

const (
	RouteVault MainRoute = iota
	RouteGenerator
	RouteSettings
	RouteHealth
	RouteImport
)

type AccountSnapshotMeta = state.SnapshotMeta

type PlatformHooks struct {
	Secrets              store.SecretStore
	LocalUnlock          state.LocalUnlockService
	CopySecret           func(secret string, clearAfter time.Duration) (concealed bool, err error)
	CopyPlain            func(text string)
	IsClipboardConcealed func() bool
	SetLaunchAtLogin     func(on bool)
	SetDockVisible       func(on bool)
	SetTrayVisible       func(on bool)
	ReleaseSecureInput   func(force bool)
	SleepLockSupported   bool
	Favicons             *FaviconStore
	DiscoverSnapshot     func(preferredAccountID string) *AccountSnapshotMeta
	// ListAccounts and SwitchAccount offer the accounts with a vault on
	// this device; nil hides the account switcher.
	ListAccounts           func() []AccountSnapshotMeta
	SwitchAccount          func(accountID string) (*AccountSnapshotMeta, error)
	ClearSessionEnrollment func()
	SetAccountBiometric    func(string, uint64, bool) error
	// VerifyMasterPassword checks password against accountID's vault. It
	// runs on a worker, so it takes the account as an argument rather than
	// reading app state.
	VerifyMasterPassword func(accountID string, password []byte) error
	PrefsKey             string
	SSHAgent             SSHAgentHost
	ShowSSHApproval      func()
	// BiometricHardwareBound reports whether the biometric key of an account is
	// in a keychain that macOS releases only after its own Touch ID check.
	BiometricHardwareBound func(accountID string) bool
	EnrollHello            func(string, uint64, string) error
	UnlockHello            func(string, string) ([]byte, error)
	HasPersistentHello     func(accountID string) bool
	SessionKeyAvailable    func(string) bool
	ClearSessionKey        func()
	// CommandLineTool installs the bundled gv command; nil where the app
	// does not manage it (only macOS does).
	CommandLineTool CommandLineTool
	// OpenURL opens a URL in the system browser; when nil, views use
	// cx.OpenURL. Tests set it to intercept browser flows such as SSO.
	OpenURL func(url string)
}

var ErrHelloUnsupported = errors.New("persistent Windows Hello unsupported")
var ErrBiometricCancelled = errors.New("biometric authentication cancelled")

// SSHAgentHost runs the local ssh-agent socket that serves vault SSH keys.
type SSHAgentHost interface {
	SocketPath() string
	Start(confirm sshagent.ConfirmSign) error
	Stop()
	SetPath(path string)
	SetApprovalScope(scope sshagent.ApprovalScope)
	SetApprovalTimeout(timeout time.Duration)
	SetKeys(keys []sshagent.Key, followVault bool)
	Lock()
	Clear()
}

type AppModel struct {
	Scope *core.Scope
	Core  DesktopVault
	Hooks PlatformHooks
	Prefs *core.Persisted[UserPrefs]

	RecordingShortcut *core.Signal[bool]
	shortcutHandle    *core.Signal[*desktop.HotKey]
	LockState         *core.Signal[state.LockStatus]
	SyncState         *core.Signal[SyncStatus]
	// LocalOnly: the vault is open but its saved sign-in could not be
	// validated, so it does not sync until the user signs in again.
	LocalOnly *core.Signal[bool]
	// CredentialsNotSaved: a new sign-in this session could not be saved.
	CredentialsNotSaved *core.Signal[bool]
	// ReSignIn shows the sign-in form over a locked vault.
	ReSignIn *core.Signal[bool]
	// AddingAccount makes that form sign in to any account, not only the
	// locked one.
	AddingAccount    *core.Signal[bool]
	addFromAccountID string
	savedAccounts    *core.Signal[[]AccountSnapshotMeta]
	// ReSignInServer is the trusted server Sign In Again signs in to, or ""
	// when the user must enter it.
	ReSignInServer *core.Signal[string]
	LastSync       *core.Signal[time.Time]
	Route          *core.Signal[MainRoute]

	BiometricKind     *core.Signal[core.BiometricKind]
	BiometricHardware *core.Signal[bool]

	CommandLineTool     *core.Signal[clitool.Report]
	CommandLineToolBusy *core.Signal[bool]

	LoginServer   *core.Signal[string]
	LoginEmail    *core.Signal[string]
	LoginPassword *core.Signal[string]
	LoginBusy     *core.Signal[bool]
	LoginError    *core.Signal[string]
	LoginShowPW   *core.Signal[bool]
	SSOWaiting    *core.Signal[bool]
	ssoMu         sync.Mutex
	ssoAttemptID  uint64
	signInViewGen uint64 // advances when the user opens Sign In Again
	ssoCancel     context.CancelFunc
	ssoURL        string
	pendingSSO    *pendingSSOLogin

	TwoFactor         *core.Signal[*TwoFactorPrompt]
	TwoFactorProvider *core.Signal[api.TwoFactorProvider]
	TwoFactorCode     *core.Signal[string]
	TwoFactorRemember *core.Signal[bool]
	TwoFactorSending  *core.Signal[bool]
	TwoFactorNotice   *core.Signal[string]

	// NewDevice is the new device verification step, while it shows. It
	// shares the code, sending and notice signals with two-step login;
	// only one of the two shows at a time.
	NewDevice *core.Signal[*NewDevicePrompt]

	LockPassword     *core.Signal[string]
	LockBusy         *core.Signal[bool]
	LockError        *core.Signal[string]
	LockShowPW       *core.Signal[bool]
	LockAutoFired    bool
	enrollingHello   bool
	helloChange      uint64
	pendingBiometric *biometricPrompt
	LockPasswordRef  core.Ref
	localUnlock      *localUnlockUI

	SidebarFilter   *core.Signal[state.SearchFilter]
	SearchQuery     *core.Signal[string]
	SearchRef       core.Ref
	searchComposing bool
	Folders         *core.Signal[[]state.Folder]
	Organizations   *core.Signal[[]state.Organization]
	Collections     *core.Signal[[]state.Collection]
	AllCounts       *core.Signal[VaultCounts]
	Health          *core.Signal[health.Report]
	FilteredItems   *core.Collection[string, state.CipherSummary]
	SelectedID      *core.Signal[string]
	// LoginPreset is the server choice on the sign-in screen (login.go).
	LoginPreset *core.Signal[ServerPreset]
	// ListSelection is the items chosen in the list (selection.go).
	ListSelection                   *base.Selection
	listRef                         core.Ref
	itemListRef                     core.Ref
	itemListOffset, preSearchOffset core.Point
	pendingListOffset               core.Point
	pendingSearchFocus              bool
	shownIDs                        []string
	BulkBusy                        *core.Signal[bool]
	BulkDialog                      *core.Signal[*BulkDialog]
	shareDialog                     *core.Signal[*collectionChange]
	collectionDetailID              string
	BulkFolder                      *core.Signal[string]
	itemDrag                        *core.Signal[*folderDrag]
	folderDrop                      *core.Signal[folderDropState]
	dropTargets                     map[*core.Ref]dropTarget
	ActiveCipher                    *core.Signal[*state.Cipher]
	RevealPW                        *core.Signal[bool]
	RevealCard                      *core.Signal[bool]
	// TOTPRevealedID is the item whose protected TOTP code was revealed.
	TOTPRevealedID *core.Signal[string]

	EditMode  *core.Signal[bool]
	EditDraft *core.Signal[*EditDraft]
	EditDirty *core.Signal[bool]
	EditBusy  *core.Signal[bool]
	EditError *core.Signal[string]
	// UsernameGen is the editor's username generator dialog; its email is
	// the address a plus-addressed username tags, the account's on open.
	UsernameGenOpen   *core.Signal[bool]
	UsernameGenResult *core.Signal[string]
	UsernameGenEmail  *core.Signal[string]

	TOTPCode      *core.Signal[string]
	TOTPRemaining *core.Signal[int]
	TOTPPeriod    *core.Signal[int]

	MainWinVisible *core.Signal[bool]
	// SearchAll widens a search typed in a section to the whole vault.
	SearchAll *core.Signal[bool]

	HealthFilter *core.Signal[HealthCategory]
	CanGoBack    *core.Signal[bool]
	CanGoForward *core.Signal[bool]

	SidebarW *core.Signal[float32]
	ListW    *core.Signal[float32]

	GenResult *core.Signal[string]
	// PasswordGenOpen shows the editor's password generator, which shares
	// the Generator's choices and GenResult.
	PasswordGenOpen *core.Signal[bool]

	Reprompt          *core.Signal[RepromptModal]
	RepromptPW        *core.Signal[string]
	RepromptError     *core.Signal[string]
	RepromptBusy      *core.Signal[bool]
	repromptSeq       uint64
	repromptBiometric *biometricPrompt

	FolderDialog *core.Signal[FolderModal]
	FolderError  *core.Signal[string]
	FolderBusy   *core.Signal[bool]

	AttachmentBusy *core.Signal[string]
	TrashBusy      *core.Signal[bool]

	BackupDialog        *core.Signal[BackupMode]
	BackupPW            *core.Signal[string]
	BackupPW2           *core.Signal[string]
	BackupError         *core.Signal[string]
	BackupBusy          *core.Signal[bool]
	ImportSession       *core.Signal[*ImportSession]
	ImportRev           *core.Signal[int]
	ImportShowIdentical *core.Signal[bool]
	ImportBusy          *core.Signal[bool]
	importPending       *importPending
	// backupOp counts backup dialog operations, so a worker finishing after
	// Cancel, lock or a newer attempt is ignored.
	backupOp uint64
	draftSeq uint64

	SSHAgentError *core.Signal[string]
	sshApproval   *core.Signal[*sshApproval]
	vaultRev      *core.Signal[int]

	Toaster *ui.Toaster

	faviconsOn  *core.Memo[bool]
	iconServer  *core.Memo[string]
	iconAccount *core.Memo[string]
	iconEpoch   *core.Signal[int]
	iconSigs    map[string]*core.Signal[int]

	totpCtrl  TOTPController
	idleTimer IdleTimer

	// lockGen advances on every transition to locked or logged out. Pending
	// secret actions that started under an older generation are dropped.
	// publishMu orders that advance with publishing a saved attachment.
	lockGen   atomic.Uint64
	publishMu sync.Mutex

	nav         navHistory
	windowScope *core.Scope
}

func (m *AppModel) LockGeneration() uint64 { return m.lockGen.Load() }

// StillUnlocked reports whether the vault stayed unlocked since gen.
func (m *AppModel) StillUnlocked(gen uint64) bool {
	return m.lockGen.Load() == gen && m.LockState.Get() == state.StatusUnlocked
}

// RevokePending invalidates every pending secret action. It is safe to call
// from any goroutine, and the platform calls it as soon as the vault service
// leaves the unlocked state.
func (m *AppModel) RevokePending() {
	m.publishMu.Lock()
	m.lockGen.Add(1)
	m.publishMu.Unlock()
	m.cancelSSOContext()
}

// publishIfUnlocked runs publish only while gen is still current, holding
// publishMu so a lock cannot interleave.
func (m *AppModel) publishIfUnlocked(gen uint64, publish func() error) (bool, error) {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	if m.lockGen.Load() != gen {
		return false, nil
	}
	if err := publish(); err != nil {
		return false, err
	}
	return true, nil
}

func NewAppModel(app *core.Scope, coreSvc DesktopVault, hooks PlatformHooks) *AppModel {
	prefsKey := hooks.PrefsKey
	if prefsKey == "" {
		prefsKey = DefaultPrefsKey
	}
	prefs := core.NewPersisted(app, prefsKey, DefaultUserPrefs(), core.PersistOptions{Version: 1})
	p := EnsureDeviceID(prefs)
	if p.Language != "" {
		app.SetLocale(p.Language)
	}
	if p.Appearance != "" {
		app.SetAppearance(appearanceOf(p.Appearance))
	}

	m := &AppModel{
		Scope:               app,
		Core:                coreSvc,
		savedAccounts:       core.NewSignalFunc(app, []AccountSnapshotMeta(nil), nil),
		Hooks:               hooks,
		Prefs:               prefs,
		RecordingShortcut:   core.NewSignal(app, false),
		shortcutHandle:      core.NewSignal[*desktop.HotKey](app, nil),
		LockState:           core.NewSignal(app, coreSvc.Status()),
		SyncState:           core.NewSignal(app, SyncIdle),
		LocalOnly:           core.NewSignal(app, false),
		CredentialsNotSaved: core.NewSignal(app, false),
		ReSignIn:            core.NewSignal(app, false),
		AddingAccount:       core.NewSignal(app, false),
		ReSignInServer:      core.NewSignal(app, ""),
		LastSync:            core.NewSignal(app, time.Time{}),
		Route:               core.NewSignal(app, RouteVault),
		BiometricKind:       core.NewSignal(app, core.BiometricNone),
		BiometricHardware:   core.NewSignal(app, false),
		CommandLineTool:     core.NewSignal(app, clitool.Report{}),
		CommandLineToolBusy: core.NewSignal(app, false),
		LoginServer:         core.NewSignal(app, p.ServerURL),
		LoginEmail:          core.NewSignal(app, p.Email),
		LoginPassword:       core.NewSignal(app, ""),
		LoginBusy:           core.NewSignal(app, false),
		LoginError:          core.NewSignal(app, ""),
		LoginShowPW:         core.NewSignal(app, false),
		SSOWaiting:          core.NewSignal(app, false),
		TwoFactor:           core.NewSignal[*TwoFactorPrompt](app, nil),
		TwoFactorProvider:   core.NewSignal(app, api.TwoFactorAuthenticator),
		TwoFactorCode:       core.NewSignal(app, ""),
		TwoFactorRemember:   core.NewSignal(app, false),
		TwoFactorSending:    core.NewSignal(app, false),
		TwoFactorNotice:     core.NewSignal(app, ""),
		NewDevice:           core.NewSignal[*NewDevicePrompt](app, nil),
		LockPassword:        core.NewSignal(app, ""),
		LockBusy:            core.NewSignal(app, false),
		LockError:           core.NewSignal(app, ""),
		LockShowPW:          core.NewSignal(app, false),
		SidebarFilter:       core.NewSignal(app, state.SearchFilter{Category: state.FilterAll}),
		SearchQuery:         core.NewSignal(app, ""),
		Folders:             core.NewSignalFunc(app, []state.Folder(nil), nil),
		Organizations:       core.NewSignalFunc(app, []state.Organization(nil), nil),
		Collections:         core.NewSignalFunc(app, []state.Collection(nil), nil),
		AllCounts:           core.NewSignalFunc(app, VaultCounts{ByFolder: map[string]int{}}, nil),
		Health:              core.NewSignalFunc(app, health.Report{}, nil),
		FilteredItems:       core.NewCollectionFunc(app, func(c state.CipherSummary) string { return c.ID }, cipherSummaryEqual, nil),
		SelectedID:          core.NewSignal(app, ""),
		ActiveCipher:        core.NewSignal[*state.Cipher](app, nil),
		RevealPW:            core.NewSignal(app, false),
		RevealCard:          core.NewSignal(app, false),
		TOTPRevealedID:      core.NewSignal(app, ""),
		EditMode:            core.NewSignal(app, false),
		EditDraft:           core.NewSignal[*EditDraft](app, nil),
		EditDirty:           core.NewSignal(app, false),
		EditBusy:            core.NewSignal(app, false),
		EditError:           core.NewSignal(app, ""),
		UsernameGenOpen:     core.NewSignal(app, false),
		UsernameGenResult:   core.NewSignal(app, ""),
		UsernameGenEmail:    core.NewSignal(app, ""),
		TOTPCode:            core.NewSignal(app, ""),
		TOTPRemaining:       core.NewSignal(app, 0),
		TOTPPeriod:          core.NewSignal(app, 30),
		MainWinVisible:      core.NewSignal(app, false),
		SearchAll:           core.NewSignal(app, false),
		HealthFilter:        core.NewSignal(app, HealthAll),
		CanGoBack:           core.NewSignal(app, false),
		CanGoForward:        core.NewSignal(app, false),
		SidebarW:            core.NewSignal(app, clampWidth(p.SidebarWidth, MinSidebarWidth, MaxSidebarWidth, DefaultSidebarWidth)),
		ListW:               core.NewSignal(app, clampWidth(p.ListWidth, MinListWidth, MaxListWidth, DefaultListWidth)),
		GenResult:           core.NewSignal(app, ""),
		PasswordGenOpen:     core.NewSignal(app, false),
		Reprompt:            core.NewSignalFunc(app, RepromptModal{}, nil),
		RepromptPW:          core.NewSignal(app, ""),
		RepromptError:       core.NewSignal(app, ""),
		RepromptBusy:        core.NewSignal(app, false),
		FolderDialog:        core.NewSignal(app, FolderModal{}),
		FolderError:         core.NewSignal(app, ""),
		FolderBusy:          core.NewSignal(app, false),
		AttachmentBusy:      core.NewSignal(app, ""),
		TrashBusy:           core.NewSignal(app, false),
		BackupDialog:        core.NewSignal(app, BackupNone),
		BackupPW:            core.NewSignal(app, ""),
		BackupPW2:           core.NewSignal(app, ""),
		BackupError:         core.NewSignal(app, ""),
		BackupBusy:          core.NewSignal(app, false),
		ImportSession:       core.NewSignalFunc[*ImportSession](app, nil, nil),
		ImportRev:           core.NewSignal(app, 0),
		ImportShowIdentical: core.NewSignal(app, false),
		ImportBusy:          core.NewSignal(app, false),
		SSHAgentError:       core.NewSignal(app, ""),
		sshApproval:         core.NewSignal[*sshApproval](app, nil),
		vaultRev:            core.NewSignal(app, 0),
		Toaster:             ui.NewToaster(app),
	}
	m.LoginPreset = core.NewSignal(app, PresetSelfHosted)
	m.ListSelection = base.NewSelection(app, true)
	m.BulkBusy = core.NewSignal(app, false)
	m.BulkDialog = core.NewSignal[*BulkDialog](app, nil)
	m.shareDialog = core.NewSignal[*collectionChange](app, nil)
	app.Effect(func() {
		m.ListSelection.Len()
		m.vaultRev.Get()
		m.Route.Get()
		m.EditMode.Get()
		app.Untrack(func() {
			m.shareDialog.Set(nil)
			if m.Reprompt.Get().Action == RepromptTransfer {
				m.CloseReprompt()
			}
		})
	})
	m.BulkFolder = core.NewSignal(app, "")
	m.itemDrag = core.NewSignal[*folderDrag](app, nil)
	m.folderDrop = core.NewSignal(app, folderDropState{})
	m.dropTargets = make(map[*core.Ref]dropTarget)
	app.Effect(func() {
		if !m.canChangeItems() {
			m.cancelItemDrag()
		}
	})
	// The list shows the item SelectedID opens, however it was opened; a
	// selection of several leaves SelectedID empty and stays.
	app.Effect(func() {
		id := m.SelectedID.Get()
		app.Untrack(func() {
			if m.Reprompt.Get().Open || m.repromptBiometric != nil {
				m.CloseReprompt()
			}
			switch {
			case id != "" && !(m.ListSelection.Len() == 1 && m.ListSelection.Has(id)):
				m.shownIDs = []string{id}
				m.ListSelection.Set(id)
			case id == "" && m.ListSelection.Len() == 1:
				m.shownIDs = nil
				m.ListSelection.Clear()
			}
		})
	})
	// Leaving the vault drops a selection of several.
	app.Effect(func() {
		if m.Route.Get() != RouteVault {
			app.Untrack(m.clearMultiSelection)
		}
	})
	m.clearHistory()
	m.setupNavigation()
	m.setupFavicons()
	m.setupLocalUnlock()

	m.RegenerateSecret()

	m.RefreshBiometricAvailability()

	app.Effect(func() {
		m.reconcileTOTPTicker()
	})

	app.Effect(func() {
		if m.LockState.Get() != state.StatusUnlocked {
			m.RevokePending()
			m.TOTPRevealedID.Set("")
		}
	})

	app.Effect(func() {
		lock := m.LockState.Get()
		mins := m.Prefs.Get().AutoLockMinutes
		if lock == state.StatusUnlocked && mins > 0 {
			m.ResetIdleTimer()
		} else {
			m.idleTimer.Stop()
		}
	})

	agentOn := core.NewMemo(app, func() struct {
		enabled, follow      bool
		scope, pipe, timeout string
	} {
		p := m.Prefs.Get()
		return struct {
			enabled, follow      bool
			scope, pipe, timeout string
		}{p.SSHAgentEnabled, p.SSHAgentFollowVault, p.SSHAgentApprovalScope, p.SSHAgentPipe, p.SSHAgentApprovalTimeout}
	})
	app.Effect(func() {
		agentOn.Get()
		m.LockState.Get()
		m.vaultRev.Get()
		app.Untrack(m.syncSSHAgent)
	})

	app.Cleanup(func() {
		m.totpCtrl.Stop()
		m.idleTimer.Stop()
		if m.Hooks.SSHAgent != nil {
			m.Hooks.SSHAgent.Stop()
		}
	})

	if m.LockState.Get() == state.StatusUnlocked {
		m.RefreshVaultData()
	}

	m.refreshAccounts()
	return m
}

func cipherSummaryEqual(a, b state.CipherSummary) bool {
	if a.ID != b.ID || a.Type != b.Type || a.Favorite != b.Favorite || a.Deleted != b.Deleted ||
		a.Name != b.Name || a.Subtitle != b.Subtitle || a.HasTOTP != b.HasTOTP || a.Reprompt != b.Reprompt ||
		a.CardExpired != b.CardExpired || a.HasPasskey != b.HasPasskey || !slices.Equal(a.URIs, b.URIs) {
		return false
	}
	if a.FolderID == nil && b.FolderID == nil {
		return true
	}
	if a.FolderID == nil || b.FolderID == nil {
		return false
	}
	return *a.FolderID == *b.FolderID
}

func (m *AppModel) ShowToast(kind ui.ToastType, title, desc string) {
	m.Toaster.Show(ui.ToastContent{
		Type:        kind,
		Title:       title,
		Description: desc,
		Duration:    3 * time.Second,
	})
}

func (m *AppModel) ReleaseSecureInput() {
	if m.Hooks.ReleaseSecureInput != nil {
		m.Hooks.ReleaseSecureInput(true)
	}
}

func (m *AppModel) settleSecureInput() {
	if m.Hooks.ReleaseSecureInput != nil {
		m.Hooks.ReleaseSecureInput(false)
	}
}

func (m *AppModel) errorText(err error) string { return errorText(m.Scope, err) }
