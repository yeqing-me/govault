package ui

import (
	"encoding/json"
	"maps"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/uuid"
)

type UserPrefs struct {
	DeviceID  string            `json:"deviceId"`
	AccountID string            `json:"accountId"`
	ServerURL string            `json:"serverUrl"`
	Email     string            `json:"email"`
	KDF       *crypto.KDFConfig `json:"kdf,omitempty"`
	// Language is the language chosen in Settings, "" the system's.
	Language string `json:"language,omitempty"`
	// Appearance is "light" or "dark" as chosen in Settings, "" the
	// system's.
	Appearance string `json:"appearance,omitempty"`
	AccountPrefs
	LockOnSleep           bool                  `json:"lockOnSleep"`
	ShowFavicons          *bool                 `json:"showFavicons,omitempty"`
	ClipboardClearSeconds int                   `json:"clipboardClearSeconds"`
	LaunchAtLogin         bool                  `json:"launchAtLogin"`
	HideDockIcon          bool                  `json:"hideDockIcon"`
	GlobalHotkeyEnabled   bool                  `json:"globalHotkeyEnabled"`
	GlobalShortcut        string                `json:"globalShortcut"`
	ShowTrayIcon          bool                  `json:"showTrayIcon"`
	SidebarWidth          float32               `json:"sidebarWidth"`
	ListWidth             float32               `json:"listWidth"`
	CategoriesCollapsed   bool                  `json:"categoriesCollapsed,omitempty"`
	FoldersCollapsed      bool                  `json:"foldersCollapsed"`
	CollectionsCollapsed  bool                  `json:"collectionsCollapsed"`
	ToolsCollapsed        bool                  `json:"toolsCollapsed,omitempty"`
	GeneratorMode         string                `json:"generatorMode"`
	PasswordOpts          gen.PasswordOptions   `json:"passwordOpts"`
	PassphraseOpts        gen.PassphraseOptions `json:"passphraseOpts"`
	UsernameGen           UsernameGenPrefs      `json:"usernameGen"`
	MainWindow            *WindowState          `json:"mainWindow,omitempty"`
	// ListSort orders the vault list; "" keeps the default order.
	ListSort      ListSort                `json:"listSort,omitempty"`
	OtherAccounts map[string]AccountPrefs `json:"otherAccounts,omitempty"`
}

type AccountPrefs struct {
	BiometricEnabled        bool   `json:"biometricEnabled"`
	PersistentHello         bool   `json:"persistentHello,omitempty"`
	AutoPromptBiometric     bool   `json:"autoPromptBiometric"`
	AutoUnlockOnRestart     bool   `json:"autoUnlockOnRestart,omitempty"`
	AutoLockMinutes         int    `json:"autoLockMinutes"`
	SSHAgentEnabled         bool   `json:"sshAgentEnabled"`
	SSHAgentFollowVault     bool   `json:"sshAgentFollowVault,omitempty"`
	SSHAgentApprovalScope   string `json:"sshAgentApprovalScope,omitempty"`
	SSHAgentPipe            string `json:"sshAgentPipe,omitempty"`
	SSHAgentApprovalTimeout string `json:"sshAgentApprovalTimeout,omitempty"`
}

func DefaultUserPrefs() UserPrefs {
	return UserPrefs{
		AccountPrefs:          AccountPrefs{AutoLockMinutes: 15},
		LockOnSleep:           true,
		ClipboardClearSeconds: 30,
		ShowTrayIcon:          true,
		SidebarWidth:          DefaultSidebarWidth,
		ListWidth:             DefaultListWidth,
		GeneratorMode:         "password",
		PasswordOpts: gen.PasswordOptions{
			Length:         20,
			Uppercase:      true,
			Lowercase:      true,
			Numbers:        true,
			Special:        true,
			MinNumbers:     1,
			MinSpecial:     1,
			AvoidAmbiguous: false,
		},
		PassphraseOpts: gen.PassphraseOptions{
			NumWords:   4,
			Separator:  "-",
			Capitalize: true,
			IncludeNum: true,
		},
		UsernameGen: UsernameGenPrefs{Type: gen.UsernameWord, IncludeNumber: true},
	}
}

func (p UserPrefs) FaviconsEnabled() bool { return p.ShowFavicons == nil || *p.ShowFavicons }

func (p *UserPrefs) UnmarshalJSON(data []byte) error {
	type plain UserPrefs
	v := plain(DefaultUserPrefs())
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = UserPrefs(v)
	return nil
}

const (
	DefaultSidebarWidth float32 = 224
	DefaultListWidth    float32 = 300
	MinSidebarWidth     float32 = 180
	MaxSidebarWidth     float32 = 340
	MinListWidth        float32 = 220
	MaxListWidth        float32 = 460
	MinDetailWidth      float32 = 380
)

const DefaultPrefsKey = "govault.prefs"

func (m *AppModel) UpdatePrefs(fn func(p UserPrefs) UserPrefs) {
	_ = m.Prefs.Update(func(old UserPrefs) UserPrefs {
		next := fn(old)
		if next.AccountID != old.AccountID || next.ListSort != old.ListSort {
			m.preSearchOffset = core.Point{}
		}
		if next.AccountID != old.AccountID {
			next.OtherAccounts = maps.Clone(old.OtherAccounts)
			p, ok := next.OtherAccounts[next.AccountID]
			if !ok {
				p = DefaultUserPrefs().AccountPrefs
			}
			delete(next.OtherAccounts, next.AccountID)
			if old.AccountID != "" && next.AccountID != "" {
				if next.OtherAccounts == nil {
					next.OtherAccounts = make(map[string]AccountPrefs)
				}
				next.OtherAccounts[old.AccountID] = old.AccountPrefs
			}
			next.AccountPrefs = p
		}
		if m.Hooks.ClearSessionKey != nil && next.AccountID != old.AccountID {
			m.helloChange++
			if old.PersistentHello && m.LockBusy.Get() {
				m.RevokePending()
				if m.Core.Status() == state.StatusLocked {
					m.Core.RevokeAuthAttempts()
				}
				m.LockBusy.Set(false)
			}
			m.Hooks.ClearSessionKey()
			hasHello := next.AccountID != "" && m.Hooks.HasPersistentHello != nil && m.Hooks.HasPersistentHello(next.AccountID)
			next.BiometricEnabled = hasHello || (!next.PersistentHello && next.BiometricEnabled)
			next.PersistentHello = hasHello
		}
		return next
	})
}

func (m *AppModel) SetShowTrayIcon(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.ShowTrayIcon = on
		if !on {
			p.HideDockIcon = false
		}
		return p
	})
	if !on && m.Hooks.SetDockVisible != nil {
		m.Hooks.SetDockVisible(true)
	}
	if m.Hooks.SetTrayVisible != nil {
		m.Hooks.SetTrayVisible(on)
	}
}

func clampWidth(v, lo, hi, def float32) float32 {
	if v <= 0 {
		return def
	}
	return min(max(v, lo), hi)
}

// ClampPaneWidths keeps both panes inside their bounds and leaves the detail pane at least MinDetailWidth of total.
func ClampPaneWidths(sidebar, list, total float32) (float32, float32) {
	sidebar = min(max(sidebar, MinSidebarWidth), MaxSidebarWidth)
	list = min(max(list, MinListWidth), MaxListWidth)
	if total <= 0 {
		return sidebar, list
	}
	if over := sidebar + list + MinDetailWidth - total; over > 0 {
		cut := min(over, list-MinListWidth)
		list -= cut
		over -= cut
		sidebar = max(sidebar-over, MinSidebarWidth)
	}
	return sidebar, list
}

func (m *AppModel) PersistPaneWidths() {
	sw, lw := m.SidebarW.Get(), m.ListW.Get()
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SidebarWidth, p.ListWidth = sw, lw
		return p
	})
}

// PreferredSnapshot selects the saved account, falling back to the newest valid file.
func PreferredSnapshot(accounts []AccountSnapshotMeta, id string) *AccountSnapshotMeta {
	for i := range accounts {
		if accounts[i].AccountID == id {
			return &accounts[i]
		}
	}
	if len(accounts) == 0 {
		return nil
	}
	return &accounts[0]
}

func (m *AppModel) SyncAccountMetaFromSnapshot() {
	id := m.Prefs.Get().AccountID
	var meta *AccountSnapshotMeta
	if m.Hooks.ListAccounts != nil {
		m.refreshAccounts()
		meta = PreferredSnapshot(m.Accounts(), id)
		if id != "" && meta != nil && meta.AccountID != id {
			return
		}
	} else if m.Hooks.DiscoverSnapshot != nil {
		meta = m.Hooks.DiscoverSnapshot(id)
	}
	m.ApplySnapshotMeta(meta)
}

func (m *AppModel) ApplySnapshotMeta(meta *AccountSnapshotMeta) {
	if meta == nil {
		return
	}
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		// Another account's vault, as after a logout: its server comes from
		// its trusted sign-in record, never from the editable snapshot.
		if trusted := m.Core.TrustedServerURL(meta.AccountID); meta.AccountID != p.AccountID && (trusted != "" || p.AccountID != "") {
			p.ServerURL = strings.TrimRight(trusted, "/")
		}
		p.AccountID = meta.AccountID
		if meta.Email != "" {
			p.Email = meta.Email
		}
		if meta.KDF != nil {
			p.KDF = meta.KDF
		}
		return p
	})
	if !meta.LastSyncAt.IsZero() {
		m.LastSync.Set(meta.LastSyncAt)
	}
	if !m.restartUnlockTried && m.restartUnlocking != nil {
		m.restartUnlocking.Set(m.LockState.Get() == state.StatusLocked && m.Hooks.Secrets != nil && m.Prefs.Get().AutoUnlockOnRestart)
	}
}

// EnsureDeviceID gives the app its device identifier on first launch and
// saves it, so the first sign-in already sends the identifier every later
// launch uses.
func EnsureDeviceID(prefs *core.Persisted[UserPrefs]) UserPrefs {
	p := prefs.Get()
	if p.DeviceID == "" {
		p.DeviceID = uuid.New()
		_ = prefs.Set(p)
	}
	return p
}
