package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type SyncStatus int

const (
	SyncIdle SyncStatus = iota
	SyncInProgress
	SyncOffline
	SyncAuthExpired
	// SyncPending: a sync fetched nothing it could apply, because changes
	// were committed meanwhile. One automatic retry follows.
	SyncPending
)

var scheduleSyncRetry = func(retry func()) { time.AfterFunc(2*time.Second, retry) }

type VaultCounts struct {
	All            int
	Favorites      int
	Trash          int
	Archive        int
	NoFolder       int
	Login          int
	Card           int
	Identity       int
	SecureNote     int
	SSHKey         int
	BankAccount    int
	DriversLicense int
	Passport       int
	ByFolder       map[string]int
	ByCollection   map[string]int
}

func (m *AppModel) SyncNow(silent bool) {
	m.syncNow(silent, true)
}

func (m *AppModel) syncNow(silent, retryDeferred bool) {
	if m.LockState.Get() != state.StatusUnlocked || m.SyncState.Get() == SyncInProgress {
		return
	}
	attempt := m.Core.AuthAttempt()
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	m.SyncState.Set(SyncInProgress)
	go func() {
		defer cancel()
		err := m.Core.SyncNow(ctx)
		m.Scope.Post(func() {
			if attempt != m.Core.AuthAttempt() {
				return
			}
			if m.LockState.Get() != state.StatusUnlocked {
				m.SyncState.Set(SyncIdle)
				return
			}
			if err != nil {
				switch {
				case errors.Is(err, state.ErrSyncDeferred):
					m.SyncState.Set(SyncPending)
					m.RefreshVaultData()
					if retryDeferred {
						gen := m.LockGeneration()
						scheduleSyncRetry(func() {
							m.Scope.Post(func() {
								if m.StillUnlocked(gen) && m.SyncState.Get() == SyncPending {
									m.syncNow(true, false)
								}
							})
						})
					}
				case errors.Is(err, state.ErrSignInRequired):
					m.SyncState.Set(SyncAuthExpired)
					m.LocalOnly.Set(true)
				case errors.Is(err, api.ErrUnauthorized):
					m.SyncState.Set(SyncAuthExpired)
					if !silent {
						m.ShowToast(ui.ToastWarning, locales.SessionExpired(m.Scope), locales.SessionExpiredToastDetail(m.Scope))
					}
				case errors.Is(err, api.ErrNetworkOffline):
					m.SyncState.Set(SyncOffline)
					if !silent {
						m.ShowToast(ui.ToastWarning, locales.Offline(m.Scope), locales.OfflineToastDetail(m.Scope))
					}
				default:
					m.SyncState.Set(SyncOffline)
					if !silent {
						m.ShowToast(ui.ToastError, locales.SyncFailed(m.Scope), m.errorText(err))
					}
				}
				return
			}
			m.SyncState.Set(SyncIdle)
			m.LastSync.Set(time.Now())
			m.RefreshVaultData()
			if !silent {
				m.ShowToast(ui.ToastSuccess, locales.VaultSynced(m.Scope), "")
			}
		})
	}()
}

func (m *AppModel) RefreshVaultData() {
	m.cancelItemDrag()
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.LocalOnly.Set(m.Core.LocalOnly())
	if f := m.Hooks.Favicons; f != nil {
		f.SetOffline(m.LocalOnly.GetUntracked())
	}
	m.CredentialsNotSaved.Set(m.Core.CredentialsNotSaved())
	m.Folders.Set(m.Core.Folders())
	m.Organizations.Set(m.Core.Organizations())
	m.Collections.Set(m.Core.Collections())
	ciphers := m.Core.AllCiphers()
	m.AllCounts.Set(countVaultItems(ciphers))
	m.RefreshFilteredList()
	m.vaultRev.Set(m.vaultRev.GetUntracked() + 1)

	selID := m.SelectedID.Get()
	if selID != "" {
		if c, err := m.Core.GetCipher(selID); err == nil {
			if d := m.EditDraft.Get(); d != nil && d.ID == selID && m.PasswordHidden(c) {
				m.ReleaseSecureInput()
				m.discardDraft()
			}
			m.ActiveCipher.Set(c)
		} else {
			m.SelectedID.Set("")
			m.ActiveCipher.Set(nil)
		}
	}
}

func countVaultItems(ciphers []*state.Cipher) VaultCounts {
	counts := VaultCounts{
		ByFolder:     make(map[string]int),
		ByCollection: make(map[string]int),
	}
	for _, item := range ciphers {
		// Trash takes precedence over Archive, as in state.matchesFilter.
		if item.DeletedDate != nil {
			counts.Trash++
			continue
		}
		if item.ArchivedDate != nil {
			counts.Archive++
			continue
		}
		counts.All++
		for _, id := range item.CollectionIDs {
			counts.ByCollection[id]++
		}
		if item.Favorite {
			counts.Favorites++
		}
		if item.FolderID == nil || *item.FolderID == "" {
			counts.NoFolder++
		} else {
			counts.ByFolder[*item.FolderID]++
		}
		switch item.Type {
		case api.CipherTypeLogin:
			counts.Login++
		case api.CipherTypeCard:
			counts.Card++
		case api.CipherTypeIdentity:
			counts.Identity++
		case api.CipherTypeSecureNote:
			counts.SecureNote++
		case api.CipherTypeSSHKey:
			counts.SSHKey++
		case api.CipherTypeBankAccount:
			counts.BankAccount++
		case api.CipherTypeDriversLicense:
			counts.DriversLicense++
		case api.CipherTypePassport:
			counts.Passport++
		}
	}
	return counts
}

func (m *AppModel) RefreshFilteredList() {
	if m.LockState.Get() != state.StatusUnlocked {
		m.FilteredItems.Replace(nil)
		return
	}
	m.FilteredItems.Replace(SortItems(m.Core.Search(m.SearchQuery.Get(), m.EffectiveSearchFilter()), m.Prefs.Get().ListSort))
	m.pruneSelection()
}

// SearchIsGlobal reports whether a non-empty query searches the whole vault rather than the selected sidebar section.
func (m *AppModel) SearchIsGlobal() bool {
	return m.SearchScoped() && m.SearchAll.Get()
}

// SearchScoped reports whether a query is typed while a section other than
// All Items is selected, so it can search that section or the whole vault.
func (m *AppModel) SearchScoped() bool {
	f := m.SidebarFilter.Get()
	return strings.TrimSpace(m.SearchQuery.Get()) != "" && f.Category != state.FilterTrash && f.Category != state.FilterArchive && !IsAllItemsFilter(f)
}

func IsAllItemsFilter(f state.SearchFilter) bool {
	return f.Category == state.FilterAll && f.FolderID == "" && f.Type == nil && f.CollectionID == "" && f.OrganizationID == ""
}

func (m *AppModel) cipherCollections(c *state.Cipher) []state.Collection {
	if c == nil || len(c.CollectionIDs) == 0 {
		return nil
	}
	var out []state.Collection
	for _, col := range m.Collections.Get() {
		if slices.Contains(c.CollectionIDs, col.ID) {
			out = append(out, col)
		}
	}
	return out
}

func (m *AppModel) OrganizationName(id *string) string {
	if id == nil {
		return ""
	}
	for _, o := range m.Organizations.Get() {
		if o.ID == *id {
			return o.Name
		}
	}
	return ""
}

func (m *AppModel) effectiveAccess(c *state.Cipher) (readOnly, hidePassword bool) {
	if c == nil {
		return false, false
	}
	return state.EffectiveAccess(c, func(id string) (state.Collection, bool) {
		for _, col := range m.Collections.Get() {
			if col.ID == id {
				return col, true
			}
		}
		return state.Collection{}, false
	})
}

func (m *AppModel) CipherReadOnly(c *state.Cipher) bool {
	readOnly, _ := m.effectiveAccess(c)
	return readOnly
}

func (m *AppModel) PasswordHidden(c *state.Cipher) bool {
	_, hidden := m.effectiveAccess(c)
	return hidden
}

func (m *AppModel) EffectiveSearchFilter() state.SearchFilter {
	if m.SearchIsGlobal() {
		return state.SearchFilter{Category: state.FilterAll}
	}
	return m.SidebarFilter.Get()
}

func (m *AppModel) SetSearchAll(on bool) {
	changed := on != m.SearchAll.Get()
	m.Scope.Batch(func() {
		m.clearMultiSelection()
		m.SearchAll.Set(on)
		m.RefreshFilteredList()
		if changed {
			m.itemListRef.ScrollTo(core.Point{}, false)
		}
	})
}

// FocusSearch focuses the vault search field. When the caller has
// just switched to the vault route the list pane is not mounted yet,
// so the focus is taken when the field first lays out (see
// listSearchBar).
func (m *AppModel) FocusSearch() {
	if _, mounted := m.SearchRef.Frame(); mounted {
		m.SearchRef.Focus()
		return
	}
	m.pendingSearchFocus = true
}

func (m *AppModel) SetSearchQuery(q string) {
	m.ResetIdleTimer()
	previous := m.SearchQuery.Get()
	changed := q != previous
	var offset core.Point
	if strings.TrimSpace(previous) == "" && strings.TrimSpace(q) != "" {
		m.preSearchOffset = core.Point{}
		if _, mounted := m.itemListRef.Frame(); mounted {
			m.preSearchOffset = m.itemListOffset
		}
	}
	if strings.TrimSpace(q) == "" && strings.TrimSpace(previous) != "" {
		offset = m.preSearchOffset
		m.preSearchOffset = core.Point{}
	}
	m.Scope.Batch(func() {
		if strings.TrimSpace(q) != "" && m.Route.Get() != RouteVault {
			m.Route.Set(RouteVault)
		}
		if strings.TrimSpace(q) == "" {
			m.SearchAll.Set(false)
		}
		if changed {
			m.clearMultiSelection()
		}
		m.SearchQuery.Set(q)
		m.RefreshFilteredList()
		if changed {
			if _, mounted := m.itemListRef.Frame(); mounted {
				m.itemListRef.ScrollTo(offset, false)
			} else if m.Route.Get() == RouteVault {
				m.pendingListOffset = offset
			}
		}
	})
}

func (m *AppModel) SetSidebarFilter(f state.SearchFilter) {
	m.ResetIdleTimer()
	m.Scope.Batch(func() {
		m.Route.Set(RouteVault)
		m.applySidebarFilter(f)
	})
}

func (m *AppModel) applySidebarFilter(f state.SearchFilter) {
	m.clearMultiSelection()
	changed := !filterEqual(f, m.SidebarFilter.Get())
	if changed {
		m.preSearchOffset = core.Point{}
	}
	if (changed || m.SearchAll.Get()) && strings.TrimSpace(m.SearchQuery.Get()) != "" {
		m.itemListRef.ScrollTo(core.Point{}, false)
	}
	m.SidebarFilter.Set(f)
	m.SearchAll.Set(false)
	m.RefreshFilteredList()
}
