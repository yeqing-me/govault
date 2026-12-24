package ui

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type FolderModal struct {
	Open     bool
	FolderID string
	Name     string
}

func (m *AppModel) ToggleFavorite() {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || c.DeletedDate != nil || m.SyncState.Get() == SyncOffline {
		return
	}
	cp := *c
	cp.Favorite = !cp.Favorite
	gen := m.LockGeneration()
	go func() {
		saved, err := m.Core.SaveCipher(context.Background(), &cp)
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				m.ShowToast(ui.ToastError, locales.UpdateFailed(m.Scope), m.errorText(err))
				return
			}
			m.applyCipherUpdate(saved)
			if lc != nil {
				m.ShowLocalCopyWarning(locales.FavoriteUpdated(m.Scope))
			}
		})
	}()
}

func (m *AppModel) SoftDeleteActive() {
	c := m.ActiveCipher.Get()
	if c == nil || m.SyncState.Get() == SyncOffline || m.CipherReadOnly(c) || m.TrashBusy.Get() {
		return
	}
	id := c.ID
	gen := m.LockGeneration()
	m.TrashBusy.Set(true)
	go func() {
		err := m.Core.SoftDeleteCipher(context.Background(), id)
		m.Scope.Post(func() {
			if m.LockGeneration() != gen {
				return
			}
			m.TrashBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			if err != nil {
				m.ShowToast(ui.ToastError, locales.MoveToTrashFailed(m.Scope), m.errorText(err))
				return
			}
			if m.SelectedID.Get() == id {
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
			}
			m.RefreshVaultData()
			m.ShowToast(ui.ToastInfo, locales.MovedToTrash(m.Scope), "")
		})
	}()
}

// CanFavorite reports whether c may change its favorite: Bitwarden hides
// it on archived items once the account can no longer archive.
func (m *AppModel) CanFavorite(c *state.Cipher) bool {
	return c == nil || c.ArchivedDate == nil || m.Core.CanArchive()
}

// CanArchiveItem reports whether c can go to the Archive now: an item not in
// Trash or the Archive, for an account with Archive (premium).
func (m *AppModel) CanArchiveItem(c *state.Cipher) bool {
	return c != nil && c.DeletedDate == nil && c.ArchivedDate == nil && m.Core.CanArchive() && m.SyncState.Get() != SyncOffline
}

// CanUnarchiveItem reports whether c can leave the Archive. Unlike
// archiving it needs no premium, so items archived before premium ended
// can come back.
func (m *AppModel) CanUnarchiveItem(c *state.Cipher) bool {
	return c != nil && c.DeletedDate == nil && c.ArchivedDate != nil && m.SyncState.Get() != SyncOffline
}

// ArchiveActive moves the selected item to the Archive, or back with
// archive false.
//
// A protected item asks for the master password first, as Bitwarden does
// for both, and the change applies only to the item it was asked for, in
// the session it was asked in.
func (m *AppModel) ArchiveActive(cx *core.Scope, archive bool) {
	c := m.ActiveCipher.Get()
	if (archive && !m.CanArchiveItem(c)) || (!archive && !m.CanUnarchiveItem(c)) {
		return
	}
	id := c.ID
	action := RepromptArchiveItem
	if !archive {
		action = RepromptUnarchiveItem
	}
	m.GateReprompt(cx, c, action, func() {
		if cur := m.ActiveCipher.Get(); cur == nil || cur.ID != id {
			return
		}
		m.setArchived(id, archive)
	})
}

func (m *AppModel) setArchived(id string, archive bool) {
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	go func() {
		defer cancel()
		var err error
		if archive {
			err = m.Core.ArchiveCipher(ctx, id)
		} else {
			err = m.Core.UnarchiveCipher(ctx, id)
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			if err != nil && !errors.As(err, &lc) {
				title := locales.ArchiveFailed(m.Scope)
				if !archive {
					title = locales.UnarchiveFailed(m.Scope)
				}
				m.ShowToast(ui.ToastError, title, m.errorText(err))
				return
			}
			m.RefreshVaultData()
			title := locales.ItemArchived(m.Scope)
			if !archive {
				title = locales.ItemUnarchived(m.Scope)
			}
			if lc != nil {
				m.ShowLocalCopyWarning(title)
				return
			}
			m.ShowToast(ui.ToastSuccess, title, "")
		})
	}()
}

func (m *AppModel) RestoreActive() {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || m.SyncState.Get() == SyncOffline {
		return
	}
	id := c.ID
	go func() {
		err := m.Core.RestoreCipher(context.Background(), id)
		m.Scope.Post(func() {
			if err != nil {
				m.ShowToast(ui.ToastError, locales.RestoreFailed(m.Scope), m.errorText(err))
				return
			}
			m.SelectedID.Set("")
			m.ActiveCipher.Set(nil)
			m.RefreshVaultData()
			m.ShowToast(ui.ToastSuccess, locales.ItemRestored(m.Scope), "")
		})
	}()
}

func (m *AppModel) HardDeleteActive(cx *core.Scope) {
	c := m.ActiveCipher.Get()
	if c == nil || m.CipherReadOnly(c) || m.SyncState.Get() == SyncOffline {
		return
	}
	id := c.ID
	name := c.Name
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DeletePermanentlyTitle(m.Scope),
		Message: locales.DeletePermanentlyMessage(m.Scope, name),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.DeletePermanently(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 {
			return
		}
		go func() {
			err := m.Core.HardDeleteCipher(context.Background(), id)
			m.Scope.Post(func() {
				if err != nil {
					m.ShowToast(ui.ToastError, locales.DeleteFailed(m.Scope), m.errorText(err))
					return
				}
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
				m.RefreshVaultData()
				m.ShowToast(ui.ToastInfo, locales.PermanentlyDeleted(m.Scope), "")
			})
		}()
	})
}

func (m *AppModel) OpenNewFolderModal() {
	m.FolderError.Set("")
	m.FolderDialog.Set(FolderModal{Open: true})
}

func (m *AppModel) OpenRenameFolderModal(f state.Folder) {
	m.FolderError.Set("")
	m.FolderDialog.Set(FolderModal{Open: true, FolderID: f.ID, Name: f.Name})
}

func (m *AppModel) SaveFolderModal() {
	dlg := m.FolderDialog.Get()
	name := strings.TrimSpace(dlg.Name)
	if name == "" {
		m.FolderError.Set(locales.FolderNameRequired(m.Scope))
		return
	}
	if m.FolderBusy.Get() {
		return
	}
	m.FolderBusy.Set(true)
	m.FolderError.Set("")
	f := &state.Folder{ID: dlg.FolderID, Name: name}
	go func() {
		_, err := m.Core.SaveFolder(context.Background(), f)
		m.Scope.Post(func() {
			m.FolderBusy.Set(false)
			if err != nil {
				m.FolderError.Set(m.errorText(err))
				return
			}
			m.FolderDialog.Set(FolderModal{})
			m.RefreshVaultData()
			m.ShowToast(ui.ToastSuccess, locales.FolderSaved(m.Scope), "")
		})
	}()
}

func (m *AppModel) DeleteFolder(cx *core.Scope, f state.Folder) {
	cx.ShowAlert(core.AlertConfig{
		Title:   locales.DeleteFolderTitle(m.Scope),
		Message: locales.DeleteFolderMessage(m.Scope, f.Name),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
			{Label: locales.DeleteFolder(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 {
			return
		}
		go func() {
			err := m.Core.DeleteFolder(context.Background(), f.ID)
			m.Scope.Post(func() {
				if err != nil {
					m.ShowToast(ui.ToastError, locales.DeleteFolderFailed(m.Scope), m.errorText(err))
					return
				}
				cur := m.SidebarFilter.Get()
				if cur.FolderID == f.ID {
					m.applySidebarFilter(state.SearchFilter{Category: state.FilterAll})
				}
				m.RefreshVaultData()
				m.ShowToast(ui.ToastInfo, locales.FolderDeleted(m.Scope), "")
			})
		}()
	})
}

// CopySecretValue copies secret, concealed where the platform can, and
// shows copiedTitle, such as “Password copied”.
func (m *AppModel) CopySecretValue(copiedTitle, secret string) {
	if secret == "" {
		return
	}
	m.ResetIdleTimer()
	secs := m.Prefs.Get().ClipboardClearSeconds
	clearAfter := time.Duration(secs) * time.Second
	var concealed bool
	if m.Hooks.CopySecret != nil {
		var err error
		concealed, err = m.Hooks.CopySecret(secret, clearAfter)
		if err != nil {
			m.ShowToast(ui.ToastError, locales.CopyFailed(m.Scope), m.errorText(err))
			return
		}
	} else {
		m.Scope.SetClipboard(secret, core.ClipboardOptions{Sensitive: true, Expire: clearAfter})
	}
	desc := ""
	if secs > 0 {
		if concealed {
			desc = locales.ClearsInConcealed(m.Scope, secs)
		} else {
			desc = locales.ClearsIn(m.Scope, secs)
		}
	} else if concealed {
		desc = locales.ConcealedFromHistory(m.Scope)
	}
	m.ShowToast(ui.ToastSuccess, copiedTitle, desc)
}

func (m *AppModel) CopyPlainValue(copiedTitle, text string) {
	if text == "" {
		return
	}
	m.ResetIdleTimer()
	if m.Hooks.CopyPlain != nil {
		m.Hooks.CopyPlain(text)
	} else {
		m.Scope.SetClipboard(text)
	}
	m.ShowToast(ui.ToastInfo, copiedTitle, "")
}
