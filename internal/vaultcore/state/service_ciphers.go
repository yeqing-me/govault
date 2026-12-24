package state

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func (s *Service) SaveCipher(ctx context.Context, c *Cipher) (*Cipher, error) {
	if c == nil {
		return nil, ErrCipherNotFound
	}
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()

	c = cloneCipher(c)
	s.mu.RLock()
	premium := s.premium
	s.mu.RUnlock()
	if c.ID == "" && c.ArchivedDate != nil && !premium {
		// Creating an archived item, as an import can, needs premium like
		// archiving does; without it the item is created in the vault.
		c.ArchivedDate = nil
	}
	if c.ID == "" && c.OrganizationID != nil && *c.OrganizationID != "" {
		return o.writeOrganizationCipher(c, *c.OrganizationID, c.CollectionIDs)
	}
	if c.ID != "" {
		existing, err := o.editableCipher(c.ID)
		if err != nil && !errors.Is(err, ErrCipherNotFound) {
			return nil, err
		}
		// The archive is per user and changes without touching the item's
		// revision, so a draft may carry a stale archive date. Every update
		// takes the server's current one, also for an item gone from this
		// device; the draft's revision still guards the content.
		cur, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
			return o.client.GetCipher(ctx, tok, c.ID)
		})
		if errors.Is(err, api.ErrNotFound) {
			return nil, ErrCipherNotFound
		}
		if err != nil {
			return nil, err
		}
		if !sameOrg(c.OrganizationID, cur.OrganizationID) || (existing != nil && !sameOrg(existing.OrganizationID, cur.OrganizationID)) {
			return nil, ErrOwnerChange
		}
		if c.Type != cur.Type {
			return nil, ErrInvalidCipherBody
		}
		s.noteArchiveEvidence(cur)
		c.ArchivedDate = cloneTimePtr(cur.ArchivedDate)
		if cur.ArchivedDate != nil && !premium && cur.Favorite != c.Favorite {
			return nil, ErrPremiumRequired
		}
		if existing != nil {
			recordPasswordChange(existing, c, time.Now().UTC())
			c.CollectionIDs = existing.CollectionIDs
		}
	}
	key, err := o.itemKey(c.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()

	payload, err := encryptCipherPayload(c, key)
	if err != nil {
		return nil, err
	}
	userID, err := o.serverUserID()
	if err != nil {
		return nil, err
	}
	payload.EncryptedFor = &userID

	encResp, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		if c.ID == "" {
			return o.client.CreateCipher(ctx, tok, payload)
		}
		return o.client.UpdateCipher(ctx, tok, c.ID, payload)
	})
	if err != nil {
		return nil, err
	}

	if encResp.Type != c.Type {
		return nil, ErrInvalidCipherBody
	}
	if !sameOrg(encResp.OrganizationID, c.OrganizationID) {
		return nil, ErrOwnerChange
	}
	decrypted, err := decryptCipher(encResp, key)
	if err != nil {
		return nil, err
	}
	if len(decrypted.CollectionIDs) == 0 {
		decrypted.CollectionIDs = append([]string(nil), c.CollectionIDs...)
	}
	return o.commitCipher(decrypted, encResp, mergeLatest)
}

// commitCipher publishes a server change in memory and in the encrypted
// snapshot. A LocalCopyError also carries the committed item.
func (o *op) commitCipher(decrypted *Cipher, enc *api.EncryptedCipher, policy snapshotPolicy) (*Cipher, error) {
	// The copies are taken before decrypted is published: once it is in
	// s.ciphers, other operations change it under s.mu.
	out := cloneCipher(decrypted)
	stored := *enc
	if stored.CollectionIDs == nil {
		stored.CollectionIDs = append([]string(nil), decrypted.CollectionIDs...)
	}
	raw, err := json.Marshal(&stored)
	if err != nil {
		return nil, err
	}
	light := lightenCipher(decrypted, raw)
	err = o.updateSnapshot(policy, replaceSnapshotCipher(&stored), func() {
		o.s.ciphers[decrypted.ID] = light
		if enc.ReportsArchive() {
			o.s.archiveKnown, o.s.archiveAbsent = true, false
		}
	})
	if errors.Is(err, ErrLocked) {
		if policy == mergeLatest {
			return nil, ErrLocked
		}
		return nil, err
	}
	if policy == requireUnchanged && errors.Is(err, errSnapshotMoved) {
		return out, err
	}
	o.s.notifyUpdated()
	if lc := (*LocalCopyError)(nil); errors.As(err, &lc) {
		lc.Cipher = cloneCipher(out)
		return out, lc
	}
	return out, err
}

func (s *Service) SoftDeleteCipher(ctx context.Context, id string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	if _, err := o.editableCipher(id); err != nil {
		return err
	}

	_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.SoftDeleteCipher(ctx, tok, id)
	})
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	err = o.updateSnapshot(mergeLatest, func(resp *api.SyncResponse) {
		for i := range resp.Ciphers {
			if resp.Ciphers[i].ID == id {
				resp.Ciphers[i].DeletedDate = &now
			}
		}
	}, func() {
		if c, ok := s.ciphers[id]; ok {
			c.DeletedDate = &now
		}
	})
	s.notifyUpdated()
	return err
}

// moveBatch is the most IDs Bitwarden's cloud takes in one move.
const moveBatch = 500

// MoveCiphers puts the items of ids in folderID, or in no folder for nil,
// then syncs, also after a failed batch, as the batches before it moved.
func (s *Service) MoveCiphers(ctx context.Context, ids []string, folderID *string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	var moveErr error
	for start := 0; start < len(ids) && moveErr == nil; start += moveBatch {
		batch := ids[start:min(start+moveBatch, len(ids))]
		_, moveErr = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
			return struct{}{}, o.client.MoveCiphers(ctx, tok, batch, folderID)
		})
	}
	err = s.sync(ctx, true)
	s.notifyUpdated()
	if errors.Is(err, ErrSyncDeferred) {
		err = nil
	}
	if moveErr != nil {
		return moveErr
	}
	return err
}

func (s *Service) RestoreCipher(ctx context.Context, id string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	if _, err := o.editableCipher(id); err != nil {
		return err
	}

	encResp, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.RestoreCipher(ctx, tok, id)
	})
	if err != nil {
		return err
	}

	key, err := o.itemKey(encResp.OrganizationID)
	if err != nil {
		return err
	}
	defer key.Zero()
	decrypted, err := decryptCipher(encResp, key)
	if err != nil {
		return err
	}
	s.mu.RLock()
	if prev := s.ciphers[decrypted.ID]; prev != nil && len(decrypted.CollectionIDs) == 0 {
		decrypted.CollectionIDs = append([]string(nil), prev.CollectionIDs...)
	}
	s.mu.RUnlock()
	_, err = o.commitCipher(decrypted, encResp, mergeLatest)
	return err
}

func (s *Service) HardDeleteCipher(ctx context.Context, id string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	if _, err := o.editableCipher(id); err != nil {
		return err
	}

	_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.HardDeleteCipher(ctx, tok, id)
	})
	if err != nil {
		return err
	}

	err = o.removeCipher(id, mergeLatest)
	s.notifyUpdated()
	return err
}

func (o *op) removeCipher(id string, policy snapshotPolicy) error {
	return o.updateSnapshot(policy, func(resp *api.SyncResponse) {
		resp.Ciphers = slices.DeleteFunc(resp.Ciphers, func(c api.EncryptedCipher) bool { return c.ID == id })
	}, func() { delete(o.s.ciphers, id) })
}

// TrashSelection lists the items in Trash the user may delete, with the
// revisions an Empty Trash confirmation is bound to.
func (s *Service) TrashSelection() TrashSelection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sel := TrashSelection{AccountID: s.accountID}
	if s.status != StatusUnlocked {
		return sel
	}
	for id, c := range s.ciphers {
		switch {
		case c.DeletedDate == nil:
		case s.effectiveReadOnlyLocked(c):
			sel.ReadOnly++
		default:
			sel.Items = append(sel.Items, TrashItem{ID: id, RevisionDate: cloneTimePtr(c.RevisionDate)})
		}
	}
	slices.SortFunc(sel.Items, func(a, b TrashItem) int { return strings.Compare(a.ID, b.ID) })
	return sel
}

// EmptyTrash permanently deletes the items sel lists, which the user
// confirmed, then resyncs. Each item is fetched first and kept (Skipped)
// unless the server still has it in Trash at the confirmed revision.
func (s *Service) EmptyTrash(ctx context.Context, sel TrashSelection) (TrashResult, error) {
	res := TrashResult{ReadOnly: sel.ReadOnly}
	o, err := s.beginOp(ctx)
	if err != nil {
		return res, err
	}
	defer o.end()
	if o.accountID != sel.AccountID {
		return res, ErrAccountChanged
	}

	var errs []error
	for _, item := range sel.Items {
		cur, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
			return o.client.GetCipher(ctx, tok, item.ID)
		})
		if errors.Is(err, api.ErrNotFound) {
			res.Skipped++
			continue
		}
		if err == nil && (cur.DeletedDate == nil || !sameTime(cur.RevisionDate, item.RevisionDate) || (cur.Edit != nil && !*cur.Edit)) {
			res.Skipped++
			continue
		}
		if err == nil {
			// The server deletes unconditionally: a restore between this check and the delete is still lost.
			_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
				return struct{}{}, o.client.HardDeleteCipher(ctx, tok, item.ID)
			})
		}
		if err != nil {
			errs = append(errs, err)
			if errors.Is(err, ErrLocked) || o.ctx.Err() != nil {
				break
			}
			continue
		}
		res.Deleted++
		if err := o.removeCipher(item.ID, mergeLatest); err != nil {
			errs = append(errs, err)
		}
	}
	if res.Deleted > 0 || res.Skipped > 0 {
		if err := s.sync(ctx, true); err != nil && !errors.Is(err, ErrLocked) && !errors.Is(err, ErrSyncDeferred) {
			errs = append(errs, err)
		}
		s.notifyUpdated()
	}
	return res, errors.Join(errs...)
}

func sameTime(a, b *time.Time) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Equal(*b))
}

func (s *Service) Folders() []Folder {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked {
		return nil
	}
	out := make([]Folder, 0, len(s.folders))
	for _, f := range s.folders {
		out = append(out, Folder{
			ID:           f.ID,
			Name:         f.Name,
			RevisionDate: cloneTimePtr(f.RevisionDate),
			Extra:        cloneExtra(f.Extra),
		})
	}
	slices.SortFunc(out, func(a, b Folder) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func (s *Service) SaveFolder(ctx context.Context, f *Folder) (*Folder, error) {
	if f == nil {
		return nil, ErrFolderNotFound
	}
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()

	encName, err := crypto.EncryptString(f.Name, o.userKey)
	if err != nil {
		return nil, err
	}

	encResp, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedFolder, error) {
		if f.ID == "" {
			return o.client.CreateFolder(ctx, tok, encName)
		}
		return o.client.UpdateFolder(ctx, tok, f.ID, encName)
	})
	if err != nil {
		return nil, err
	}

	decrypted, err := decryptFolder(encResp, o.userKey)
	if err != nil {
		return nil, err
	}

	err = o.updateSnapshot(mergeLatest, func(resp *api.SyncResponse) {
		for i := range resp.Folders {
			if resp.Folders[i].ID == encResp.ID {
				resp.Folders[i] = *encResp
				return
			}
		}
		resp.Folders = append(resp.Folders, *encResp)
	}, func() { s.folders[decrypted.ID] = decrypted })
	if errors.Is(err, ErrLocked) {
		return nil, ErrLocked
	}
	s.notifyUpdated()
	cp := decrypted
	return &cp, err
}

func (s *Service) DeleteFolder(ctx context.Context, id string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()

	_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.DeleteFolder(ctx, tok, id)
	})
	if err != nil {
		return err
	}

	err = o.updateSnapshot(mergeLatest, func(resp *api.SyncResponse) {
		resp.Folders = slices.DeleteFunc(resp.Folders, func(f api.EncryptedFolder) bool { return f.ID == id })
		for i := range resp.Ciphers {
			if f := resp.Ciphers[i].FolderID; f != nil && *f == id {
				resp.Ciphers[i].FolderID = nil
			}
		}
	}, func() {
		delete(s.folders, id)
		for _, c := range s.ciphers {
			if c.FolderID != nil && *c.FolderID == id {
				c.FolderID = nil
			}
		}
	})
	s.notifyUpdated()
	return err
}

// noteArchiveEvidence records that the server supports Archive when a
// cipher it returns reports archivedDate.
func (s *Service) noteArchiveEvidence(enc *api.EncryptedCipher) {
	if enc == nil || !enc.ReportsArchive() {
		return
	}
	s.mu.Lock()
	s.archiveKnown, s.archiveAbsent = true, false
	s.mu.Unlock()
}

// CanArchive reports whether the account may archive items: Bitwarden
// makes Archive a premium feature, from a personal or organization plan
// (Vaultwarden gives every account premium). Unarchiving is always
// allowed, so items archived before premium ended can come back.
func (s *Service) CanArchive() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == StatusUnlocked && s.premium
}

// ArchiveCipher moves an item to the user's Archive. Like a favorite, the
// archive is per user, so read-only organization items can be archived
// too; items in Trash cannot.
func (s *Service) ArchiveCipher(ctx context.Context, id string) error {
	return s.setArchived(ctx, id, true)
}

// UnarchiveCipher moves an item from the Archive back to the vault.
func (s *Service) UnarchiveCipher(ctx context.Context, id string) error {
	return s.setArchived(ctx, id, false)
}

func (s *Service) setArchived(ctx context.Context, id string, archive bool) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	// Copied under the lock: a trash or sync may change the cipher once
	// it is released.
	s.mu.RLock()
	c, premium, known := s.ciphers[id], s.premium, s.archiveKnown
	var exists, deleted, archived bool
	var prevCollections []string
	if c != nil {
		exists, deleted, archived = true, c.DeletedDate != nil, c.ArchivedDate != nil
		prevCollections = slices.Clone(c.CollectionIDs)
	}
	s.mu.RUnlock()
	switch {
	case !exists:
		return ErrCipherNotFound
	case deleted:
		return ErrCipherInTrash
	case archived == archive:
		return nil
	case archive && !premium:
		return ErrPremiumRequired
	}

	encResp, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		if archive {
			return o.client.ArchiveCipher(ctx, tok, id)
		}
		return o.client.UnarchiveCipher(ctx, tok, id)
	})
	if err == api.ErrNotFound {
		// A plain 404 is ambiguous: a server without Archive, or one that
		// applied the change but will not send this item back. A sync shows
		// which.
		if serr := s.sync(o.ctx, true); serr != nil && !errors.Is(serr, ErrSyncDeferred) {
			return serr
		}
		s.mu.RLock()
		now, known, absent := s.ciphers[id], s.archiveKnown || known, s.archiveAbsent
		s.mu.RUnlock()
		switch {
		case now != nil && (now.ArchivedDate != nil) == archive:
			return nil
		case absent && !known:
			// Only a server that sent ciphers without archivedDate is
			// known to lack Archive; no evidence either way is no proof.
			return ErrArchiveUnsupported
		}
		return ErrArchiveNotConfirmed
	}
	if err != nil {
		return err
	}
	key, err := o.itemKey(encResp.OrganizationID)
	if err != nil {
		return err
	}
	defer key.Zero()
	decrypted, err := decryptCipher(encResp, key)
	if err != nil {
		return err
	}
	if len(decrypted.CollectionIDs) == 0 {
		decrypted.CollectionIDs = prevCollections
	}
	// Commit only over the vault the request started from. Anything that
	// changed it meanwhile, such as a sync that removed the item, wins:
	// the response is dropped and a sync shows the result.
	if _, err := o.commitCipher(decrypted, encResp, requireUnchanged); errors.Is(err, errSnapshotMoved) {
		if serr := s.sync(o.ctx, true); serr != nil && !errors.Is(serr, ErrSyncDeferred) {
			return serr
		}
		return nil
	} else if err != nil {
		return err
	}
	return nil
}

const maxPasswordHistory = 5

func recordPasswordChange(existing, updated *Cipher, now time.Time) {
	if existing.Login == nil || updated.Login == nil {
		return
	}
	old := existing.Login.Password
	if old == "" || old == updated.Login.Password {
		return
	}
	history := updated.PasswordHistory
	if history == nil {
		history = existing.PasswordHistory
	}
	next := make([]PasswordHistoryEntry, 0, maxPasswordHistory)
	next = append(next, PasswordHistoryEntry{Password: old, LastUsedDate: now})
	for _, h := range history {
		if len(next) == maxPasswordHistory {
			break
		}
		next = append(next, h)
	}
	updated.PasswordHistory = next
	updated.Login.PasswordRevisionDate = &now
}

func sameOrg(a, b *string) bool {
	av, bv := "", ""
	if a != nil {
		av = *a
	}
	if b != nil {
		bv = *b
	}
	return av == bv
}
