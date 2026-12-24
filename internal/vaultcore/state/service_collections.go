package state

import (
	"context"
	"errors"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func (s *Service) SetCipherCollections(ctx context.Context, id string, collectionIDs []string) (*Cipher, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()
	local, err := o.collectionSource(id, false)
	if err != nil {
		return nil, err
	}
	defer o.endCollectionWrite(id)
	ids, err := o.collectionTargets(*local.OrganizationID, collectionIDs, local.CollectionIDs)
	if err != nil {
		return nil, err
	}
	key, err := o.itemKey(local.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	if _, _, err := o.currentSource(local, key); err != nil {
		return nil, err
	}
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.UpdateCipherCollections(ctx, tok, id, ids)
	})
	if err != nil {
		return nil, err
	}
	return o.commitOrganizationCipher(local, enc, key)
}

func (s *Service) ShareCipher(ctx context.Context, id, orgID string, collectionIDs []string) (*Cipher, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()
	local, err := o.collectionSource(id, true)
	if err != nil {
		return nil, err
	}
	defer o.endCollectionWrite(id)
	return o.writeOrganizationCipher(local, orgID, collectionIDs)
}

func (o *op) collectionSource(id string, personal bool) (*Cipher, error) {
	s := o.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if !o.currentLocked() {
		return nil, ErrLocked
	}
	c := s.ciphers[id]
	if c != nil && sameOrg(c.OrganizationID, nil) != personal {
		if personal {
			return nil, ErrOwnerChange
		}
		return nil, ErrNotOrganizationItem
	}
	full, err := s.collectionSourceFullLocked(c)
	if err != nil {
		return nil, err
	}
	if gen, busy := s.collectionWrites[id]; busy && gen == o.gen {
		return nil, ErrCipherChanged
	}
	if s.collectionWrites == nil {
		s.collectionWrites = make(map[string]uint64)
	}
	s.collectionWrites[id] = o.gen
	return cloneCipher(full), nil
}

func (o *op) endCollectionWrite(id string) {
	o.s.mu.Lock()
	defer o.s.mu.Unlock()
	if o.s.collectionWrites[id] == o.gen {
		delete(o.s.collectionWrites, id)
	}
}

// Collection changes have no revision precondition and need not bump
// revisionDate. Check both the revision and the links just before writing.
func (o *op) currentSource(local *Cipher, key *crypto.SymmetricKey) (*Cipher, []api.EncryptedAttachment, error) {
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.GetCipherDetails(ctx, tok, local.ID)
	})
	if errors.Is(err, api.ErrNotFound) {
		return nil, nil, ErrCipherNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if enc.ID != local.ID || enc.Type != local.Type || !sameOrg(enc.OrganizationID, local.OrganizationID) ||
		enc.RevisionDate == nil || !sameTime(enc.RevisionDate, local.RevisionDate) {
		return nil, nil, ErrCipherChanged
	}
	cur, err := decryptCipher(enc, key)
	if err != nil {
		return nil, nil, err
	}
	s := o.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !o.currentLocked() {
		return nil, nil, ErrLocked
	}
	if s.snapSeq != o.seq || cur.SealedKeyID != local.SealedKeyID {
		return nil, nil, ErrCipherChanged
	}
	if !sameOrg(cur.OrganizationID, nil) && !s.sameWritableLinksLocked(*cur.OrganizationID, local.CollectionIDs, cur.CollectionIDs) {
		return nil, nil, ErrCipherChanged
	}
	return cur, enc.Attachments, s.collectionSourceLocked(cur)
}

func (o *op) writeOrganizationCipher(c *Cipher, orgID string, collectionIDs []string) (*Cipher, error) {
	ids, err := o.collectionTargets(orgID, collectionIDs, nil)
	if err != nil {
		return nil, err
	}
	if !c.hasCipherBody() {
		return nil, ErrInvalidCipherBody
	}
	key, err := o.itemKey(&orgID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	var attachments []api.EncryptedAttachment
	if c.ID != "" {
		c, attachments, err = o.currentSource(c, o.userKey)
		if err != nil {
			return nil, err
		}
	}
	payload, err := o.organizationPayload(c, orgID, key, attachments)
	if err != nil {
		return nil, err
	}
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		if c.ID == "" {
			return o.client.CreateOrganizationCipher(ctx, tok, payload, ids)
		}
		return o.client.ShareCipher(ctx, tok, c.ID, payload, ids)
	})
	if err != nil {
		return nil, err
	}
	// Cloud returns CipherResponseModel, not CipherDetailsResponseModel.
	if enc.CollectionIDs == nil {
		enc.CollectionIDs = ids
	}
	return o.commitOrganizationCipher(c, enc, key)
}

func (o *op) organizationPayload(c *Cipher, orgID string, key *crypto.SymmetricKey, attachments []api.EncryptedAttachment) (*api.CipherPayload, error) {
	var itemKey *crypto.SymmetricKey
	var err error
	if c.ID != "" && c.Key != nil && *c.Key != "" {
		itemKey, err = o.cipherKey(c)
	} else {
		itemKey, err = crypto.GenerateSymmetricKey()
	}
	if err != nil {
		return nil, err
	}
	defer itemKey.Zero()
	raw := itemKey.Bytes()
	wrapped, err := crypto.EncryptBytes(raw[:], key)
	crypto.ZeroBytes(raw[:])
	if err != nil {
		return nil, err
	}
	cipherKey := wrapped.String()
	c.Key, c.OrganizationID, c.CollectionIDs = &cipherKey, &orgID, nil
	payload, err := encryptCipherFields(c, itemKey)
	if err != nil {
		return nil, err
	}
	if len(attachments) != 0 {
		payload.Attachments = make(map[string]string)
		payload.Attachments2 = make(map[string]api.AttachmentPayload)
		for _, a := range attachments {
			payload.Attachments[a.ID] = a.FileName
			payload.Attachments2[a.ID] = api.AttachmentPayload{FileName: a.FileName, Key: *a.Key, LastKnownRevisionDate: c.RevisionDate}
		}
	}
	o.s.mu.RLock()
	defer o.s.mu.RUnlock()
	if !o.currentLocked() {
		return nil, ErrLocked
	}
	if o.s.snapSeq != o.seq {
		return nil, ErrCipherChanged
	}
	userID := o.s.userID
	if userID == "" {
		return nil, ErrAccountIDUnknown
	}
	payload.EncryptedFor = &userID
	return payload, nil
}

func (o *op) commitOrganizationCipher(c *Cipher, enc *api.EncryptedCipher, key *crypto.SymmetricKey) (*Cipher, error) {
	id := c.ID
	var out *Cipher
	var err error
	if enc == nil {
		err = o.removeCipher(id, requireUnchanged)
		if !errors.Is(err, errSnapshotMoved) && !errors.Is(err, ErrLocked) {
			o.s.notifyUpdated()
		}
	} else {
		if enc.ID == "" || id != "" && id != enc.ID || c.Type != enc.Type || !sameOrg(c.OrganizationID, enc.OrganizationID) {
			return nil, ErrCipherChanged
		}
		id = enc.ID
		cur, decErr := decryptCipher(enc, key)
		if decErr != nil {
			return nil, decErr
		}
		if !cur.hasCipherBody() {
			return nil, ErrInvalidCipherBody
		}
		out, err = o.commitCipher(cur, enc, requireUnchanged)
	}
	if !errors.Is(err, errSnapshotMoved) {
		return out, err
	}
	ctx := context.WithValue(o.ctx, sessionGenKey{}, o.gen)
	err = o.s.sync(ctx, true)
	o.s.mu.RLock()
	defer o.s.mu.RUnlock()
	if !o.currentLocked() || errors.Is(err, ErrLocked) {
		return nil, ErrLocked
	}
	if err != nil {
		return out, &LocalCopyError{Cipher: cloneCipher(out), Err: err}
	}
	if synced := o.s.ciphers[id]; synced != nil {
		if full, err := o.s.decryptStoredCipherLocked(synced); err == nil {
			return full, nil
		}
	}
	return cloneCipher(out), nil
}
