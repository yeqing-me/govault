package state

import (
	"errors"
	"maps"
	"slices"

	"github.com/txchen/govault/internal/vaultcore/api"
)

var (
	ErrOwnerChange                        = errors.New("state: invalid item ownership change")
	ErrCollectionNotFound                 = errors.New("state: collection not found in this organization")
	ErrReadOnlyCollection                 = errors.New("state: collection is read-only")
	ErrLastCollection                     = errors.New("state: select at least one writable collection")
	ErrShareRequiresItemKeyForAttachments = errors.New("state: sharing attachments requires an item key")
	ErrShareAttachmentKeyMissing          = errors.New("state: cannot share an attachment without its own key")
)

func (s *Service) collectionAccessLocked() error {
	switch {
	case s.status != StatusUnlocked || s.userKey == nil:
		return ErrLocked
	case s.localOnly:
		return ErrSignInRequired
	case s.offline || s.apiClient == nil:
		return api.ErrNetworkOffline
	}
	return nil
}

func (s *Service) CollectionDestination(orgID, id string) (Collection, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.collectionAccessLocked(); err != nil {
		return Collection{}, err
	}
	return s.destinationLocked(orgID, id)
}

func (s *Service) destinationLocked(orgID, id string) (Collection, error) {
	col, ok := s.collections[id]
	switch {
	case orgID == "" || s.orgKeys[orgID] == nil:
		return Collection{}, ErrOrganizationKeyMissing
	case !ok || id == "" || col.OrganizationID != orgID:
		return Collection{}, ErrCollectionNotFound
	case col.ReadOnly:
		return Collection{}, ErrReadOnlyCollection
	}
	return col, nil
}

func (o *op) collectionTargets(orgID string, requested, current []string) ([]string, error) {
	s := o.s
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !o.currentLocked() {
		return nil, ErrLocked
	}
	if err := s.collectionAccessLocked(); err != nil {
		return nil, err
	}
	if orgID == "" || s.orgKeys[orgID] == nil {
		return nil, ErrOrganizationKeyMissing
	}
	var ids []string
	for _, id := range requested {
		// The user route replaces only writable links. Older Vaultwarden
		// rejects a read-only ID even when it is already linked.
		col, known := s.collections[id]
		if slices.Contains(current, id) && (!known || col.ReadOnly && col.OrganizationID == orgID) {
			continue
		}
		if _, err := s.destinationLocked(orgID, id); err != nil {
			return nil, err
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, ErrLastCollection
	}
	return ids, nil
}

func (s *Service) sameWritableLinksLocked(orgID string, a, b []string) bool {
	writable := func(ids []string) map[string]bool {
		set := make(map[string]bool)
		for _, id := range ids {
			if _, err := s.destinationLocked(orgID, id); err == nil {
				set[id] = true
			}
		}
		return set
	}
	return maps.Equal(writable(a), writable(b))
}

func (s *Service) CheckCollectionSource(id string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, err := s.collectionSourceFullLocked(s.ciphers[id])
	return err
}

func (s *Service) collectionSourceLocked(c *Cipher) error {
	_, err := s.collectionSourceFullLocked(c)
	return err
}

// collectionSourceFullLocked checks c as a collection source and returns its
// full decrypted copy for callers that need to write it.
func (s *Service) collectionSourceFullLocked(c *Cipher) (*Cipher, error) {
	if err := s.collectionAccessLocked(); err != nil {
		return nil, err
	}
	switch {
	case c == nil:
		return nil, ErrCipherNotFound
	case c.DeletedDate != nil:
		return nil, ErrCipherInTrash
	case !c.hasCipherBody():
		return nil, ErrInvalidCipherBody
	}
	readOnly, hidden := s.effectiveAccessLocked(c)
	if hidden {
		return nil, ErrHiddenByOrganization
	}
	if readOnly {
		return nil, ErrReadOnlyCipher
	}
	full := c
	if c.lazy != nil {
		var err error
		if full, err = s.decryptStoredCipherLocked(c); err != nil {
			return nil, err
		}
	}
	if sameOrg(c.OrganizationID, nil) {
		if err := full.checkShare(); err != nil {
			return nil, err
		}
		return full, nil
	}
	if s.orgKeys[*c.OrganizationID] == nil {
		return nil, ErrOrganizationKeyMissing
	}
	return full, nil
}

func (c *Cipher) hasCipherBody() bool {
	return c.Name != "" && c.Type >= api.CipherTypeLogin && c.Type <= api.CipherTypePassport &&
		c.ValidRecordBody() &&
		(c.Login != nil) == (c.Type == api.CipherTypeLogin) &&
		(c.SecureNote != nil) == (c.Type == api.CipherTypeSecureNote) &&
		(c.Card != nil) == (c.Type == api.CipherTypeCard) &&
		(c.Identity != nil) == (c.Type == api.CipherTypeIdentity) &&
		(c.SSHKey != nil) == (c.Type == api.CipherTypeSSHKey)
}

func (c *Cipher) checkShare() error {
	if c.Key != nil && *c.Key != "" {
		for _, a := range c.Attachments {
			if a.Key == nil || *a.Key == "" {
				return ErrShareAttachmentKeyMissing
			}
		}
		return nil
	}
	if len(c.Attachments) != 0 {
		return ErrShareRequiresItemKeyForAttachments
	}
	if c.Login != nil {
		for _, f := range c.Login.Fido2Credentials {
			if len(f.Sealed) != 0 || len(f.Unreadable) != 0 {
				return ErrSealedField
			}
		}
	}
	// Unlike a clone, a transfer may not strip even proven ciphertext.
	if len(c.ProvenSealed) != 0 {
		return ErrSealedField
	}
	for _, extra := range c.extras() {
		if _, err := keepSealed(extra, false, nil); err != nil {
			return err
		}
	}
	return nil
}
