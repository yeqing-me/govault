package state

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

const restartUnlockPrefix = "restart_unlock:"

// ErrRestartUnlockUnavailable means no usable key is saved for unlocking
// the vault after restarting GoVault.
var ErrRestartUnlockUnavailable = errors.New("state: restart unlock is unavailable")

type restartUnlockRecord struct {
	Binding string `json:"binding"`
	Key     string `json:"key"`
}

func restartUnlockBinding(snap *store.Snapshot) string {
	binding := localUnlockBinding(snap)
	return hex.EncodeToString(binding[:])
}

// SetAccountRestartUnlock saves or removes the user key that unlocks the
// current session's account without a password after GoVault restarts.
func (s *Service) SetAccountRestartUnlock(id string, attempt uint64, enable bool) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	if s.status != StatusUnlocked || s.sessionGen != attempt || id != s.accountID || s.userKey == nil || s.snapshot == nil {
		s.mu.RUnlock()
		return ErrLocked
	}
	if s.cfg.Secrets == nil {
		s.mu.RUnlock()
		return ErrInvalidSecretStore
	}
	binding := restartUnlockBinding(s.snapshot)
	raw := s.userKey.Bytes()
	s.mu.RUnlock()
	defer clear(raw[:])

	if !enable {
		s.secretMu.Lock()
		err := s.cfg.Secrets.Delete(restartUnlockPrefix + id)
		s.secretMu.Unlock()
		return err
	}
	data, err := json.Marshal(restartUnlockRecord{
		Binding: binding,
		Key:     base64.StdEncoding.EncodeToString(raw[:]),
	})
	if err != nil {
		return err
	}
	s.secretMu.Lock()
	err = s.cfg.Secrets.Set(restartUnlockPrefix+id, string(data))
	s.secretMu.Unlock()
	if err != nil {
		return err
	}
	s.mu.RLock()
	current := s.status == StatusUnlocked && s.sessionGen == attempt && s.accountID == id
	s.mu.RUnlock()
	if !current {
		s.secretMu.Lock()
		_ = s.cfg.Secrets.Delete(restartUnlockPrefix + id)
		s.secretMu.Unlock()
		return ErrLocked
	}
	return nil
}

// UnlockWithRestartKey unlocks the saved snapshot with the key stored for
// passwordless restart unlock. A stale key for a different snapshot is
// removed.
func (s *Service) UnlockWithRestartKey(ctx context.Context) error {
	gen := s.attemptFrom(ctx)
	s.mu.RLock()
	status := s.status
	s.mu.RUnlock()
	if status != StatusLocked {
		return ErrLocked
	}
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return err
	}
	if s.cfg.Secrets == nil {
		return ErrRestartUnlockUnavailable
	}
	raw, ok, err := s.cfg.Secrets.Get(restartUnlockPrefix + snap.AccountID)
	if err != nil {
		return err
	}
	if !ok || raw == "" {
		return ErrRestartUnlockUnavailable
	}
	var record restartUnlockRecord
	if json.Unmarshal([]byte(raw), &record) != nil || record.Key == "" || record.Binding != restartUnlockBinding(snap) {
		_ = s.cfg.Secrets.Delete(restartUnlockPrefix + snap.AccountID)
		return ErrRestartUnlockUnavailable
	}
	keyBytes, err := base64.StdEncoding.DecodeString(record.Key)
	if err != nil {
		_ = s.cfg.Secrets.Delete(restartUnlockPrefix + snap.AccountID)
		return ErrRestartUnlockUnavailable
	}
	key, err := crypto.SymmetricKeyFromBytes(keyBytes)
	clear(keyBytes)
	if err != nil {
		_ = s.cfg.Secrets.Delete(restartUnlockPrefix + snap.AccountID)
		return ErrRestartUnlockUnavailable
	}
	defer key.Zero()
	return s.unlockSnapshot(key, gen, snap)
}

func (s *Service) deleteRestartUnlockKey(accountID string) error {
	if s.cfg.Secrets == nil || accountID == "" {
		return nil
	}
	s.secretMu.Lock()
	defer s.secretMu.Unlock()
	return s.cfg.Secrets.Delete(restartUnlockPrefix + accountID)
}
