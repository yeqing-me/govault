package state

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/realtime"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func (s *Service) SyncNow(ctx context.Context) error {
	return s.sync(ctx, false)
}

func (s *Service) forceSync(ctx context.Context) error {
	return s.sync(ctx, true)
}

// errSyncStale means a change was committed while a sync was fetching, so
// its data is older than the snapshot and must not replace it.
var errSyncStale = errors.New("state: sync result is older than a committed change")

func (s *Service) sync(ctx context.Context, force bool) error {
	for range 3 {
		err := s.syncOnce(ctx, force)
		if !errors.Is(err, errSyncStale) {
			return err
		}
		force = true
	}
	// Changes keep landing; every fetch was older than what is committed,
	// so nothing was applied. A later sync catches up.
	return ErrSyncDeferred
}

func (s *Service) syncOnce(ctx context.Context, force bool) (err error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if o.currentLocked() && (err == nil || o.seq == s.snapSeq && errors.Is(err, api.ErrNetworkOffline)) {
			s.offline = err != nil
		}
	}()

	revDate, revErr := withAuth(o, func(ctx context.Context, tok string) (time.Time, error) {
		return o.client.RevisionDate(ctx, tok)
	})
	if !force && revErr == nil && !o.snap.RevisionDate.IsZero() && revDate.Equal(o.snap.RevisionDate) {
		return nil
	}

	type syncResult struct {
		resp *api.SyncResponse
		raw  []byte
	}
	res, err := withAuth(o, func(ctx context.Context, tok string) (syncResult, error) {
		resp, raw, err := o.client.Sync(ctx, tok)
		return syncResult{resp: resp, raw: raw}, err
	})
	if err != nil {
		return err
	}

	if err := o.commitSync(res.raw, res.resp, revDate); err != nil {
		return err
	}
	s.notifyUpdated()
	releaseFreeMemory()
	return nil
}

// commitSync replaces the snapshot and memory with a sync result, unless a
// change was committed since o began; then it returns errSyncStale and
// leaves both untouched.
func (o *op) commitSync(raw []byte, resp *api.SyncResponse, revDate time.Time) error {
	s := o.s
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	cur, seq, ok := s.snapshot, s.snapSeq, o.currentLocked()
	s.mu.RUnlock()
	switch {
	case !ok:
		return ErrLocked
	case cur == nil:
		return ErrLoggedOut
	case seq != o.seq:
		return errSyncStale
	}
	updated := *cur
	if !revDate.IsZero() {
		updated.RevisionDate = revDate
	}
	if protectedKey := resp.Profile.Key; protectedKey != "" {
		if cur.ProtectedKey != protectedKey {
			if err := s.retireAccountEnrollment(cur); err != nil {
				return err
			}
			if err := s.deleteRestartUnlockKey(cur.AccountID); err != nil {
				return err
			}
			updated.LocalUnlock = nil
		}
		updated.ProtectedKey = protectedKey
	}
	updated.LastSyncAt = time.Now().UTC()
	updated.RawSyncJSON = raw
	// Retire the old enrollment even if the rotated vault no longer decrypts.
	data, err := decryptSyncResponseLazy(resp, raw, o.userKey)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.SaveSnapshot(&updated); err != nil {
		data.zero()
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !o.currentLocked() {
		data.zero()
		return ErrLocked
	}
	s.snapshot = &updated
	s.snapSeq++
	s.applyDataLocked(data)
	return nil
}

func (s *Service) StartRealtime(ctx context.Context) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	o.userKey.Zero()
	serverURL := o.snap.ServerURL

	s.mu.Lock()
	if !o.currentLocked() {
		s.mu.Unlock()
		o.release()
		return ErrLocked
	}
	s.stopRealtimeLocked()
	s.realtimeCancel = o.release
	s.mu.Unlock()

	var rtClient realtime.Client
	if s.cfg.NewRealtimeClient != nil {
		rtClient, err = s.cfg.NewRealtimeClient(serverURL)
	} else {
		rtClient, err = realtime.NewClient(realtime.Config{
			ServerURL:  serverURL,
			HTTPClient: s.cfg.HTTPClient,
		})
	}
	if err != nil {
		o.release()
		return err
	}

	go func() {
		_ = rtClient.Run(o.ctx, opTokens{o}, func() {
			// Changes made while disconnected sent no notification.
			go func() { _ = s.SyncNow(o.ctx) }()
		}, func(ev realtime.Event) {
			_ = s.handleRealtimeEvent(o.ctx, o.gen, ev)
		})
	}()
	return nil
}

// opTokens gives the realtime connection the session's access token; a
// token the hub rejected is dropped so the next one is refreshed.
type opTokens struct{ o *op }

func (t opTokens) Token() (string, error) { return t.o.accessToken() }

func (t opTokens) Rejected(token string) {
	t.o.s.mu.Lock()
	defer t.o.s.mu.Unlock()
	if t.o.currentLocked() && t.o.s.accessToken == token {
		t.o.s.accessToken = ""
	}
}

func (s *Service) HandleRealtimeEvent(ctx context.Context, ev realtime.Event) error {
	s.mu.RLock()
	gen := s.sessionGen
	s.mu.RUnlock()
	return s.handleRealtimeEvent(ctx, gen, ev)
}

// handleRealtimeEvent applies ev only while gen, the session whose stream
// delivered it, is still active.
func (s *Service) handleRealtimeEvent(ctx context.Context, gen uint64, ev realtime.Event) error {
	if ev.Type == realtime.LogOut {
		return s.logoutIfSession(gen, s.cfg.Secrets)
	}
	s.mu.RLock()
	stale := s.sessionGen != gen
	s.mu.RUnlock()
	if stale {
		return nil
	}
	if ev.ContextID != "" && ev.ContextID == s.cfg.DeviceID {
		return nil
	}
	if ev.Type >= realtime.SyncCipherUpdate && ev.Type <= realtime.SyncFolderUpdate {
		return s.forceSync(ctx)
	}
	return nil
}

func (s *Service) stopRealtimeLocked() {
	if s.realtimeCancel != nil {
		s.realtimeCancel()
		s.realtimeCancel = nil
	}
}

type vaultData struct {
	// unreadable lists personal items GoVault cannot read, such as ones in
	// a newer format; a backup without them would be incomplete.
	unreadable []string
	userID     string
	premium    bool
	// archiveKnown: the server reported archivedDate on its ciphers;
	// archiveAbsent: it sent ciphers and none reported it.
	archiveKnown  bool
	archiveAbsent bool
	ciphers       map[string]*Cipher
	folders       map[string]Folder
	orgs          map[string]Organization
	collections   map[string]Collection
	orgKeys       map[string]*crypto.SymmetricKey
}

func (d *vaultData) zero() {
	if d == nil {
		return
	}
	for _, k := range d.orgKeys {
		k.Zero()
	}
	clear(d.orgKeys)
}

func (s *Service) applyDataLocked(d *vaultData) {
	s.clearDataLocked()
	s.ciphers = d.ciphers
	s.folders = d.folders
	s.orgs = d.orgs
	s.collections = d.collections
	s.orgKeys = d.orgKeys
	s.unreadable = d.unreadable
	s.premium = d.premium
	s.userID = d.userID
	s.archiveKnown = d.archiveKnown
	s.archiveAbsent = !d.archiveKnown && len(d.ciphers) > 0
}

func profileFlag(extra map[string]json.RawMessage, name string) bool {
	var on bool
	return json.Unmarshal(extra[name], &on) == nil && on
}

func (s *Service) clearDataLocked() {
	for _, k := range s.orgKeys {
		k.Zero()
	}
	s.orgKeys = nil
	s.orgs = nil
	s.collections = nil
	s.ciphers = nil
	s.folders = nil
	s.unreadable = nil
	s.premium = false
	s.userID = ""
	s.archiveKnown = false
	s.archiveAbsent = false
}

// wrappedPrivateKey is the account's private key wrapped with the user
// key: profile.privateKey, or accountKeys, which newer servers send.
func wrappedPrivateKey(p *api.Profile) string {
	if p.PrivateKey != nil && *p.PrivateKey != "" {
		return *p.PrivateKey
	}
	var keys struct {
		PublicKeyEncryptionKeyPair struct {
			WrappedPrivateKey string `json:"wrappedPrivateKey"`
		} `json:"publicKeyEncryptionKeyPair"`
	}
	_ = json.Unmarshal(p.Extra["accountKeys"], &keys)
	return keys.PublicKeyEncryptionKeyPair.WrappedPrivateKey
}

func unwrapOrgKeys(p *api.Profile, userKey *crypto.SymmetricKey) map[string]*crypto.SymmetricKey {
	keys := map[string]*crypto.SymmetricKey{}
	wrapped := wrappedPrivateKey(p)
	if wrapped == "" || len(p.Organizations) == 0 {
		return keys
	}
	priv, err := crypto.DecryptPrivateKey(wrapped, userKey)
	if err != nil {
		return keys
	}
	defer crypto.ZeroPrivateKey(priv)
	for _, org := range p.Organizations {
		if !org.Enabled || org.Key == "" {
			continue
		}
		if k, err := crypto.DecryptOrgKey(org.Key, priv); err == nil {
			keys[org.ID] = k
		}
	}
	return keys
}

func decryptSyncResponse(resp *api.SyncResponse, userKey *crypto.SymmetricKey) (*vaultData, error) {
	return decryptSyncResponseUsing(resp, userKey, func(_ int, enc *api.EncryptedCipher, key *crypto.SymmetricKey) (*Cipher, error) {
		return decryptCipher(enc, key)
	})
}

// decryptSyncResponseLazy decrypts the summary/search fields of each item and
// keeps each encrypted item's raw JSON for detail fields, which are decrypted
// on demand. rawSync is the same response bytes resp was parsed from.
func decryptSyncResponseLazy(resp *api.SyncResponse, rawSync []byte, userKey *crypto.SymmetricKey) (*vaultData, error) {
	raws, err := cipherRawSlices(rawSync)
	if err != nil || len(raws) != len(resp.Ciphers) {
		raws = nil
	}
	return decryptSyncResponseUsing(resp, userKey, func(i int, enc *api.EncryptedCipher, key *crypto.SymmetricKey) (*Cipher, error) {
		raw := json.RawMessage(nil)
		if i < len(raws) {
			raw = raws[i]
		}
		if len(raw) == 0 {
			var err error
			raw, err = json.Marshal(enc)
			if err != nil {
				return nil, err
			}
		}
		return decryptCipherLight(enc, key, raw)
	})
}

func decryptSyncResponseUsing(resp *api.SyncResponse, userKey *crypto.SymmetricKey, decrypt func(int, *api.EncryptedCipher, *crypto.SymmetricKey) (*Cipher, error)) (*vaultData, error) {
	d := &vaultData{
		ciphers:     make(map[string]*Cipher, len(resp.Ciphers)),
		folders:     make(map[string]Folder, len(resp.Folders)),
		orgs:        map[string]Organization{},
		collections: map[string]Collection{},
		orgKeys:     unwrapOrgKeys(&resp.Profile, userKey),
		premium:     profileFlag(resp.Profile.Extra, "premium") || profileFlag(resp.Profile.Extra, "premiumFromOrganization"),
		userID:      resp.Profile.ID,
	}
	for _, org := range resp.Profile.Organizations {
		if _, ok := d.orgKeys[org.ID]; ok {
			d.orgs[org.ID] = Organization{ID: org.ID, Name: org.Name, Type: org.Type, Enabled: org.Enabled}
		}
	}

	for i := range resp.Ciphers {
		enc := &resp.Ciphers[i]
		d.archiveKnown = d.archiveKnown || enc.ReportsArchive()
		key := userKey
		isOrg := enc.OrganizationID != nil && *enc.OrganizationID != ""
		if isOrg {
			if key = d.orgKeys[*enc.OrganizationID]; key == nil {
				continue
			}
		}
		c, err := decrypt(i, enc, key)
		if err != nil {
			if isOrg {
				continue
			}
			if errors.Is(err, ErrInvalidCipherBody) {
				// Keep the readable header, but never export or edit a partial item.
				d.ciphers[c.ID] = c
				d.unreadable = append(d.unreadable, enc.ID)
				continue
			}
			if errors.Is(err, ErrUnsupportedCipherFormat) {
				d.unreadable = append(d.unreadable, enc.ID)
				continue
			}
			d.zero()
			return nil, err
		}
		d.ciphers[c.ID] = c
	}

	for i := range resp.Folders {
		f, err := decryptFolder(&resp.Folders[i], userKey)
		if err != nil {
			d.zero()
			return nil, err
		}
		d.folders[f.ID] = f
	}

	for _, col := range resp.Collections {
		key := d.orgKeys[col.OrganizationID]
		if key == nil {
			continue
		}
		name, err := crypto.DecryptString(col.Name, key)
		if err != nil {
			continue
		}
		d.collections[col.ID] = Collection{
			ID: col.ID, OrganizationID: col.OrganizationID, Name: name,
			ReadOnly: col.ReadOnly, HidePasswords: col.HidePasswords, Manage: col.Manage,
		}
	}
	return d, nil
}

// replaceSnapshotCipher returns a snapshot edit that replaces or adds enc.
func replaceSnapshotCipher(enc *api.EncryptedCipher) func(resp *api.SyncResponse) {
	return func(resp *api.SyncResponse) {
		for i := range resp.Ciphers {
			if resp.Ciphers[i].ID == enc.ID {
				if enc.CollectionIDs == nil {
					enc.CollectionIDs = resp.Ciphers[i].CollectionIDs
				}
				resp.Ciphers[i] = *enc
				return
			}
		}
		resp.Ciphers = append(resp.Ciphers, *enc)
	}
}

type snapshotPolicy int

const (
	mergeLatest snapshotPolicy = iota
	requireUnchanged
)

// errSnapshotMoved means the vault changed since the operation began, so
// a response requiring the original snapshot was not committed.
var errSnapshotMoved = errors.New("state: the vault changed during the request")

// updateSnapshot commits a change the server accepted: edit rewrites the
// encrypted snapshot on disk, then apply (run under s.mu) updates memory.
// Both happen under persistMu, so no sync or other change interleaves, and
// the publication marks syncs fetched earlier as stale.
//
// Memory is updated even when the disk write fails, since the server has
// the change; that failure is returned as a *LocalCopyError.
func (o *op) updateSnapshot(policy snapshotPolicy, edit func(resp *api.SyncResponse), apply func()) error {
	s := o.s
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.RLock()
	snap, ok, seq := s.snapshot, o.currentLocked(), s.snapSeq
	s.mu.RUnlock()
	if !ok {
		return ErrLocked
	}
	if policy == requireUnchanged && seq != o.seq {
		return errSnapshotMoved
	}
	updated, raws, diskErr := o.writeSnapshot(snap, edit)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !o.currentLocked() {
		return ErrLocked
	}
	if updated != nil {
		s.snapshot = updated
	}
	s.snapSeq++
	if apply != nil {
		apply()
	}
	s.reindexLazyLocked(raws)
	if diskErr != nil {
		return &LocalCopyError{Err: diskErr}
	}
	return nil
}

// reindexLazyLocked moves every lazy item to the raw ciphers of the new
// snapshot, so old snapshot bytes can be garbage collected. The caller holds
// s.mu.
func (s *Service) reindexLazyLocked(raws map[string]json.RawMessage) {
	if len(raws) == 0 {
		return
	}
	for id, c := range s.ciphers {
		if c.lazy == nil {
			continue
		}
		if raw, ok := raws[id]; ok {
			c.lazy.raw = raw
		}
	}
}

func (o *op) writeSnapshot(snap *store.Snapshot, edit func(resp *api.SyncResponse)) (*store.Snapshot, map[string]json.RawMessage, error) {
	if snap == nil {
		return nil, nil, ErrLoggedOut
	}
	var resp api.SyncResponse
	if err := json.Unmarshal(snap.RawSyncJSON, &resp); err != nil {
		return nil, nil, err
	}
	edit(&resp)
	raw, err := json.Marshal(resp)
	if err != nil {
		return nil, nil, err
	}
	updated := *snap
	updated.RawSyncJSON = raw
	if err := o.s.cfg.Store.SaveSnapshot(&updated); err != nil {
		return nil, nil, err
	}
	return &updated, cipherRawMap(raw, resp.Ciphers), nil
}
