package state

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/realtime"
	"github.com/txchen/govault/internal/vaultcore/store"
)

const (
	refreshTokenKeyPrefix = "refresh_token:"
	userKeyPrefix         = "userkey:"

	twoFactorRememberPrefix = "twofactor_remember:"
)

type ServiceConfig struct {
	Store             store.Store
	Secrets           store.SecretStore
	LocalUnlockStore  func() (keyring.Store, error)
	AccountID         string
	DeviceID          string
	DeviceName        string
	DeviceType        int
	HTTPClient        *http.Client
	NewRealtimeClient func(serverURL string) (realtime.Client, error)
	OnStatusChange    func(LockStatus, uint64)
	OnVaultUpdated    func()
	// Tokens, when set, supplies access tokens instead of the refresh
	// token kept in Secrets, for a client that manages its own sign-in,
	// such as gv. A session unlocked with it is never local-only.
	Tokens TokenSource
	// NewClient, when set, builds the API client instead of the default
	// one for the snapshot's server URL.
	NewClient func(serverURL string) (*api.Client, error)
}

type TokenSource interface {
	// AccessToken returns a valid access token other than stale,
	// renewing one when needed.
	AccessToken(ctx context.Context, stale string) (string, error)
}

type Service struct {
	cfg ServiceConfig

	mu             sync.RWMutex
	status         LockStatus
	accountID      string
	snapshot       *store.Snapshot
	apiClient      *api.Client
	accessToken    string
	userKey        *crypto.SymmetricKey
	ciphers        map[string]*Cipher
	folders        map[string]Folder
	orgs           map[string]Organization
	collections    map[string]Collection
	orgKeys        map[string]*crypto.SymmetricKey
	realtimeCancel context.CancelFunc

	sessionGen    uint64
	sessionCtx    context.Context
	sessionCancel context.CancelFunc
	unreadable    []string
	// userID is the server ID of the signed-in user (profile.id), which item
	// writes name as encryptedFor. It is kept apart from accountID, the key
	// the vault is stored under, which an older server may have left as
	// the email.
	userID        string
	premium       bool
	archiveKnown  bool
	archiveAbsent bool
	credsUnsaved  bool
	// localOnly marks an unlocked session whose saved sign-in could not be
	// validated: the vault is readable, but nothing goes to the server
	// until the user signs in again.
	localOnly        bool
	offline          bool
	collectionWrites map[string]uint64
	// persistMu orders every snapshot writer: it is held from choosing the
	// snapshot to edit, through the disk write, to publishing the result
	// in memory. snapSeq counts publications, so a sync that fetched before
	// a change was committed can tell it is stale.
	persistMu     sync.Mutex
	snapSeq       uint64
	secretMu      sync.Mutex
	sessionRing   *keyring.Memory
	logoutCleanup chan struct{} // guarded by mu
	// refreshMu makes one token refresh at a time, so concurrent callers
	// never send the same rotating refresh token twice.
	refreshMu sync.Mutex
	// unsavedRefresh holds a refresh token the server issued but the
	// secret store could not save, for the rest of the session.
	unsavedRefresh string
}

var _ VaultService = (*Service)(nil)

func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Store == nil {
		return nil, errors.New("state: Store is required")
	}
	s := &Service{
		sessionRing: keyring.NewMemory(),
		cfg:         cfg,
		status:      StatusLoggedOut,
		accountID:   cfg.AccountID,
	}
	if cfg.AccountID != "" {
		if snap, err := cfg.Store.LoadSnapshot(cfg.AccountID); err == nil {
			s.snapshot = snap
			s.status = StatusLocked
		}
	}
	return s, nil
}

func (s *Service) Status() LockStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

func (s *Service) Search(query string, filter SearchFilter) []CipherSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked {
		return nil
	}
	return searchCiphers(s.ciphers, query, filter, s.effectiveHidePasswordLocked)
}

func (s *Service) GetCipher(id string) (*Cipher, error) {
	return s.CipherForWrite(id)
}

// AllCiphers returns copies of every decrypted item for local analysis.
// HidePassword also reflects collections that hide passwords, and hidden
// passwords are removed from the copies.
func (s *Service) AllCiphers() []*Cipher {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allCiphersLocked()
}

type BackupData struct {
	Ciphers    []*Cipher
	Folders    []Folder
	Unreadable []string
}

// BackupData returns the items, folders and unreadable item IDs under one
// read lock, so a sync can never slip between checking that the backup is
// complete and reading what goes into it.
func (s *Service) BackupData() BackupData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked {
		return BackupData{}
	}
	d := BackupData{Ciphers: s.allCiphersLocked(), Unreadable: slices.Clone(s.unreadable)}
	for _, f := range s.folders {
		d.Folders = append(d.Folders, Folder{ID: f.ID, Name: f.Name, RevisionDate: cloneTimePtr(f.RevisionDate), Extra: cloneExtra(f.Extra)})
	}
	return d
}

func (s *Service) allCiphersLocked() []*Cipher {
	if s.status != StatusUnlocked {
		return nil
	}
	out := make([]*Cipher, 0, len(s.ciphers))
	for _, c := range s.ciphers {
		cp, err := s.decryptStoredCipherLocked(c)
		if err != nil {
			continue
		}
		cp.HidePassword = s.effectiveHidePasswordLocked(c)
		cp.ReadOnly = s.effectiveReadOnlyLocked(c)
		if cp.HidePassword {
			if cp.Login != nil {
				cp.Login.Password = ""
			}
			for _, f := range cp.RecordFields() {
				if f.Secret {
					*f.Value = ""
				}
			}
			cp.PasswordHistory = nil
		}
		out = append(out, cp)
	}
	return out
}

func (s *Service) loadCurrentSnapshot() (*store.Snapshot, error) {
	s.mu.RLock()
	snap := s.snapshot
	accountID := s.accountID
	s.mu.RUnlock()

	if snap != nil {
		cp := *snap
		return &cp, nil
	}
	if accountID == "" {
		return nil, ErrLoggedOut
	}
	return s.cfg.Store.LoadSnapshot(accountID)
}

func (s *Service) newAPIClient(serverURL string) (*api.Client, error) {
	e, err := api.ResolveEndpoints(strings.TrimRight(strings.TrimSpace(serverURL), "/"))
	if err != nil {
		return nil, err
	}
	if s.cfg.NewClient != nil {
		return s.cfg.NewClient(serverURL)
	}
	// Bitwarden's US and EU clouds serve the API and identity on hosts of
	// their own, as gv resolves them; other servers under their base URL.
	return api.NewClient(api.ClientConfig{
		ServerURL:   serverURL,
		APIURL:      e.API,
		IdentityURL: e.Identity,
		DeviceID:    s.cfg.DeviceID,
		DeviceName:  s.cfg.DeviceName,
		DeviceType:  s.cfg.DeviceType,
		HTTPClient:  s.cfg.HTTPClient,
	})
}

func (s *Service) notifyStatus(st LockStatus, gen uint64) {
	if s.cfg.OnStatusChange != nil {
		s.cfg.OnStatusChange(st, gen)
	}
}

func (s *Service) notifyUpdated() {
	if s.cfg.OnVaultUpdated != nil {
		s.cfg.OnVaultUpdated()
	}
}

func (s *Service) Organizations() []Organization {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked {
		return nil
	}
	out := make([]Organization, 0, len(s.orgs))
	for _, o := range s.orgs {
		out = append(out, o)
	}
	slices.SortFunc(out, func(a, b Organization) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

func (s *Service) Collections() []Collection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusUnlocked {
		return nil
	}
	out := make([]Collection, 0, len(s.collections))
	for _, c := range s.collections {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Collection) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}
