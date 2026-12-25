// Package sshagent serves the SSH keys of the unlocked vault over a local,
// read-only ssh-agent endpoint: a Unix socket or a Windows named pipe.
package sshagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	errKeyNotFound = errors.New("sshagent: key not found")
	ErrReadOnly    = errors.New("sshagent: keys are managed by the vault")
	ErrInUse       = errors.New("sshagent: socket is already served by another process")
	ErrNotSocket   = errors.New("sshagent: socket path exists and is not a socket")
	ErrUnsupported = errors.New("sshagent: unix sockets are not supported on this platform")
)

type Key struct {
	PrivateKey string
	Comment    string
}

type loadedKey struct {
	raw     any
	signer  ssh.Signer
	blob    []byte
	comment string
}

// SignRequest identifies the key for one request without exposing private
// key material or client-supplied data.
type SignRequest struct {
	Comment     string
	Fingerprint string
	Locked      bool
	Caller      CallerInfo
}

// ConfirmSign must return ApprovalDeny on cancellation and stop waiting when ctx is done.
type ConfirmSign func(ctx context.Context, request SignRequest) ApprovalDecision

const maxRememberedApprovals = 256

type Server struct {
	path    string
	ln      net.Listener
	confirm ConfirmSign

	mu              sync.RWMutex
	approvalTimeout time.Duration
	scope           ApprovalScope
	approvals       map[approvalKey]struct{}
	approvalEpoch   uint64
	followVault     bool
	locked          bool
	parked          []*agent.Key
	unlockContext   context.Context
	cancelUnlock    context.CancelFunc
	keys            []loadedKey
	keyContext      context.Context
	cancelKeys      context.CancelFunc
	conns           map[net.Conn]struct{}
	closed          bool
	wg              sync.WaitGroup
}

// Listen starts serving an empty agent on a user-private Unix socket or
// Windows named pipe at path. Without an approval callback, signing requests
// are denied.
func Listen(path string, confirm ConfirmSign) (*Server, error) {
	ln, err := listen(path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	unlockCtx, cancelUnlock := context.WithCancel(context.Background())
	s := &Server{
		path: path, ln: ln, confirm: confirm, scope: DefaultApprovalScope,
		approvals:  map[approvalKey]struct{}{},
		keyContext: ctx, cancelKeys: cancel,
		conns: map[net.Conn]struct{}{}, unlockContext: unlockCtx, cancelUnlock: cancelUnlock,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *Server) Path() string { return s.path }

// SetKeys replaces the served keys and returns how many could be loaded.
// Keys that fail to parse, including passphrase-protected ones, are skipped.
func (s *Server) SetKeys(keys []Key, followVault bool) int {
	loaded := make([]loadedKey, 0, len(keys))
	for _, k := range keys {
		raw, err := ssh.ParseRawPrivateKey([]byte(k.PrivateKey))
		if err != nil {
			continue
		}
		signer, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			zeroKey(raw)
			continue
		}
		loaded = append(loaded, loadedKey{raw: raw, signer: signer, blob: signer.PublicKey().Marshal(), comment: k.Comment})
	}
	s.mu.Lock()
	old := s.keys
	if s.closed {
		old, loaded = loaded, nil
	} else {
		s.resetKeyContext()
		if !followVault {
			s.resetUnlockContext()
		}
		s.followVault, s.locked, s.parked = followVault, false, nil
	}
	s.keys = loaded
	s.mu.Unlock()
	zeroKeys(old)
	return len(loaded)
}

type approvalKey struct {
	keyBlob string
	subject approvalSubject
}

// SetApprovalScope sets which callers may reuse a remembered approval.
// Changing the policy forgets existing approvals.
// SetApprovalTimeout sets how long an unanswered signing request waits before
// it is denied. A non-positive duration disables the timeout.
func (s *Server) SetApprovalTimeout(timeout time.Duration) {
	s.mu.Lock()
	if timeout < 0 {
		timeout = DefaultApprovalTimeout
	}
	s.approvalTimeout = timeout
	s.mu.Unlock()
}

func (s *Server) SetApprovalScope(scope ApprovalScope) {
	s.mu.Lock()
	if s.scope != scope {
		s.scope = scope
		s.clearApprovalsLocked()
	}
	s.mu.Unlock()
}

func (s *Server) clearApprovalsLocked() {
	s.approvals = map[approvalKey]struct{}{}
	s.approvalEpoch++
}

func (s *Server) approvalKey(peer *connectionPeer, keyBlob string) (approvalKey, uint64, bool) {
	if peer == nil {
		return approvalKey{}, 0, false
	}
	subjects := peer.subjects()
	s.mu.RLock()
	subject, ok := approvalSubjectFor(s.scope, peer.connection, subjects)
	epoch := s.approvalEpoch
	s.mu.RUnlock()
	return approvalKey{keyBlob: keyBlob, subject: subject}, epoch, ok
}

// Clear drops and zeroes every served key and forgets remembered approvals.
func (s *Server) Clear() {
	s.SetKeys(nil, false)
	s.mu.Lock()
	s.clearApprovalsLocked()
	s.mu.Unlock()
}

// Lock wipes private keys. In follow-vault mode, keep only public identities
// in memory so a client can select a key before asking the vault to unlock.
func (s *Server) Lock() {
	s.mu.Lock()
	if s.closed || s.locked {
		s.mu.Unlock()
		return
	}
	s.locked = true
	s.clearApprovalsLocked()
	s.resetKeyContext()
	s.resetUnlockContext()
	if s.followVault {
		for _, k := range s.keys {
			s.parked = append(s.parked, &agent.Key{Format: k.signer.PublicKey().Type(), Blob: k.blob})
		}
	}
	old := s.keys
	s.keys = nil
	s.mu.Unlock()
	zeroKeys(old)
}

func (s *Server) resetKeyContext() {
	s.cancelKeys()
	s.keyContext, s.cancelKeys = context.WithCancel(context.Background())
}

func (s *Server) resetUnlockContext() {
	s.cancelUnlock()
	s.unlockContext, s.cancelUnlock = context.WithCancel(context.Background())
}

func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.clearApprovalsLocked()
	s.cancelKeys()
	s.cancelUnlock()
	s.parked = nil
	old := s.keys
	s.keys = nil
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	zeroKeys(old)
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		peer := newConnectionPeer(conn)
		if peer == nil {
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer peer.close()
			_ = agent.ServeAgent(readOnlyAgent{s, peer}, conn)
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
	}
}

type readOnlyAgent struct {
	s    *Server
	peer *connectionPeer
}

var _ agent.ExtendedAgent = readOnlyAgent{}

func (a readOnlyAgent) List() ([]*agent.Key, error) {
	a.s.mu.RLock()
	defer a.s.mu.RUnlock()
	if a.s.locked {
		out := make([]*agent.Key, 0, len(a.s.parked))
		for _, key := range a.s.parked {
			out = append(out, &agent.Key{Format: key.Format, Blob: bytes.Clone(key.Blob)})
		}
		return out, nil
	}
	out := make([]*agent.Key, 0, len(a.s.keys))
	for _, k := range a.s.keys {
		pub := k.signer.PublicKey()
		out = append(out, &agent.Key{Format: pub.Type(), Blob: bytes.Clone(k.blob), Comment: k.comment})
	}
	return out, nil
}

func (a readOnlyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a readOnlyAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	s := a.s
	want := key.Marshal()
	s.mu.RLock()
	keyContext := s.keyContext
	approvalTimeout := s.approvalTimeout
	scope := s.scope
	request := SignRequest{Fingerprint: ssh.FingerprintSHA256(key), Caller: a.peer.info()}
	if s.locked {
		request.Locked = true
		keyContext = s.unlockContext
		if !slices.ContainsFunc(s.parked, func(k *agent.Key) bool { return bytes.Equal(k.Blob, want) }) {
			s.mu.RUnlock()
			return nil, errKeyNotFound
		}
	} else {
		k := s.findKey(want)
		if k == nil {
			s.mu.RUnlock()
			return nil, errKeyNotFound
		}
		request.Comment = k.comment
		if s.followVault {
			keyContext = s.unlockContext
		}
	}
	s.mu.RUnlock()

	var cacheKey approvalKey
	var approvalEpoch uint64
	var cacheable bool
	decision := ApprovalOnce
	if scope == ApprovalAll && !request.Locked {
		// All callers are allowed while the vault is unlocked, without a prompt.
	} else {
		cacheKey, approvalEpoch, cacheable = s.approvalKey(a.peer, string(want))
		s.mu.RLock()
		_, cached := s.approvals[cacheKey]
		s.mu.RUnlock()
		if cacheable && cached {
			// A remembered approval covers this caller and key for this session.
		} else {
			ctx := keyContext
			cancel := func() {}
			if approvalTimeout > 0 {
				ctx, cancel = context.WithTimeout(keyContext, approvalTimeout)
			}
			if s.confirm == nil || ctx.Err() != nil {
				cancel()
				return nil, errors.New("sshagent: signing request denied")
			}
			decision = s.confirm(ctx, request)
			expired := ctx.Err() != nil
			cancel()
			if decision == ApprovalDeny || expired {
				return nil, errors.New("sshagent: signing request denied")
			}
		}
	}

	// Unlocking can replace the key set while we wait. Recheck eligibility
	// under the lock before using the current signer.
	s.mu.RLock()
	if keyContext.Err() != nil || s.closed || s.locked || (request.Locked && !s.followVault) {
		s.mu.RUnlock()
		return nil, errors.New("sshagent: signing approval expired")
	}
	k := s.findKey(want)
	if k == nil {
		s.mu.RUnlock()
		return nil, errKeyNotFound
	}
	signer := k.signer
	var alg string
	var sig *ssh.Signature
	var signErr error
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		alg = ssh.KeyAlgoRSASHA512
	case flags&agent.SignatureFlagRsaSha256 != 0:
		alg = ssh.KeyAlgoRSASHA256
	default:
		sig, signErr = signer.Sign(rand.Reader, data)
	}
	if sig == nil && signErr == nil {
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			s.mu.RUnlock()
			return nil, errors.New("sshagent: key does not support the requested signature algorithm")
		}
		sig, signErr = algSigner.SignWithAlgorithm(rand.Reader, data, alg)
	}
	s.mu.RUnlock()
	if signErr != nil {
		return nil, signErr
	}
	if decision == ApprovalRemember && cacheable {
		if current, epoch, ok := s.approvalKey(a.peer, string(want)); ok && current == cacheKey && epoch == approvalEpoch {
			s.mu.Lock()
			if !s.closed && s.approvalEpoch == approvalEpoch {
				if len(s.approvals) >= maxRememberedApprovals {
					s.clearApprovalsLocked()
				}
				s.approvals[cacheKey] = struct{}{}
			}
			s.mu.Unlock()
		}
	}
	return sig, nil
}

// findKey requires the server lock.
func (s *Server) findKey(blob []byte) *loadedKey {
	for i := range s.keys {
		if bytes.Equal(s.keys[i].blob, blob) {
			return &s.keys[i]
		}
	}
	return nil
}

func (readOnlyAgent) Add(agent.AddedKey) error       { return ErrReadOnly }
func (readOnlyAgent) Remove(ssh.PublicKey) error     { return ErrReadOnly }
func (readOnlyAgent) RemoveAll() error               { return ErrReadOnly }
func (readOnlyAgent) Lock([]byte) error              { return ErrReadOnly }
func (readOnlyAgent) Unlock([]byte) error            { return ErrReadOnly }
func (readOnlyAgent) Signers() ([]ssh.Signer, error) { return nil, ErrReadOnly }
func (readOnlyAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

func zeroKeys(keys []loadedKey) {
	for _, k := range keys {
		zeroKey(k.raw)
	}
}

func zeroKey(raw any) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		clear(*k)
	case *rsa.PrivateKey:
		crypto.ZeroPrivateKey(k)
	case *ecdsa.PrivateKey:
		clear(k.D.Bits())
	}
}
