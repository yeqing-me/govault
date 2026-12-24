package main

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/txchen/govault/internal/vaultcore/sshagent"
)

type sshAgentHost struct {
	path    string
	scope   sshagent.ApprovalScope
	timeout time.Duration

	mu  sync.Mutex
	srv *sshagent.Server
}

// newSSHAgentHost uses GoVault's own named pipe on Windows and a private Unix
// socket elsewhere.
func newSSHAgentHost(goos, dataDir string) *sshAgentHost {
	if goos == "windows" {
		return &sshAgentHost{path: sshagent.WindowsPipeDefault, scope: sshagent.DefaultApprovalScope, timeout: sshagent.DefaultApprovalTimeout}
	}
	return &sshAgentHost{path: filepath.Join(dataDir, "ssh-agent.sock"), scope: sshagent.DefaultApprovalScope, timeout: sshagent.DefaultApprovalTimeout}
}

func (h *sshAgentHost) SocketPath() string { return h.path }

func (h *sshAgentHost) SetPath(path string) {
	if h == nil || path == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.path == path {
		return
	}
	h.path = path
	if h.srv != nil {
		_ = h.srv.Close()
		h.srv = nil
	}
}

func (h *sshAgentHost) SetApprovalTimeout(timeout time.Duration) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.timeout = timeout
	if h.srv != nil {
		h.srv.SetApprovalTimeout(timeout)
	}
}

func (h *sshAgentHost) SetApprovalScope(scope sshagent.ApprovalScope) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.scope = scope
	if h.srv != nil {
		h.srv.SetApprovalScope(scope)
	}
}

func (h *sshAgentHost) Start(confirm sshagent.ConfirmSign) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		return nil
	}
	srv, err := sshagent.Listen(h.path, confirm)
	if err != nil {
		return err
	}
	srv.SetApprovalScope(h.scope)
	srv.SetApprovalTimeout(h.timeout)
	h.srv = srv
	return nil
}

func (h *sshAgentHost) Stop() {
	if h == nil {
		return
	}
	h.mu.Lock()
	srv := h.srv
	h.srv = nil
	h.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

func (h *sshAgentHost) SetKeys(keys []sshagent.Key, followVault bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.SetKeys(keys, followVault)
	}
}

func (h *sshAgentHost) Clear() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Clear()
	}
}

func (h *sshAgentHost) Lock() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Lock()
	}
}
