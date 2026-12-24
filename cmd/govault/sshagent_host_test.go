package main

import (
	"testing"

	"github.com/txchen/govault/internal/vaultcore/sshagent"
)

func TestSSHAgentHostUsesNamedPipeOnWindows(t *testing.T) {
	h := newSSHAgentHost("windows", t.TempDir())
	if h == nil {
		t.Fatal("Windows has no ssh-agent host")
	}
	if got := h.SocketPath(); got != `\\.\pipe\govault-ssh-agent` {
		t.Fatalf("Windows default ssh-agent path = %q", got)
	}
	h.SetPath(sshagent.WindowsPipeOpenSSH)
	if got := h.SocketPath(); got != `\\.\pipe\openssh-ssh-agent` {
		t.Fatalf("Windows OpenSSH path = %q", got)
	}
	h.SetPath(sshagent.WindowsPipeDefault)
	if h.timeout != sshagent.DefaultApprovalTimeout {
		t.Fatalf("default timeout = %v", h.timeout)
	}
	h.SetApprovalTimeout(0)
	if h.timeout != 0 {
		t.Fatalf("timeout after SetApprovalTimeout = %v", h.timeout)
	}
	h.SetApprovalScope("application")
	h.Clear()
	h.Stop()
	if h := newSSHAgentHost("linux", t.TempDir()); h == nil || h.SocketPath() == "" {
		t.Fatal("Linux lost its ssh-agent host")
	}
}
