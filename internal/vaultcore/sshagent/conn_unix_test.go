//go:build unix

package sshagent

import (
	"net"
	"path/filepath"
	"testing"
)

func testAgentPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "agent.sock")
}

func dialTestAgent(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial agent %s: %v", path, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
