//go:build windows

package sshagent

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

var testPipeSeq atomic.Uint64

func testAgentPath(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\govault-ssh-agent-test-%d-%d`, os.Getpid(), testPipeSeq.Add(1))
}

func dialTestAgent(t *testing.T, path string) net.Conn {
	t.Helper()
	timeout := 5 * time.Second
	conn, err := winio.DialPipe(path, &timeout)
	if err != nil {
		t.Fatalf("dial agent %s: %v", path, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
