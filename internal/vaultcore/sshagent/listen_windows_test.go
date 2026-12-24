//go:build windows

package sshagent

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestWindowsNamedPipeOwnerOnlyAndInUse(t *testing.T) {
	path := fmt.Sprintf(`\\.\pipe\govault-ssh-agent-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := listen(path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	if _, err := listen(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("second listen error = %v, want ErrInUse", err)
	}
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
		accepted <- err
	}()
	timeout := 2 * time.Second
	client, err := winio.DialPipe(path, &timeout)
	if err != nil {
		t.Fatalf("dial pipe: %v", err)
	}
	defer client.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept timed out")
	}
}
