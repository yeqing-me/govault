//go:build unix

package sshagent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/txchen/govault/internal/vaultcore/gen"
)

func TestServer_ListSignAndClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, nil); err != ErrNotSocket {
		t.Fatalf("Listen over regular file = %v, want ErrNotSocket", err)
	}
	_ = os.Remove(path)

	var approvals int
	srv, err := Listen(path, func(_ context.Context, req SignRequest) ApprovalDecision {
		approvals++
		if approvals == 1 && req.Comment == "Deploy Key" && req.Fingerprint != "" {
			return ApprovalOnce
		}
		return ApprovalDeny
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v", fi.Mode(), err)
	}

	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	if n := srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy Key"}, {PrivateKey: "garbage"}}, false); n != 1 {
		t.Fatalf("SetKeys loaded %d keys, want 1", n)
	}

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	client := agent.NewClient(conn)

	keys, err := client.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "Deploy Key" {
		t.Fatalf("List = (%v, %v)", keys, err)
	}
	if ssh.FingerprintSHA256(keys[0]) != key.KeyFingerprint {
		t.Fatalf("fingerprint mismatch")
	}
	data := []byte("challenge")
	sig, err := client.Sign(keys[0], data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := keys[0].Verify(data, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if _, err := client.Sign(keys[0], data); err == nil {
		t.Fatal("a second signing request reused the first approval")
	}

	if err := client.RemoveAll(); err == nil {
		t.Fatalf("RemoveAll succeeded on read-only agent")
	}
	if err := client.Lock([]byte("pw")); err == nil {
		t.Fatalf("Lock succeeded on read-only agent")
	}

	pub := keys[0]
	srv.Clear()
	if keys, err := client.List(); err != nil || len(keys) != 0 {
		t.Fatalf("List after Clear = (%v, %v)", keys, err)
	}
	if _, err := client.Sign(pub, data); err == nil {
		t.Fatalf("Sign after Clear succeeded")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket not removed on Close: %v", err)
	}
	if _, err := client.List(); err == nil {
		t.Fatalf("List succeeded after Close")
	}
}

func TestRevokeSign(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"clear", "replace", "close"} {
		t.Run(action, func(t *testing.T) {
			started := make(chan struct{})
			expired := make(chan struct{})
			path := filepath.Join(t.TempDir(), "agent.sock")
			srv, err := Listen(path, func(ctx context.Context, _ SignRequest) ApprovalDecision {
				close(started)
				<-ctx.Done()
				close(expired)
				// Simulate an approval racing with revocation.
				return ApprovalOnce
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			keys := []Key{{PrivateKey: key.PrivateKey}}
			srv.SetKeys(keys, false)
			conn, err := net.Dial("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			client := agent.NewClient(conn)
			list, err := client.List()
			if err != nil || len(list) != 1 {
				t.Fatalf("List = (%v, %v)", list, err)
			}
			signed := make(chan error, 1)
			go func() {
				_, err := client.Sign(list[0], []byte("challenge"))
				signed <- err
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("no signing request arrived")
			}
			switch action {
			case "clear":
				srv.Clear()
			case "replace":
				srv.SetKeys(keys, false)
			case "close":
				_ = srv.Close()
			}
			select {
			case <-expired:
			case <-time.After(2 * time.Second):
				t.Fatal("approval context was not canceled")
			}
			if err := <-signed; err == nil {
				t.Fatal("signature succeeded after revocation")
			}
		})
	}
}

func TestFollowVault(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	other, err := gen.GenerateEd25519SSHKey("unavailable")
	if err != nil {
		t.Fatal(err)
	}
	unknown, _, _, _, err := ssh.ParseAuthorizedKey([]byte(other.PublicKey))
	if err != nil {
		t.Fatal(err)
	}

	keys := []Key{{PrivateKey: key.PrivateKey, Comment: "Deploy Key"}}
	requests := make(chan SignRequest, 1)
	reload := make(chan []Key, 1)
	path := filepath.Join(t.TempDir(), "a.sock")
	var srv *Server
	srv, err = Listen(path, func(_ context.Context, req SignRequest) ApprovalDecision {
		requests <- req
		select {
		case loaded := <-reload:
			srv.SetKeys(loaded, true)
		default:
		}
		return ApprovalOnce
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	client := agent.NewClient(conn)

	srv.SetKeys(keys, false)
	srv.Lock()
	if list, err := client.List(); err != nil || len(list) != 0 {
		t.Fatalf("default locked list = %v, %v", list, err)
	}

	srv.SetKeys(keys, true)
	srv.Lock()
	list, err := client.List()
	if err != nil || len(list) != 1 || list[0].Comment != "" || ssh.FingerprintSHA256(list[0]) != key.KeyFingerprint {
		t.Fatalf("locked public list = %v, %v", list, err)
	}
	data := []byte("challenge")
	if _, err := client.Sign(unknown, data); err == nil || len(requests) != 0 {
		t.Fatal("unknown key did not fail without a prompt")
	}

	if _, err := client.Sign(list[0], data); err == nil {
		t.Fatal("signed with a parked public identity before unlocking")
	}
	expectRequest := func() {
		t.Helper()
		select {
		case <-requests:
		default:
			t.Fatal("missing signing request")
		}
	}
	expectRequest()
	reload <- keys
	sig, err := client.Sign(list[0], data)
	if err != nil || list[0].Verify(data, sig) != nil {
		t.Fatalf("sign after unlock = %v", err)
	}
	if req := <-requests; !req.Locked || req.Fingerprint != key.KeyFingerprint {
		t.Fatalf("request = %+v", req)
	}

	srv.Lock()
	reload <- nil
	if _, err := client.Sign(list[0], data); err == nil {
		t.Fatal("signed with a key that was unavailable after unlocking")
	}
	expectRequest()

	srv.SetKeys(keys, true)
	srv.Lock()
	srv.Clear()
	if list, err := client.List(); err != nil || len(list) != 0 {
		t.Fatalf("list after clear = %v, %v", list, err)
	}
}

func TestApprovalTimeoutSetting(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a.sock")
	timedOut := make(chan struct{}, 1)
	srv, err := Listen(path, func(ctx context.Context, _ SignRequest) ApprovalDecision {
		<-ctx.Done()
		timedOut <- struct{}{}
		return ApprovalDeny
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetApprovalTimeout(30 * time.Millisecond)
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(keys[0], []byte("data")); err == nil {
		t.Fatal("signing succeeded after approval timeout")
	}
	select {
	case <-timedOut:
	case <-time.After(2 * time.Second):
		t.Fatal("approval context did not time out")
	}
	_ = conn.Close()

	path2 := filepath.Join(t.TempDir(), "b.sock")
	waited := make(chan bool, 1)
	srv2, err := Listen(path2, func(ctx context.Context, _ SignRequest) ApprovalDecision {
		select {
		case <-ctx.Done():
			waited <- true
			return ApprovalDeny
		case <-time.After(80 * time.Millisecond):
			waited <- ctx.Err() == nil
			return ApprovalOnce
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv2.Close() })
	srv2.SetApprovalTimeout(0)
	srv2.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	conn2, err := net.Dial("unix", path2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	client2 := agent.NewClient(conn2)
	keys2, err := client2.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Sign(keys2[0], []byte("data")); err != nil {
		t.Fatalf("never-timeout signing failed: %v", err)
	}
	select {
	case alive := <-waited:
		if !alive {
			t.Fatal("approval context was canceled when timeout was Never")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("approval callback did not finish")
	}
}
