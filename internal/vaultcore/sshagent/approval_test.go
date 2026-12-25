package sshagent

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/gen"
	"golang.org/x/crypto/ssh/agent"
)

func TestApprovalSubjectForScopes(t *testing.T) {
	connection := [32]byte{1}
	process := callerSubject{kind: subjectProcess, fingerprint: [32]byte{2}}
	application := callerSubject{kind: subjectApplication, fingerprint: [32]byte{3}}
	cases := []struct {
		name     string
		scope    ApprovalScope
		subjects []callerSubject
		want     subjectKind
	}{
		{"connection ignores detected subjects", ApprovalConnection, []callerSubject{application, process}, subjectConnection},
		{"process uses process", ApprovalProcess, []callerSubject{application, process}, subjectProcess},
		{"process falls back to connection", ApprovalProcess, nil, subjectConnection},
		{"application uses app", ApprovalApplication, []callerSubject{process, application}, subjectApplication},
		{"application falls back to process", ApprovalApplication, []callerSubject{process}, subjectProcess},
		{"application falls back to connection", ApprovalApplication, nil, subjectConnection},
		{"unknown fails closed to connection", ApprovalScope("unknown"), []callerSubject{application}, subjectConnection},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := approvalSubjectFor(tc.scope, connection, tc.subjects)
			if !ok || got.kind != tc.want {
				t.Fatalf("approvalSubjectFor = %+v, %v; want kind %v", got, ok, tc.want)
			}
		})
	}
}

type fakeCallerTracker struct {
	list []callerSubject
	meta CallerInfo
}

func (t *fakeCallerTracker) subjects() []callerSubject { return t.list }
func (t *fakeCallerTracker) info() CallerInfo          { return t.meta }
func (t *fakeCallerTracker) close()                    {}

func TestRememberedApprovalScopes(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	process := callerSubject{kind: subjectProcess, fingerprint: [32]byte{20}}
	app := callerSubject{kind: subjectApplication, fingerprint: [32]byte{30}}
	for _, tc := range []struct {
		name      string
		scope     ApprovalScope
		subjects  []callerSubject
		sameConn  bool
		newSecond bool // new connection with same subjects reuses approval
		newThird  bool // new connection with only process subject reuses
	}{
		{name: "connection", scope: ApprovalConnection, sameConn: true},
		{name: "process", scope: ApprovalProcess, subjects: []callerSubject{process}, newSecond: true, newThird: true},
		{name: "application", scope: ApprovalApplication, subjects: []callerSubject{app, process}, newSecond: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := testAgentPath(t)
			connIndex := 0
			oldCapture := captureConnCaller
			captureConnCaller = func(net.Conn) callerTracker {
				connIndex++
				subjects := tc.subjects
				if tc.scope == ApprovalApplication && connIndex >= 3 {
					// Application exited: only the process subject remains.
					subjects = []callerSubject{process}
				}
				return &fakeCallerTracker{list: subjects}
			}
			t.Cleanup(func() { captureConnCaller = oldCapture })

			prompts := 0
			srv, err := Listen(path, func(context.Context, SignRequest) ApprovalDecision {
				prompts++
				return ApprovalRemember
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			srv.SetApprovalScope(tc.scope)
			srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy"}}, false)

			dial := func() agent.ExtendedAgent {
				return agent.NewClient(dialTestAgent(t, path))
			}
			sign := func(client agent.ExtendedAgent) error {
				keys, err := client.List()
				if err != nil {
					t.Fatal(err)
				}
				_, err = client.Sign(keys[0], []byte("challenge"))
				return err
			}

			first := dial()
			if err := sign(first); err != nil {
				t.Fatalf("first sign: %v", err)
			}
			if prompts != 1 {
				t.Fatalf("prompts after first sign = %d, want 1", prompts)
			}
			if err := sign(first); err != nil {
				t.Fatalf("second sign on same connection: %v", err)
			}
			if tc.scope == ApprovalConnection {
				if prompts != 1 {
					t.Fatalf("connection approval not reused: prompts=%d", prompts)
				}
				second := dial()
				_ = sign(second)
				if prompts != 2 {
					t.Fatalf("new connection reused connection approval: prompts=%d", prompts)
				}
				return
			}
			second := dial()
			if err := sign(second); err != nil {
				t.Fatalf("new connection sign: %v", err)
			}
			if tc.newSecond && prompts != 1 {
				t.Fatalf("new connection did not reuse approval: prompts=%d", prompts)
			}
			if !tc.newSecond && prompts != 2 {
				t.Fatalf("new connection prompted %d times, want 2", prompts)
			}
			if tc.scope == ApprovalApplication {
				third := dial()
				if err := sign(third); err != nil {
					t.Fatalf("application-exited sign: %v", err)
				}
				if prompts != 2 {
					t.Fatalf("application-exited request reused old app approval: prompts=%d", prompts)
				}
			}
		})
	}
}

func TestApprovalInvalidatedOnLockAndScopeChange(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	path := testAgentPath(t)
	prompts := 0
	srv, err := Listen(path, func(context.Context, SignRequest) ApprovalDecision {
		prompts++
		return ApprovalRemember
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	conn := dialTestAgent(t, path)
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(keys[0], []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(keys[0], []byte("b")); err != nil || prompts != 1 {
		t.Fatalf("remembered sign = %v, prompts=%d", err, prompts)
	}
	srv.SetApprovalScope(ApprovalProcess)
	if _, err := client.Sign(keys[0], []byte("c")); err != nil || prompts != 2 {
		t.Fatalf("scope change did not invalidate approval: err=%v prompts=%d", err, prompts)
	}
	srv.SetApprovalScope(ApprovalConnection)
	if _, err := client.Sign(keys[0], []byte("d")); err != nil || prompts != 3 {
		t.Fatalf("scope change did not invalidate approval: err=%v prompts=%d", err, prompts)
	}
	srv.Clear()
	if list, err := client.List(); err != nil || len(list) != 0 {
		t.Fatalf("list after clear = %v, %v", list, err)
	}
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	if _, err := client.Sign(keys[0], []byte("e")); err != nil || prompts != 4 {
		t.Fatalf("clear did not invalidate approval: err=%v prompts=%d", err, prompts)
	}
}

func TestWindowsPipePath(t *testing.T) {
	if got := WindowsPipePath(""); got != WindowsPipeDefault {
		t.Fatalf("default pipe = %q, want %q", got, WindowsPipeDefault)
	}
	if got := WindowsPipePath("govault"); got != WindowsPipeDefault {
		t.Fatalf("govault pipe = %q, want %q", got, WindowsPipeDefault)
	}
	if got := WindowsPipePath("openssh"); got != WindowsPipeOpenSSH {
		t.Fatalf("openssh pipe = %q, want %q", got, WindowsPipeOpenSSH)
	}
	if got := WindowsPipePath("other"); got != WindowsPipeDefault {
		t.Fatalf("unknown pipe = %q, want %q", got, WindowsPipeDefault)
	}
}

func TestParseApprovalScope(t *testing.T) {
	if got := ParseApprovalScope(""); got != DefaultApprovalScope {
		t.Fatalf("empty scope = %q", got)
	}
	for _, scope := range []ApprovalScope{ApprovalConnection, ApprovalProcess, ApprovalApplication, ApprovalAll} {
		if got := ParseApprovalScope(string(scope)); got != scope {
			t.Fatalf("scope %q parsed as %q", scope, got)
		}
	}
	if got := ParseApprovalScope("corrupt"); got != ApprovalConnection {
		t.Fatalf("unknown scope = %q, want connection", got)
	}
}

func TestApprovalAllAllowsEveryUnlockedRequest(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	path := testAgentPath(t)
	prompts := 0
	srv, err := Listen(path, func(context.Context, SignRequest) ApprovalDecision {
		prompts++
		return ApprovalDeny
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetApprovalScope(ApprovalAll)
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy"}}, false)

	for range 2 {
		conn := dialTestAgent(t, path)
		client := agent.NewClient(conn)
		keys, err := client.List()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Sign(keys[0], []byte("challenge")); err != nil {
			t.Fatalf("sign with approval all: %v", err)
		}
	}
	if prompts != 0 {
		t.Fatalf("approval all prompted %d times", prompts)
	}
}

func TestSignRequestCarriesCallerInfo(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	path := testAgentPath(t)
	oldCapture := captureConnCaller
	captureConnCaller = func(net.Conn) callerTracker {
		return &fakeCallerTracker{
			meta: CallerInfo{
				PID: 1234, ProcessName: "ssh.exe", ExecutablePath: `C:\Windows\System32\OpenSSH\ssh.exe`,
				AppPID: 567, AppName: "WindowsTerminal.exe", AppBundlePath: `C:\Program Files\WindowsApps\WindowsTerminal.exe`,
			},
		}
	}
	t.Cleanup(func() { captureConnCaller = oldCapture })
	requests := make(chan SignRequest, 1)
	srv, err := Listen(path, func(_ context.Context, req SignRequest) ApprovalDecision {
		requests <- req
		return ApprovalOnce
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy"}}, false)
	conn := dialTestAgent(t, path)
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(keys[0], []byte("data")); err != nil {
		t.Fatal(err)
	}
	req := <-requests
	if req.Caller.PID != 1234 || req.Caller.ProcessName != "ssh.exe" || req.Caller.AppName != "WindowsTerminal.exe" || req.Caller.AppPID != 567 {
		t.Fatalf("caller info = %+v", req.Caller)
	}
}

func TestParseApprovalTimeout(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"":      DefaultApprovalTimeout,
		"30s":   DefaultApprovalTimeout,
		"1m":    time.Minute,
		"5m":    5 * time.Minute,
		"15m":   15 * time.Minute,
		"never": 0,
		"bad":   DefaultApprovalTimeout,
	} {
		if got := ParseApprovalTimeout(value); got != want {
			t.Fatalf("ParseApprovalTimeout(%q) = %v, want %v", value, got, want)
		}
	}
}
