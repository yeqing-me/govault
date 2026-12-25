package sshagent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"time"
)

// ApprovalScope chooses which callers may reuse an approval for a key while
// the vault stays unlocked.
type ApprovalScope string

const (
	ApprovalConnection  ApprovalScope = "connection"
	ApprovalProcess     ApprovalScope = "process"
	ApprovalApplication ApprovalScope = "application"
	// ApprovalAll allows every signing request while the vault is unlocked.
	ApprovalAll ApprovalScope = "all"
)

// DefaultApprovalScope is the Windows default: approvals follow the detected
// running application, falling back to narrower scopes when detection fails.
const DefaultApprovalScope = ApprovalApplication

// DefaultApprovalTimeout is how long an unanswered signing request waits for
// the user before it is denied.
const DefaultApprovalTimeout = 30 * time.Second

// ParseApprovalTimeout maps the stored approval timeout choice to a duration.
// Zero means never expire. Missing or unknown choices keep the 30s default.
func ParseApprovalTimeout(value string) time.Duration {
	switch value {
	case "never":
		return 0
	case "1m":
		return time.Minute
	case "5m":
		return 5 * time.Minute
	case "15m":
		return 15 * time.Minute
	default:
		return DefaultApprovalTimeout
	}
}

const (
	// WindowsPipeDefault is GoVault's own SSH agent named pipe.
	WindowsPipeDefault = `\\.\pipe\govault-ssh-agent`
	// WindowsPipeOpenSSH is the Windows OpenSSH agent pipe name. It conflicts
	// with a running system ssh-agent service.
	WindowsPipeOpenSSH = `\\.\pipe\openssh-ssh-agent`
)

// WindowsPipePath chooses the Windows named pipe from the stored preference.
// Only "openssh" selects the OpenSSH pipe; anything else uses GoVault's own.
func WindowsPipePath(choice string) string {
	if choice == "openssh" {
		return WindowsPipeOpenSSH
	}
	return WindowsPipeDefault
}

// ParseApprovalScope reads a stored scope. A missing value takes the default;
// an unknown value fails closed to the narrowest scope.
func ParseApprovalScope(value string) ApprovalScope {
	switch ApprovalScope(value) {
	case "":
		return DefaultApprovalScope
	case ApprovalConnection, ApprovalProcess, ApprovalApplication, ApprovalAll:
		return ApprovalScope(value)
	default:
		return ApprovalConnection
	}
}

// ApprovalDecision is what the user chose for one signing request.
type ApprovalDecision uint8

const (
	ApprovalDeny ApprovalDecision = iota
	ApprovalOnce
	ApprovalRemember
)

type subjectKind uint8

const (
	subjectConnection subjectKind = iota + 1
	subjectProcess
	subjectApplication
)

type callerSubject struct {
	kind        subjectKind
	fingerprint [32]byte
}

// CallerInfo is display metadata for a signing request. It is never used as
// authorization state.
type CallerInfo struct {
	PID            uint32
	ProcessName    string
	ExecutablePath string
	AppPID         uint32
	AppName        string
	AppBundlePath  string
}

type callerTracker interface {
	subjects() []callerSubject
	info() CallerInfo
	close()
}

type connectionPeer struct {
	connection [32]byte
	tracker    callerTracker
}

var captureConnCaller = captureCaller

func newConnectionPeer(conn net.Conn) *connectionPeer {
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil
	}
	return &connectionPeer{connection: id, tracker: captureConnCaller(conn)}
}

func (p *connectionPeer) subjects() []callerSubject {
	if p == nil || p.tracker == nil {
		return nil
	}
	return p.tracker.subjects()
}

func (p *connectionPeer) info() CallerInfo {
	if p == nil || p.tracker == nil {
		return CallerInfo{}
	}
	return p.tracker.info()
}

func (p *connectionPeer) close() {
	if p != nil && p.tracker != nil {
		p.tracker.close()
	}
}

type approvalSubject struct {
	kind        subjectKind
	fingerprint [32]byte
}

// approvalSubjectFor picks the widest subject the selected scope permits.
// Missing process or application evidence degrades to a narrower boundary.
func approvalSubjectFor(scope ApprovalScope, connection [32]byte, subjects []callerSubject) (approvalSubject, bool) {
	if connection == ([32]byte{}) {
		return approvalSubject{}, false
	}
	fallback := approvalSubject{kind: subjectConnection, fingerprint: connection}
	find := func(kind subjectKind) (approvalSubject, bool) {
		for _, s := range subjects {
			if s.kind == kind {
				return approvalSubject{kind: s.kind, fingerprint: s.fingerprint}, true
			}
		}
		return approvalSubject{}, false
	}
	switch scope {
	case ApprovalConnection:
		return fallback, true
	case ApprovalProcess:
		if s, ok := find(subjectProcess); ok {
			return s, true
		}
		return fallback, true
	case ApprovalApplication:
		if s, ok := find(subjectApplication); ok {
			return s, true
		}
		if s, ok := find(subjectProcess); ok {
			return s, true
		}
		return fallback, true
	default:
		return fallback, true
	}
}

// deriveSubjectFingerprint is a domain-separated SHA-256 over canonical
// platform evidence, so subjects of different kinds or encodings never collide.
func deriveSubjectFingerprint(domain string, canonical []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("govault-agent-subject-v1\x00"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(domain)))
	h.Write(size[:])
	h.Write([]byte(domain))
	binary.BigEndian.PutUint64(size[:], uint64(len(canonical)))
	h.Write(size[:])
	h.Write(canonical)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
