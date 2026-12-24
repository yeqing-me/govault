//go:build windows

package sshagent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errProcessExited = errors.New("process has exited or changed security context")

func captureCaller(conn net.Conn) callerTracker {
	fd, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return nil
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fd.Fd()), &pid); err != nil {
		return nil
	}
	process, err := openProcessIdentity(pid)
	if err != nil {
		return nil
	}
	current, err := tokenContextForHandle(windows.GetCurrentProcessToken())
	if err != nil || !slices.Equal(process.context.user, current.user) {
		process.close()
		return nil
	}
	app := findApplication(process, visibleWindowProcesses(), processParents())
	return &windowsCallerTracker{process: process, application: app}
}

type windowsCallerTracker struct {
	process     *windowsProcessIdentity
	application *windowsProcessIdentity
}

func (t *windowsCallerTracker) subjects() []callerSubject {
	if t.process == nil || t.process.revalidate() != nil {
		return nil
	}
	subjects := []callerSubject{{
		kind:        subjectProcess,
		fingerprint: t.process.subject("windows-pipe-opener-process-v1"),
	}}
	if t.application != nil && t.application.revalidate() == nil {
		subjects = append(subjects, callerSubject{
			kind:        subjectApplication,
			fingerprint: t.application.subject("windows-pipe-opener-application-v1"),
		})
	}
	return subjects
}

func (t *windowsCallerTracker) info() CallerInfo {
	var info CallerInfo
	if t.process != nil {
		info.PID = t.process.pid
		info.ProcessName = t.process.name()
		info.ExecutablePath = t.process.path
	}
	if t.application != nil {
		info.AppPID = t.application.pid
		info.AppName = t.application.name()
		info.AppBundlePath = t.application.path
	}
	return info
}

func (t *windowsCallerTracker) close() {
	if t.process != nil {
		t.process.close()
		t.process = nil
	}
	if t.application != nil {
		t.application.close()
		t.application = nil
	}
}

type tokenContext struct {
	user      []byte
	integrity []byte
	authID    [8]byte
}

func (c tokenContext) equal(other tokenContext) bool {
	return slices.Equal(c.user, other.user) && slices.Equal(c.integrity, other.integrity) && c.authID == other.authID
}

func tokenInfo(token windows.Token, class uint32) ([]byte, error) {
	var size uint32
	err := windows.GetTokenInformation(token, class, nil, 0, &size)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	if size == 0 || size > 1<<20 {
		return nil, fmt.Errorf("invalid token information size %d", size)
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, class, &buf[0], size, &size); err != nil {
		return nil, err
	}
	if int(size) > len(buf) || size == 0 {
		return nil, fmt.Errorf("invalid token information output size %d", size)
	}
	return buf[:size], nil
}

func copySID(sid *windows.SID) ([]byte, error) {
	if sid == nil || !sid.IsValid() {
		return nil, errors.New("invalid SID")
	}
	if sid.Len() < 8 || sid.Len() > 1<<20 {
		return nil, fmt.Errorf("invalid SID length %d", sid.Len())
	}
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(sid)), sid.Len())...), nil
}

func tokenContextForHandle(token windows.Token) (tokenContext, error) {
	var ctx tokenContext
	userBuf, err := tokenInfo(token, windows.TokenUser)
	if err != nil {
		return ctx, err
	}
	user := (*windows.Tokenuser)(unsafe.Pointer(&userBuf[0]))
	ctx.user, err = copySID(user.User.Sid)
	if err != nil {
		return ctx, err
	}
	integrityBuf, err := tokenInfo(token, windows.TokenIntegrityLevel)
	if err != nil {
		return ctx, err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&integrityBuf[0]))
	ctx.integrity, err = copySID(label.Label.Sid)
	if err != nil {
		return ctx, err
	}
	stats, err := tokenInfo(token, windows.TokenStatistics)
	if err != nil {
		return ctx, err
	}
	if len(stats) < 16 {
		return ctx, errors.New("token statistics too short")
	}
	copy(ctx.authID[:], stats[8:16])
	return ctx, nil
}

type windowsProcessIdentity struct {
	handle  windows.Handle
	pid     uint32
	created uint64
	context tokenContext
	path    string
}

func openProcessIdentity(pid uint32) (*windowsProcessIdentity, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil, err
	}
	p := &windowsProcessIdentity{handle: handle, pid: pid}
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		p.close()
		return nil, err
	}
	p.created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	token, err := openProcessToken(handle)
	if err != nil {
		p.close()
		return nil, err
	}
	ctx, err := tokenContextForHandle(token)
	_ = token.Close()
	if err != nil {
		p.close()
		return nil, err
	}
	p.context = ctx
	path := make([]uint16, 32768)
	length := uint32(len(path))
	if err := windows.QueryFullProcessImageName(handle, 0, &path[0], &length); err != nil {
		p.close()
		return nil, err
	}
	p.path = windows.UTF16ToString(path[:length])
	if err := p.revalidate(); err != nil {
		p.close()
		return nil, err
	}
	return p, nil
}

func openProcessToken(handle windows.Handle) (windows.Token, error) {
	var token windows.Token
	err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token)
	return token, err
}

func (p *windowsProcessIdentity) close() {
	if p.handle != 0 {
		_ = windows.CloseHandle(p.handle)
		p.handle = 0
	}
}

func (p *windowsProcessIdentity) revalidate() error {
	event, err := windows.WaitForSingleObject(p.handle, 0)
	if err != nil || event != uint32(windows.WAIT_TIMEOUT) {
		return errProcessExited
	}
	token, err := openProcessToken(p.handle)
	if err != nil {
		return err
	}
	ctx, err := tokenContextForHandle(token)
	_ = token.Close()
	if err != nil {
		return err
	}
	if !p.context.equal(ctx) {
		return errProcessExited
	}
	return nil
}

func (p *windowsProcessIdentity) name() string {
	if i := strings.LastIndexAny(p.path, `\/`); i >= 0 {
		return p.path[i+1:]
	}
	return p.path
}

func (p *windowsProcessIdentity) subject(domain string) [32]byte {
	canonical := make([]byte, 0, 4+8+8+4+len(p.context.user)+4+len(p.context.integrity))
	var word [4]byte
	binary.LittleEndian.PutUint32(word[:], p.pid)
	canonical = append(canonical, word[:]...)
	var size [8]byte
	binary.LittleEndian.PutUint64(size[:], p.created)
	canonical = append(canonical, size[:]...)
	canonical = append(canonical, p.context.authID[:]...)
	for _, sid := range [][]byte{p.context.user, p.context.integrity} {
		binary.LittleEndian.PutUint32(word[:], uint32(len(sid)))
		canonical = append(canonical, word[:]...)
		canonical = append(canonical, sid...)
	}
	return deriveSubjectFingerprint(domain, canonical)
}

type windowEnumContext struct {
	pids map[uint32]struct{}
}

var enumWindowsCallback = windows.NewCallback(func(hwnd windows.HWND, lparam uintptr) uintptr {
	ctx := (*windowEnumContext)(unsafe.Pointer(lparam))
	if windows.IsWindowVisible(hwnd) {
		var pid uint32
		_, _ = windows.GetWindowThreadProcessId(hwnd, &pid)
		if pid != 0 {
			ctx.pids[pid] = struct{}{}
		}
	}
	return 1
})

func visibleWindowProcesses() map[uint32]struct{} {
	ctx := &windowEnumContext{pids: map[uint32]struct{}{}}
	_ = windows.EnumWindows(enumWindowsCallback, unsafe.Pointer(ctx))
	return ctx.pids
}

func processParents() map[uint32]uint32 {
	parents := map[uint32]uint32{}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return parents
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		parents[entry.ProcessID] = entry.ParentProcessID
	}
	return parents
}

func isDesktopBroker(name string) bool {
	switch name {
	case "explorer.exe", "wininit.exe", "winlogon.exe", "services.exe", "svchost.exe", "dwm.exe", "runtimebroker.exe", "conhost.exe", "openconsole.exe":
		return true
	}
	return false
}

func isShell(name string) bool {
	switch name {
	case "pwsh.exe", "powershell.exe", "cmd.exe", "bash.exe", "zsh.exe", "fish.exe", "nu.exe":
		return true
	}
	return false
}

func findApplication(process *windowsProcessIdentity, visible map[uint32]struct{}, parents map[uint32]uint32) *windowsProcessIdentity {
	pid := process.pid
	childCreated := process.created
	visited := map[uint32]struct{}{}
	var shell *windowsProcessIdentity
	for range 16 {
		if pid == 0 {
			break
		}
		if _, ok := visited[pid]; ok {
			break
		}
		visited[pid] = struct{}{}
		candidate, err := openProcessIdentity(pid)
		if err != nil {
			break
		}
		if candidate.created > childCreated || !candidate.context.equal(process.context) {
			candidate.close()
			break
		}
		childCreated = candidate.created
		name := strings.ToLower(candidate.name())
		if isDesktopBroker(name) {
			candidate.close()
			break
		}
		if _, ok := visible[pid]; ok {
			if shell != nil {
				shell.close()
			}
			return candidate
		}
		if shell == nil && isShell(name) {
			shell = candidate
		} else {
			candidate.close()
		}
		parent, ok := parents[pid]
		if !ok {
			break
		}
		pid = parent
	}
	return shell
}
