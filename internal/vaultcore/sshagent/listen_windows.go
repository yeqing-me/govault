//go:build windows

package sshagent

import (
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func listen(path string) (net.Listener, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("sshagent: current user: %w", err)
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return nil, errors.New("sshagent: current user has no SID")
	}
	sddl := fmt.Sprintf("O:%sD:P(A;;GA;;;%s)", sid, sid)
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	})
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) ||
			errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return nil, fmt.Errorf("%w: %v", ErrInUse, err)
		}
		return nil, err
	}
	return ln, nil
}
