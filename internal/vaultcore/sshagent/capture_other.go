//go:build !windows

package sshagent

import "net"

func captureCaller(net.Conn) callerTracker { return nil }
