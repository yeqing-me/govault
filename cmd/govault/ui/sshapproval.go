package ui

import (
	"context"
	"fmt"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type sshApproval struct {
	request sshagent.SignRequest
	result  chan sshagent.ApprovalDecision
	details *core.Signal[bool]
}

// confirmSSHSign runs on an agent connection's worker. Only the UI thread
// touches the pending prompt, and only one request can be shown at a time.
func (m *AppModel) confirmSSHSign(ctx context.Context, request sshagent.SignRequest) sshagent.ApprovalDecision {
	prompt := &sshApproval{request: request, result: make(chan sshagent.ApprovalDecision, 1)}
	m.Scope.Post(func() {
		prefs := m.Prefs.Get()
		status := m.Core.Status()
		if ctx.Err() != nil || !prefs.SSHAgentEnabled || m.sshApproval.Get() != nil {
			prompt.result <- sshagent.ApprovalDeny
			return
		}
		if request.Locked {
			if !prefs.SSHAgentFollowVault || status != state.StatusLocked ||
				m.LockState.Get() != state.StatusLocked || m.LockBusy.Get() || m.LockPassword.Get() != "" || m.ReSignIn.Get() {
				prompt.result <- sshagent.ApprovalDeny
				return
			}
		} else {
			if status != state.StatusUnlocked || m.LockState.Get() != state.StatusUnlocked {
				prompt.result <- sshagent.ApprovalDeny
				return
			}
			if prefs.SSHAgentFollowVault {
				prompt.result <- sshagent.ApprovalOnce
				return
			}
		}
		if request.Locked {
			m.LockAutoFired = false
		}
		prompt.details = core.NewSignal(m.Scope, false)
		m.sshApproval.Set(prompt)
		if m.Hooks.ShowSSHApproval != nil {
			m.Hooks.ShowSSHApproval()
		}
	})
	select {
	case decision := <-prompt.result:
		if ctx.Err() != nil {
			return sshagent.ApprovalDeny
		}
		return decision
	case <-ctx.Done():
		m.Scope.Post(func() {
			if m.sshApproval.Get() == prompt {
				if prompt.request.Locked {
					m.LockAutoFired = true
				}
				m.sshApproval.Set(nil)
			}
		})
		return sshagent.ApprovalDeny
	}
}

func (m *AppModel) finishSSHApproval(approved bool) {
	decision := sshagent.ApprovalDeny
	if approved {
		decision = sshagent.ApprovalOnce
	}
	m.respondSSHApproval(m.sshApproval.Get(), decision)
}

func (m *AppModel) respondSSHApproval(prompt *sshApproval, decision sshagent.ApprovalDecision) {
	if prompt != nil && prompt == m.sshApproval.Get() {
		if decision == sshagent.ApprovalDeny && prompt.request.Locked {
			m.LockAutoFired = true
		}
		m.sshApproval.Set(nil)
		prompt.result <- decision
	}
}

func sshApprovalDialog(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.sshApproval.Get()
		if prompt == nil || prompt.request.Locked {
			return nil
		}
		return approvalDialogFor(cx, m, prompt)
	})
}

func sshCallerLabel(cx *core.Scope, caller sshagent.CallerInfo) string {
	if name := strings.TrimSpace(caller.AppName); name != "" {
		return fmt.Sprintf("%s %s", locales.SshSignApplication(cx), name)
	}
	if name := strings.TrimSpace(caller.ProcessName); name != "" {
		return fmt.Sprintf("%s %s", locales.SshSignProcess(cx), name)
	}
	return locales.SshSignUnknownClient(cx)
}

func sshCallerDetail(caller sshagent.CallerInfo) string {
	var parts []string
	path := caller.AppBundlePath
	if path == "" {
		path = caller.ExecutablePath
	}
	if path != "" {
		parts = append(parts, path)
	}
	if name := strings.TrimSpace(caller.ProcessName); name != "" && name != strings.TrimSpace(caller.AppName) {
		parts = append(parts, name)
	}
	if caller.PID != 0 {
		parts = append(parts, fmt.Sprintf("pid %d", caller.PID))
	}
	return strings.Join(parts, " · ")
}

func sshCopyableDetail(cx *core.Scope, m *AppModel, testID, copyTestID, text, value, copiedTitle string) core.Node {
	row := core.View{
		TestID: copyTestID,
		Role:   core.RoleButton,
		Label:  copiedTitle,
		Class:  "flex-row items-center gap-1.5 self-start max-w-full rounded-[5px] active:bg-gv-fill",
		OnPress: func(core.PressEvent) {
			m.CopyPlainValue(copiedTitle, value)
		},
		Children: []core.Node{
			core.Text{TestID: testID, Class: "shrink text-[11.5px] text-gv-fg3", MaxLines: 1, Content: text},
			icon(lucide.Copy(), 12, "text-gv-fg3"),
		},
	}
	return row
}

func approvalDialogFor(cx *core.Scope, m *AppModel, prompt *sshApproval) ui.Dialog {
	callerLabel := sshCallerLabel(cx, prompt.request.Caller)
	callerDetail := sshCallerDetail(prompt.request.Caller)
	details := prompt.details
	if details == nil {
		details = core.NewSignal(cx, false)
	}
	callerNodes := []core.Node{
		core.Text{
			TestID:   "ssh-sign-caller",
			Class:    "text-[12.5px] font-medium text-gv-fg2",
			MaxLines: 1,
			Content:  callerLabel,
		},
	}
	if callerDetail != "" {
		callerNodes = append(callerNodes, core.Show{
			When: details.Get,
			Then: func(cx *core.Scope) core.Node {
				return sshCopyableDetail(cx, m, "ssh-sign-caller-detail", "ssh-sign-copy-caller", callerDetail, callerDetail, locales.SshSignPathCopied(cx))
			},
		})
	}
	keyName := prompt.request.Comment
	if name := strings.TrimSpace(keyName); name != "" {
		keyName = fmt.Sprintf("%s %s", locales.SshSignKeyName(cx), name)
	}
	keyNodes := []core.Node{
		core.Text{
			TestID:   "ssh-sign-key",
			Class:    "text-[13px] font-medium text-gv-fg",
			MaxLines: 1,
			Content:  keyName,
		},
	}
	if prompt.request.Fingerprint != "" {
		keyNodes = append(keyNodes, core.Show{
			When: details.Get,
			Then: func(cx *core.Scope) core.Node {
				return sshCopyableDetail(cx, m, "ssh-sign-fingerprint", "ssh-sign-copy-fingerprint",
					prompt.request.Fingerprint, prompt.request.Fingerprint, locales.FingerprintCopied(cx))
			},
		})
	}
	content := core.View{
		Class: "gap-3",
		Children: []core.Node{
			core.View{Class: "gap-1", Children: callerNodes},
			core.View{Class: "gap-1", Children: keyNodes},
			core.View{
				TestID:   "ssh-sign-details",
				Role:     core.RoleButton,
				Label:    locales.SshSignDetails(cx),
				Expanded: details.Get,
				Class:    "flex-row items-center gap-1 self-start rounded-[5px] px-0.5 py-0.5 active:bg-gv-fill",
				OnPress: func(core.PressEvent) {
					details.Set(!details.Get())
				},
				Children: []core.Node{
					iconFunc(func() *core.SVG {
						if details.Get() {
							return lucide.ChevronUp()
						}
						return lucide.ChevronDown()
					}, 12, func() string { return "text-gv-fg3" }),
					core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.SshSignDetails(cx)},
				},
			},
		},
	}
	return ui.Dialog{
		TestID:      "ssh-sign-approval",
		Open:        func() bool { return true },
		Title:       locales.SshSignTitle(cx),
		Description: locales.SshSignDescription(cx),
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.respondSSHApproval(prompt, sshagent.ApprovalDeny)
			}
		},
		Children: []core.Node{
			core.Func(func(cx *core.Scope) core.Node {
				cx.OnKey("escape", func() { m.respondSSHApproval(prompt, sshagent.ApprovalDeny) })
				return nil
			}),
			content,
		},
		Footer: []core.Node{
			ui.Button{
				TestID:  "ssh-sign-deny",
				Text:    locales.SshSignDeny(cx),
				Variant: ui.ButtonSecondary,
				OnPress: func() { m.respondSSHApproval(prompt, sshagent.ApprovalDeny) },
			},
			ui.Button{
				TestID:  "ssh-sign-allow",
				Text:    locales.SshSignAllowOnce(cx),
				Variant: ui.ButtonSecondary,
				OnPress: func() { m.respondSSHApproval(prompt, sshagent.ApprovalOnce) },
			},
			ui.Button{
				TestID:  "ssh-sign-remember",
				Text:    locales.SshSignRemember(cx),
				Variant: ui.ButtonPrimary,
				OnPress: func() { m.respondSSHApproval(prompt, sshagent.ApprovalRemember) },
			},
		},
	}
}

func sshUnlockNotice(m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		prompt := m.sshApproval.Get()
		if prompt == nil || !prompt.request.Locked {
			return nil
		}
		cx.OnKey("escape", func() { m.respondSSHApproval(prompt, sshagent.ApprovalDeny) })
		return core.View{
			TestID: "ssh-unlock-notice",
			Class:  "items-center gap-2",
			Children: []core.Node{
				core.Text{Class: "text-center text-[13px] font-medium text-gv-fg", Content: locales.SshUnlockTitle(cx)},
				core.Text{
					Class:   "text-center text-[12px] text-gv-fg2",
					Content: prompt.request.Fingerprint,
				},
				ui.Button{
					TestID:  "ssh-unlock-deny",
					Text:    locales.SshSignDeny(cx),
					Variant: ui.ButtonSecondary,
					OnPress: func() { m.respondSSHApproval(prompt, sshagent.ApprovalDeny) },
				},
			},
		}
	})
}
