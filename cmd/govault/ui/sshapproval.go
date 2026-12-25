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

func sshCallerField(cx *core.Scope, caller sshagent.CallerInfo) (string, string) {
	if name := strings.TrimSpace(caller.AppName); name != "" {
		return locales.SshSignApplication(cx), name
	}
	if name := strings.TrimSpace(caller.ProcessName); name != "" {
		return locales.SshSignProcess(cx), name
	}
	return "", locales.SshSignUnknownClient(cx)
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

func sshDivider() core.Node {
	return core.View{Class: "h-px bg-gv-line"}
}

func sshInfoRow(labelID, valueID, label, value string) core.Node {
	children := []core.Node{}
	if label != "" {
		children = append(children, core.Text{
			TestID:   labelID,
			Class:    "w-[120px] shrink-0 text-[12px] text-gv-fg3",
			MaxLines: 1,
			Content:  label,
		})
	}
	children = append(children, core.Text{
		TestID:  valueID,
		Class:   "flex-1 min-w-0 truncate text-[13px] font-medium text-gv-fg",
		Content: value,
	})
	return core.View{
		Class:    "flex-row items-center gap-3 px-3 py-2.5",
		Children: children,
	}
}

func sshCopyableDetail(cx *core.Scope, m *AppModel, testID, copyTestID, text, value, copiedTitle string) core.Node {
	return core.View{
		TestID: copyTestID,
		Role:   core.RoleButton,
		Label:  copiedTitle,
		Class:  "flex-row items-center gap-3 px-3 py-2.5 active:bg-gv-fill",
		OnPress: func(core.PressEvent) {
			m.CopyPlainValue(copiedTitle, value)
		},
		Children: []core.Node{
			core.Text{TestID: testID, Class: "flex-1 min-w-0 truncate font-mono text-[11.5px] text-gv-fg3", Content: text},
			icon(lucide.Copy(), 12, "shrink-0 text-gv-fg3"),
		},
	}
}

func approvalDialogFor(cx *core.Scope, m *AppModel, prompt *sshApproval) ui.Dialog {
	callerLabel, callerValue := sshCallerField(cx, prompt.request.Caller)
	callerDetail := sshCallerDetail(prompt.request.Caller)
	details := prompt.details
	if details == nil {
		details = core.NewSignal(cx, false)
	}
	detailNodes := []core.Node{}
	if callerDetail != "" {
		detailNodes = append(detailNodes, core.Show{
			When: details.Get,
			Then: func(cx *core.Scope) core.Node {
				return core.View{Children: []core.Node{
					sshDivider(),
					sshCopyableDetail(cx, m, "ssh-sign-caller-detail", "ssh-sign-copy-caller", callerDetail, callerDetail, locales.SshSignPathCopied(cx)),
				}}
			},
		})
	}
	if prompt.request.Fingerprint != "" {
		detailNodes = append(detailNodes, core.Show{
			When: details.Get,
			Then: func(cx *core.Scope) core.Node {
				return core.View{Children: []core.Node{
					sshDivider(),
					sshCopyableDetail(cx, m, "ssh-sign-fingerprint", "ssh-sign-copy-fingerprint",
						prompt.request.Fingerprint, prompt.request.Fingerprint, locales.FingerprintCopied(cx)),
				}}
			},
		})
	}
	cardChildren := []core.Node{
		sshInfoRow("ssh-sign-caller-label", "ssh-sign-caller", callerLabel, callerValue),
		sshDivider(),
		sshInfoRow("ssh-sign-key-label", "ssh-sign-key", locales.SshSignKeyName(cx), prompt.request.Comment),
		sshDivider(),
		core.View{
			TestID:   "ssh-sign-details",
			Role:     core.RoleButton,
			Label:    locales.SshSignDetails(cx),
			Expanded: details.Get,
			Class:    "flex-row items-center justify-between gap-3 px-3 py-2.5 active:bg-gv-fill",
			OnPress: func(core.PressEvent) {
				details.Set(!details.Get())
			},
			Children: []core.Node{
				core.Text{Class: "text-[12.5px] text-gv-fg2", Content: locales.SshSignDetails(cx)},
				iconFunc(func() *core.SVG {
					if details.Get() {
						return lucide.ChevronUp()
					}
					return lucide.ChevronDown()
				}, 12, func() string { return "text-gv-fg3" }),
			},
		},
	}
	cardChildren = append(cardChildren, detailNodes...)
	content := core.View{
		Class:    "rounded-[10px] border border-gv-line bg-gv-fill overflow-hidden",
		Children: cardChildren,
	}
	return ui.Dialog{
		TestID:                 "ssh-sign-approval",
		Open:                   func() bool { return true },
		Title:                  locales.SshSignTitle(cx),
		Description:            locales.SshSignDescription(cx),
		NoCloseOnBackdropPress: true,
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
