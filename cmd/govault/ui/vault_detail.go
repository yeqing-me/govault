package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func detailEmptyState(cx *core.Scope) core.Node {
	return core.View{
		TestID: "detail-empty",
		Class:  "flex-1 items-center justify-center p-8 gap-3",
		Children: []core.Node{
			core.View{
				Class:    "opacity-90 mb-1",
				Children: []core.Node{brandEmblem(56)},
			},
			core.Text{Class: "text-[15px] font-semibold text-gv-fg", Content: locales.NoItemSelected(cx)},
			core.Text{Class: "text-[12.5px] text-gv-fg2", Content: locales.NoItemSelectedHint(cx)},
			core.View{
				Class: "flex-row items-center gap-4 mt-2",
				Children: []core.Node{
					shortcutHint(cx, "mod+f", locales.ShortcutSearch(cx)),
					shortcutHint(cx, "mod+n", locales.ShortcutNewItem(cx)),
					shortcutHint(cx, "mod+l", locales.ShortcutLock(cx)),
				},
			},
		},
	}
}

func shortcutHint(cx *core.Scope, keys, label string) core.Node {
	return core.View{
		Class: "flex-row items-center gap-1.5",
		Children: []core.Node{
			keycap(cx.KeyLabel(keys)),
			core.Text{Class: "text-[11.5px] text-gv-fg3", Content: label},
		},
	}
}

func actionIcon(cx *core.Scope, testID, label string, glyph func() *core.SVG, onPress func()) core.Node {
	return ui.Button{
		TestID:   testID,
		Icon:     glyph,
		Label:    label,
		Variant:  ui.ButtonGhost,
		Side:     28,
		IconSize: 14,
		Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
		OnPress:  onPress,
	}
}

type fieldOpts struct {
	testID  string
	mono    bool
	accent  bool
	warning string
	value   func() string
	spans   func() []core.Span
	secret  bool
	actions []core.Node
}

func fieldRow(label string, o fieldOpts) core.Node {
	valueClass := "text-[13.5px] text-gv-fg"
	if o.mono {
		valueClass = "text-[13.5px] font-mono text-gv-fg"
	}
	if o.accent {
		valueClass = "text-[13.5px] text-gv-accent"
	}
	value := core.Text{
		TestID:      o.testID,
		Class:       valueClass,
		Selectable:  core.SelectableOn,
		ContentFunc: o.value,
		SpansFunc:   o.spans,
	}
	if o.secret {
		value.Selectable = core.SelectableOff
	}
	fields := []core.Node{
		core.Text{Class: "text-[11.5px] font-medium text-gv-fg2", Content: label},
		value,
	}
	if o.warning != "" {
		fields = append(fields, core.Text{Class: "text-[11.5px] font-medium text-gv-warn", Content: o.warning})
	}
	return core.View{
		Class: "flex-row items-center gap-3 pl-4 pr-2.5 py-2.5 min-h-[52px]",
		Children: []core.Node{
			core.View{
				Class:    "flex-1 gap-[3px] overflow-hidden",
				Children: fields,
			},
			core.View{Class: "flex-row items-center gap-0.5", Children: o.actions},
		},
	}
}

func staticValue(v string) func() string { return func() string { return v } }

func secretRow(cx *core.Scope, m *AppModel, c *state.Cipher, label, value, testID string, revealAction RepromptAction, mono bool, reveal *core.Signal[bool], copySecret func()) core.Node {
	return namedSecretRow(cx, m, c, label, label, value, testID, revealAction, mono, reveal, copySecret)
}

// namedSecretRow is a masked value under label; name is what its reveal
// and copy buttons say they reveal and copy.
func namedSecretRow(cx *core.Scope, m *AppModel, c *state.Cipher, label, name, value, testID string, revealAction RepromptAction, mono bool, reveal *core.Signal[bool], copySecret func()) core.Node {
	if reveal == nil {
		reveal = core.NewSignal(cx, false)
		cx.Cleanup(func() { reveal.Set(false) })
	}
	return fieldRow(label, fieldOpts{
		secret: true,
		testID: testID,
		mono:   true,
		spans: func() []core.Span {
			if !reveal.Get() {
				return []core.Span{{Content: maskedDots(len(value)), Class: "text-gv-fg2"}}
			}
			if mono {
				return passwordSpans(value)
			}
			return []core.Span{{Content: value}}
		},
		actions: []core.Node{
			ui.Button{
				TestID:   testID + "-reveal",
				Icon:     func() *core.SVG { return eyeIcon(reveal.Get()) },
				Label:    locales.RevealField(cx, name),
				Variant:  ui.ButtonGhost,
				Side:     28,
				IconSize: 14,
				Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
				OnPress: func() {
					if reveal.Get() {
						reveal.Set(false)
						return
					}
					m.GateReprompt(cx, c, revealAction, func() { reveal.Set(true) })
				},
			},
			actionIcon(cx, testID+"-copy", locales.CopyField(cx, name), lucide.Copy, copySecret),
		},
	})
}

func DetailPaneView(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		if m.MultiSelected() {
			return SelectionPaneView(cx, m)
		}
		c := m.ActiveCipher.Get()
		if c == nil {
			return detailEmptyState(cx)
		}
		return detailContent(cx, m, c)
	})
}

func detailContent(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	hasSelection := core.NewSignal(cx, false)
	cx.Effect(func() {
		// A registered shortcut would swallow the native selection's Copy.
		if hasSelection.Get() || c.Login == nil || c.Login.Password == "" || m.PasswordHidden(c) {
			return
		}
		cx.OnKeyWith("mod+c", core.KeyOptions{When: core.KeyNotEditing}, func() {
			m.GateReprompt(cx, c, RepromptCopyPassword, func() {
				m.CopySecretValue(locales.PasswordCopied(cx), c.Login.Password)
			})
		})
	})
	isTrash := c.DeletedDate != nil
	offline := func() bool { return m.SyncState.Get() == SyncOffline }
	copyPlain := func(copiedTitle, v string) func() { return func() { m.CopyPlainValue(copiedTitle, v) } }

	var blocks []core.Node

	if c.Card != nil {
		blocks = append(blocks, cardVisual(m, c))
	}

	if c.Login != nil {
		var rows []core.Node
		if c.Login.Username != "" {
			rows = append(rows, fieldRow(locales.Username(cx), fieldOpts{
				testID:  "detail-username",
				value:   staticValue(c.Login.Username),
				actions: []core.Node{actionIcon(cx, "detail-copy-user", locales.CopyUsername(cx), lucide.Copy, copyPlain(locales.UsernameCopied(cx), c.Login.Username))},
			}))
		}
		if c.Login.Password != "" && m.PasswordHidden(c) {
			rows = append(rows, fieldRow(locales.Password(cx), fieldOpts{
				testID: "detail-password-value",
				value:  staticValue(locales.HiddenByOrganization(cx)),
			}))
		} else if c.Login.Password != "" {
			warning := ""
			if c.Type == api.CipherTypeLogin && health.WeaknessOf(c.Login.Password) != health.NotWeak {
				warning = locales.WeakPassword(cx)
			}
			rows = append(rows, fieldRow(locales.Password(cx), fieldOpts{
				testID:  "detail-password-value",
				secret:  true,
				warning: warning,
				mono:    true,
				spans: func() []core.Span {
					if m.RevealPW.Get() {
						return passwordSpans(c.Login.Password)
					}
					return []core.Span{{Content: maskedDots(len(c.Login.Password)), Class: "text-gv-fg2"}}
				},
				actions: []core.Node{
					ui.Button{
						TestID:   "detail-reveal-pw",
						Icon:     func() *core.SVG { return eyeIcon(m.RevealPW.Get()) },
						Label:    locales.RevealPassword(cx),
						Variant:  ui.ButtonGhost,
						Side:     28,
						IconSize: 14,
						Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
						OnPress: func() {
							if m.RevealPW.Get() {
								m.RevealPW.Set(false)
								return
							}
							m.GateReprompt(cx, c, RepromptRevealPassword, func() { m.RevealPW.Set(true) })
						},
					},
					actionIcon(cx, "detail-copy-pw", locales.CopyPassword(cx), lucide.Copy, func() {
						m.GateReprompt(cx, c, RepromptCopyPassword, func() { m.CopySecretValue(locales.PasswordCopied(cx), c.Login.Password) })
					}),
				},
			}))
		}
		if strings.TrimSpace(c.Login.TOTP) != "" {
			rows = append(rows, totpRow(cx, m, c))
		}
		rows = append(rows, detailPasskeyRows(cx, c)...)
		if len(rows) > 0 {
			blocks = append(blocks, section(locales.Credentials(cx), card(rows...)))
		}

		if len(c.Login.URIs) > 0 {
			var uriRows []core.Node
			for i, u := range c.Login.URIs {
				uri := u.URI
				label := locales.Website(cx)
				if len(c.Login.URIs) > 1 {
					label = locales.WebsiteNumbered(cx, i+1)
				}
				uriRows = append(uriRows, fieldRow(label, fieldOpts{
					accent: true,
					value:  staticValue(uri),
					actions: []core.Node{
						actionIcon(cx, "", locales.OpenWebsite(cx), lucide.ExternalLink, func() { cx.OpenURL(uri, nil) }),
						actionIcon(cx, "", locales.CopyWebsite(cx), lucide.Copy, copyPlain(locales.WebsiteCopied(cx), uri)),
					},
				}))
			}
			blocks = append(blocks, section(locales.Websites(cx), card(uriRows...)))
		}
	}

	if fields := c.RecordFields(); len(fields) > 0 {
		hidden := m.PasswordHidden(c)
		var rows []core.Node
		for _, f := range fields {
			label := recordFieldLabel(cx, f.Name)
			id := "detail-" + f.Name
			if f.Secret && hidden {
				rows = append(rows, fieldRow(label, fieldOpts{testID: id, value: staticValue(locales.HiddenByOrganization(cx))}))
				continue
			}
			value := *f.Value
			if value == "" {
				continue
			}
			if f.Secret {
				rows = append(rows, secretRow(cx, m, c, label, value, id, RepromptRevealField, false, nil, func() {
					m.GateReprompt(cx, c, RepromptCopyField, func() { m.CopySecretValue(locales.Copied(cx, label), value) })
				}))
				continue
			}
			if f.Name == "accountType" {
				for _, o := range bankTypeOptions(cx, value) {
					if o.Value == value {
						value = o.Label
						break
					}
				}
			}
			rows = append(rows, fieldRow(label, fieldOpts{
				testID:  id,
				value:   staticValue(value),
				actions: []core.Node{actionIcon(cx, id+"-copy", locales.CopyField(cx, label), lucide.Copy, copyPlain(locales.Copied(cx, label), value))},
			}))
		}
		if len(rows) > 0 {
			blocks = append(blocks, section(CipherTypeLabel(cx, c.Type), card(rows...)))
		}
	}
	if k := c.SSHKey; k != nil {
		blocks = append(blocks, sshKeySection(cx, m, c, k))
	}

	if c.Card != nil {
		var rows []core.Node
		if c.Card.CardholderName != "" {
			rows = append(rows, fieldRow(locales.CardholderName(cx), fieldOpts{
				value:   staticValue(c.Card.CardholderName),
				actions: []core.Node{actionIcon(cx, "", locales.CopyCardholder(cx), lucide.Copy, copyPlain(locales.CardholderNameCopied(cx), c.Card.CardholderName))},
			}))
		}
		if c.Card.Number != "" {
			rows = append(rows, fieldRow(locales.CardNumber(cx), fieldOpts{
				testID: "detail-card-number",
				secret: true,
				mono:   true,
				value: func() string {
					if m.RevealCard.Get() {
						return c.Card.Number
					}
					return maskCardNumber(c.Card.Number)
				},
				actions: []core.Node{
					ui.Button{
						Icon:     func() *core.SVG { return eyeIcon(m.RevealCard.Get()) },
						Label:    locales.RevealCardNumber(cx),
						Variant:  ui.ButtonGhost,
						Side:     28,
						IconSize: 14,
						Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
						OnPress: func() {
							if m.RevealCard.Get() {
								m.RevealCard.Set(false)
								return
							}
							m.GateReprompt(cx, c, RepromptRevealCardNumber, func() { m.RevealCard.Set(true) })
						},
					},
					actionIcon(cx, "", locales.CopyCardNumber(cx), lucide.Copy, func() {
						m.GateReprompt(cx, c, RepromptCopyCardNumber, func() { m.CopySecretValue(locales.CardNumberCopied(cx), c.Card.Number) })
					}),
				},
			}))
		}
		if c.Card.ExpMonth != "" || c.Card.ExpYear != "" {
			exp := strings.Trim(c.Card.ExpMonth+" / "+c.Card.ExpYear, " /")
			warning := ""
			if c.Card.Expiry(time.Now()).Expired() {
				warning = locales.ExpiredCard(cx)
			}
			rows = append(rows, fieldRow(locales.Expiration(cx), fieldOpts{
				warning: warning,
				mono:    true,
				value:   staticValue(exp),
				actions: []core.Node{actionIcon(cx, "", locales.CopyExpiration(cx), lucide.Copy, copyPlain(locales.ExpirationCopied(cx), exp))},
			}))
		}
		if c.Card.Code != "" {
			rows = append(rows, secretRow(cx, m, c, locales.SecurityCode(cx), c.Card.Code, "detail-card-code", RepromptRevealSecurityCode, true, nil, func() {
				m.GateReprompt(cx, c, RepromptCopySecurityCode, func() { m.CopySecretValue(locales.SecurityCodeCopied(cx), c.Card.Code) })
			}))
		}
		if c.Card.Brand != "" {
			rows = append(rows, fieldRow(locales.Brand(cx), fieldOpts{value: staticValue(c.Card.Brand)}))
		}
		if len(rows) > 0 {
			blocks = append(blocks, section(locales.CardDetails(cx), card(rows...)))
		}
	}

	if id := c.Identity; id != nil {
		plainRow := func(label, copiedTitle, v string) core.Node {
			if strings.TrimSpace(v) == "" {
				return nil
			}
			return fieldRow(label, fieldOpts{
				value:   staticValue(v),
				actions: []core.Node{actionIcon(cx, "", locales.CopyField(cx, label), lucide.Copy, copyPlain(copiedTitle, v))},
			})
		}
		fullName := strings.Join(strings.Fields(strings.Join([]string{id.Title, id.FirstName, id.MiddleName, id.LastName}, " ")), " ")
		personal := nonNil(
			plainRow(locales.FullName(cx), locales.FullNameCopied(cx), fullName),
			plainRow(locales.Company(cx), locales.CompanyCopied(cx), id.Company),
			plainRow(locales.Email(cx), locales.EmailCopied(cx), id.Email),
			plainRow(locales.Phone(cx), locales.PhoneCopied(cx), id.Phone),
			plainRow(locales.Username(cx), locales.UsernameCopied(cx), id.Username),
		)
		if len(personal) > 0 {
			blocks = append(blocks, section(locales.Personal(cx), card(personal...)))
		}
		street := strings.TrimSpace(id.Address1)
		cityLine := strings.TrimSpace(strings.Join(strings.Fields(strings.Join([]string{id.City + ",", id.State, id.PostalCode}, " ")), " "))
		cityLine = strings.Trim(cityLine, ", ")
		addr := strings.Trim(strings.Join(nonEmpty(street, cityLine, id.Country), "\n"), "\n")
		if addr != "" {
			blocks = append(blocks, section(locales.Address(cx), card(fieldRow(locales.Address(cx), fieldOpts{
				value:   staticValue(addr),
				actions: []core.Node{actionIcon(cx, "", locales.CopyAddress(cx), lucide.Copy, copyPlain(locales.AddressCopied(cx), strings.ReplaceAll(addr, "\n", ", ")))},
			}))))
		}
		var docs []core.Node
		document := func(label, value, testID, copied string, reveal, copyAction RepromptAction) {
			if value == "" {
				return
			}
			if m.PasswordHidden(c) {
				docs = append(docs, fieldRow(label, fieldOpts{testID: testID, value: staticValue(locales.HiddenByOrganization(cx))}))
				return
			}
			docs = append(docs, secretRow(cx, m, c, label, value, testID, reveal, false, nil, func() {
				m.GateReprompt(cx, c, copyAction, func() { m.CopySecretValue(copied, value) })
			}))
		}
		document(locales.SocialSecurityNumber(cx), id.SSN, "detail-ssn", locales.SsnCopied(cx), RepromptRevealSSN, RepromptCopySSN)
		document(locales.PassportNumber(cx), id.PassportNumber, "detail-passportNumber", locales.PassportNumberCopied(cx), RepromptRevealField, RepromptCopyField)
		document(locales.LicenseNumber(cx), id.LicenseNumber, "detail-licenseNumber", locales.LicenseNumberCopied(cx), RepromptRevealField, RepromptCopyField)
		if len(docs) > 0 {
			blocks = append(blocks, section(locales.Documents(cx), card(docs...)))
		}
	}

	if len(c.Fields) > 0 {
		var rows []core.Node
		for i, f := range c.Fields {
			field := f
			testID := fmt.Sprintf("detail-field-%d", i)
			if field.Type == 1 && m.PasswordHidden(c) {
				rows = append(rows, fieldRow(field.Name, fieldOpts{testID: testID, value: staticValue(locales.HiddenByOrganization(cx))}))
				continue
			}
			if field.Type == 1 {
				rows = append(rows, secretRow(cx, m, c, field.Name, field.Value, testID, RepromptRevealField, true, nil, func() {
					m.GateReprompt(cx, c, RepromptCopyField, func() { m.CopySecretValue(locales.Copied(cx, field.Name), field.Value) })
				}))
				continue
			}
			rows = append(rows, fieldRow(field.Name, fieldOpts{
				value:   staticValue(field.Value),
				actions: []core.Node{actionIcon(cx, "", locales.CopyField(cx, field.Name), lucide.Copy, copyPlain(locales.Copied(cx, field.Name), field.Value))},
			}))
		}
		blocks = append(blocks, section(locales.CustomFields(cx), card(rows...)))
	}

	if c.Login != nil && len(c.PasswordHistory) > 0 && !m.PasswordHidden(c) {
		blocks = append(blocks, passwordHistorySection(cx, m, c))
	}

	if strings.TrimSpace(c.Notes) != "" {
		blocks = append(blocks, section(locales.Notes(cx), card(core.View{
			Class: "px-4 py-3",
			Children: []core.Node{
				core.Text{
					Class:      "text-[13px] leading-[19px] text-gv-fg",
					Selectable: core.SelectableOn,
					Content:    c.Notes,
				},
			},
		})))
	}

	if n := attachmentsSection(cx, m, c); n != nil {
		blocks = append(blocks, n)
	}

	blocks = append(blocks, metadataFooter(cx, m, c, isTrash, offline))

	return core.View{
		TestID: "detail-view",
		Class:  "flex-1",
		Children: []core.Node{
			core.Scroll{
				Class: "flex-1",
				Children: []core.Node{
					core.View{
						TestID:          "detail-content",
						Selectable:      true,
						OnTextSelection: func(s core.TextSelection) { hasSelection.Set(s.Text != "") },
						Class:           "w-full max-w-[680px] self-center px-7 pt-6 pb-8 gap-5",
						Children: append([]core.Node{
							detailHeader(cx, m, c, isTrash, offline),
						}, blocks...),
					},
				},
			},
		},
	}
}

func sshKeySection(cx *core.Scope, m *AppModel, c *state.Cipher, k *state.SSHKey) core.Node {
	var rows []core.Node
	if k.KeyFingerprint != "" {
		rows = append(rows, fieldRow(locales.Fingerprint(cx), fieldOpts{
			testID:  "detail-ssh-fingerprint",
			mono:    true,
			value:   staticValue(k.KeyFingerprint),
			actions: []core.Node{actionIcon(cx, "detail-ssh-fingerprint-copy", locales.CopyFingerprint(cx), lucide.Copy, func() { m.CopyPlainValue(locales.FingerprintCopied(cx), k.KeyFingerprint) })},
		}))
	}
	if k.PublicKey != "" {
		rows = append(rows, fieldRow(locales.PublicKey(cx), fieldOpts{
			testID:  "detail-ssh-public",
			mono:    true,
			value:   staticValue(k.PublicKey),
			actions: []core.Node{actionIcon(cx, "detail-ssh-public-copy", locales.CopyPublicKey(cx), lucide.Copy, func() { m.CopyPlainValue(locales.PublicKeyCopied(cx), k.PublicKey) })},
		}))
	}
	if k.PrivateKey != "" && m.PasswordHidden(c) {
		rows = append(rows, fieldRow(locales.PrivateKey(cx), fieldOpts{
			testID: "detail-ssh-private",
			value:  staticValue(locales.HiddenByOrganization(cx)),
		}))
	} else if k.PrivateKey != "" {
		priv := strings.TrimSpace(k.PrivateKey)
		rows = append(rows, secretRow(cx, m, c, locales.PrivateKey(cx), priv, "detail-ssh-private", RepromptRevealPrivateKey, false, nil, func() {
			m.GateReprompt(cx, c, RepromptCopyPrivateKey, func() { m.CopySecretValue(locales.PrivateKeyCopied(cx), k.PrivateKey) })
		}))
	}
	return section(locales.TypeSSHKey(cx), card(rows...))
}

func passwordHistorySection(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	open := core.NewSignal(cx, false)
	title := locales.PasswordHistory(cx, len(c.PasswordHistory))
	return core.View{
		Class: "gap-1.5",
		Children: []core.Node{
			core.View{
				TestID:   "detail-history-toggle",
				Role:     core.RoleButton,
				Label:    title,
				Expanded: open.Get,
				Class:    "flex-row items-center gap-1 px-1 self-start",
				OnPress:  func(core.PressEvent) { open.Set(!open.Get()) },
				Children: []core.Node{
					core.Text{Class: "text-[11.5px] font-semibold text-gv-fg2", Content: title},
					iconFunc(func() *core.SVG {
						if open.Get() {
							return lucide.ChevronDown()
						}
						return lucide.ChevronRight()
					}, 11, func() string { return "text-gv-fg2" }),
				},
			},
			core.Show{
				When: open.Get,
				Then: func(cx *core.Scope) core.Node {
					rows := make([]core.Node, 0, len(c.PasswordHistory))
					for i, h := range c.PasswordHistory {
						pw := h.Password
						label := locales.UsedUntil(cx, h.LastUsedDate.Local())
						rows = append(rows, namedSecretRow(cx, m, c, label, locales.OldPassword(cx), pw, fmt.Sprintf("detail-history-%d", i), RepromptRevealOldPassword, true, nil, func() {
							m.GateReprompt(cx, c, RepromptCopyOldPassword, func() { m.CopySecretValue(locales.OldPasswordCopied(cx), pw) })
						}))
					}
					return card(rows...)
				},
			},
		},
	}
}

func nonNil(nodes ...core.Node) []core.Node {
	var out []core.Node
	for _, n := range nodes {
		if n != nil {
			out = append(out, n)
		}
	}
	return out
}

func nonEmpty(values ...string) []string {
	var out []string
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

func cipherBrand(c *state.Cipher) string {
	if c.Card != nil {
		return c.Card.Brand
	}
	return ""
}

func favoriteLabel(cx *core.Scope, c *state.Cipher) string {
	if c.Favorite {
		return locales.RemoveFromFavorites(cx)
	}
	return locales.AddToFavorites(cx)
}

func detailHeader(cx *core.Scope, m *AppModel, c *state.Cipher, isTrash bool, offline func() bool) core.Node {
	pills := []core.Node{pill(typeGlyphOrGlobe(c.Type), CipherTypeLabel(cx, c.Type))}
	if c.FolderID != nil && *c.FolderID != "" {
		for _, f := range m.Folders.Get() {
			if f.ID == *c.FolderID {
				pills = append(pills, pill(lucide.Folder, f.Name))
				break
			}
		}
	}
	if org := m.OrganizationName(c.OrganizationID); org != "" {
		pills = append(pills, pill(lucide.Building, org))
	}
	for _, col := range m.cipherCollections(c) {
		pills = append(pills, pill(lucide.Library, col.Name))
	}
	readOnly := m.CipherReadOnly(c)
	if readOnly {
		pills = append(pills, pill(lucide.Eye, locales.ViewOnly(cx)))
	}
	if c.Reprompt == 1 {
		pills = append(pills, pill(lucide.ShieldCheck, locales.PasswordReprompt(cx)))
	}
	editLocked := func() bool { return offline() || !m.canEditItem(c) }
	if isTrash {
		pills = append(pills, pill(lucide.Trash, locales.InTrash(cx)))
	}
	if c.ArchivedDate != nil {
		pills = append(pills, pill(lucide.Archive, locales.Archived(cx)))
	}

	var actions []core.Node
	if isTrash && readOnly {
		actions = nil
	} else if isTrash {
		actions = []core.Node{
			ui.Button{
				TestID:   "detail-hard-delete",
				Text:     locales.DeletePermanently(cx),
				Variant:  ui.ButtonSecondary,
				Disabled: offline,
				OnPress:  func() { m.HardDeleteActive(cx) },
			},
			ui.Button{
				TestID:   "detail-restore",
				Text:     locales.Restore(cx),
				Icon:     lucide.RotateCcw,
				Variant:  ui.ButtonPrimary,
				Disabled: offline,
				OnPress:  m.RestoreActive,
			},
		}
	} else {
		actions = []core.Node{
			ui.IconButton{
				TestID: "detail-favorite",
				Icon: func() *core.SVG {
					if c.Favorite {
						return FilledStar()
					}
					return lucide.Star()
				},
				Label:    favoriteLabel(cx, c),
				Size:     28,
				IconSize: 16,
				Tint: func() core.Color {
					if c.Favorite {
						return themeColor(cx, "gv-star")
					}
					return themeColor(cx, "gv-fg2")
				},
				Disabled: func() bool { return offline() || readOnly || !m.CanFavorite(c) },
				OnPress:  m.ToggleFavorite,
			},
			archiveButton(cx, m, c),
			core.Show{
				When: func() bool { return len(m.Organizations.Get()) > 0 },
				Then: func(cx *core.Scope) core.Node {
					ref := new(core.Ref)
					return core.View{Ref: ref, Children: []core.Node{ui.IconButton{
						TestID: "detail-collections", Icon: lucide.Library, Size: 28, IconSize: 16,
						Tint:    func() core.Color { return themeColor(cx, "gv-fg2") },
						Tooltip: func() string { return locales.Collections(cx) },
						LabelFunc: func() string {
							if ownerID(c) == "" {
								return locales.AssignCollection(cx)
							}
							org := m.OrganizationName(c.OrganizationID)
							if org == "" {
								org = locales.AnOrganization(cx)
							}
							var names []string
							for _, col := range m.cipherCollections(c) {
								if col.Name != "" {
									names = append(names, col.Name)
								}
							}
							if len(names) > 0 {
								org = locales.OrganizationCollections(cx, org, joinList(names))
							}
							return locales.Collections(cx) + " · " + org
						},
						Disabled: func() bool { return !m.writesAllowed() || !m.canEditItem(c) || len(m.Collections.Get()) == 0 },
						OnPress: func() {
							if b, ok := ref.Bounds(); ok && b.Size.Height > 0 {
								at := core.Point{X: b.Origin.X, Y: b.Origin.Y + b.Size.Height}
								desktop.PopupMenu(cx, m.collectionMenu(cx, []*state.Cipher{c}), at, nil)
							}
						},
					}}}
				},
			},
			ui.IconButton{
				TestID:   "detail-clone",
				Icon:     lucide.CopyPlus,
				Label:    locales.CloneItem(cx),
				Size:     28,
				IconSize: 15,
				Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
				Disabled: func() bool { return !m.CanClone(c) },
				OnPress:  func() { m.CloneActive(cx) },
			},
			ui.Button{
				TestID:   "detail-edit",
				Text:     locales.Edit(cx),
				Icon:     lucide.Pencil,
				Variant:  ui.ButtonSecondary,
				Disabled: editLocked,
				OnPress:  func() { m.StartEditCipher(cx) },
			},
		}
	}

	return core.View{
		Class: "flex-row flex-wrap items-center justify-end gap-3 pb-1",
		Children: []core.Node{
			core.View{Class: "flex-1 min-w-[240px] flex-row items-center gap-4", Children: []core.Node{
				core.Dynamic(func(cx *core.Scope) core.Node {
					return siteEmblem(m, cipherURIs(c), c.Name, c.Type, cipherBrand(c), 56)
				}),
				core.View{
					Class: "flex-1 gap-1.5 overflow-hidden",
					Children: []core.Node{
						core.Text{
							TestID:   "detail-title",
							MaxLines: 2,
							Class:    "text-[21px] font-semibold text-gv-fg",
							Content:  c.Name,
						},
						core.View{Class: "flex-row items-center gap-1.5 flex-wrap", Children: pills},
					},
				},
			}},
			core.View{Class: "flex-row flex-wrap items-center justify-end gap-2", Children: actions},
		},
	}
}

// archiveButton moves the item to the Archive or back, as Bitwarden's
// clients offer it for any item not in Trash.
func archiveButton(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	if c.ArchivedDate != nil {
		return ui.IconButton{
			TestID:   "detail-unarchive",
			Icon:     lucide.ArchiveRestore,
			Label:    locales.UnarchiveAction(cx),
			Size:     28,
			IconSize: 15,
			Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
			Disabled: func() bool { return !m.CanUnarchiveItem(c) },
			OnPress:  func() { m.ArchiveActive(cx, false) },
		}
	}
	return ui.IconButton{
		TestID:   "detail-archive",
		Icon:     lucide.Archive,
		Label:    locales.ArchiveAction(cx),
		Size:     28,
		IconSize: 15,
		Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
		Disabled: func() bool { return !m.CanArchiveItem(c) },
		OnPress:  func() { m.ArchiveActive(cx, true) },
	}
}

func typeGlyphOrGlobe(t api.CipherType) func() *core.SVG {
	if g := typeGlyph(t); g != nil {
		return g
	}
	return lucide.Globe
}

func totpRow(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	urgent := func() bool {
		rem := m.TOTPRemaining.Get()
		return rem > 0 && rem <= 5
	}
	return core.View{
		TestID: "detail-totp-section",
		Class:  "flex-row items-center gap-3 pl-4 pr-2.5 py-2.5 min-h-[60px]",
		Children: []core.Node{
			core.View{
				Class: "flex-1 gap-[3px]",
				Children: []core.Node{
					core.Text{Class: "text-[11.5px] font-medium text-gv-fg2", Content: locales.VerificationCode(cx)},
					core.View{
						Class: "flex-row items-center gap-3",
						Children: []core.Node{
							core.Text{
								TestID:     "detail-totp-code",
								Selectable: core.SelectableOff,
								ClassFunc: func() string {
									if urgent() {
										return "text-[22px] font-mono font-semibold tracking-[1px] text-gv-danger tabular-nums"
									}
									return "text-[22px] font-mono font-semibold tracking-[1px] text-gv-accent tabular-nums"
								},
								ContentFunc: func() string {
									code := m.TOTPCode.Get()
									if code == "" {
										return "––– –––"
									}
									if c.Reprompt == 1 && m.TOTPRevealedID.Get() != c.ID {
										return strings.Repeat("•", len(code)/2) + " " + strings.Repeat("•", len(code)-len(code)/2)
									}
									return FormatTOTPCode(code)
								},
							},
							core.View{
								Class: "flex-row items-center gap-1.5",
								Children: []core.Node{
									ui.ProgressRing{
										Size:  16,
										Label: locales.TimeRemaining(cx),
										Value: func() float32 {
											period := m.TOTPPeriod.Get()
											if period <= 0 {
												return 0
											}
											return float32(m.TOTPRemaining.Get()) * 100 / float32(period)
										},
										Tint: func() core.Color {
											if urgent() {
												return themeColor(cx, "gv-danger")
											}
											return themeColor(cx, "gv-accent")
										},
									},
									core.Text{
										Class: "text-[12px] text-gv-fg2 tabular-nums",
										ContentFunc: func() string {
											rem := m.TOTPRemaining.Get()
											if rem <= 0 {
												return ""
											}
											return locales.SecondsLeft(cx, rem)
										},
									},
								},
							},
						},
					},
				},
			},
			core.Show{
				When: func() bool { return c.Reprompt == 1 },
				Then: func(cx *core.Scope) core.Node {
					return ui.Button{
						TestID:   "detail-reveal-totp",
						Icon:     func() *core.SVG { return eyeIcon(m.TOTPRevealedID.Get() == c.ID) },
						Label:    locales.RevealVerificationCode(cx),
						Variant:  ui.ButtonGhost,
						Side:     28,
						IconSize: 14,
						Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
						OnPress: func() {
							if m.TOTPRevealedID.Get() == c.ID {
								m.TOTPRevealedID.Set("")
								return
							}
							id := c.ID
							m.GateReprompt(cx, c, RepromptRevealTOTP, func() {
								if cur := m.ActiveCipher.Get(); cur != nil && cur.ID == id {
									m.TOTPRevealedID.Set(id)
								}
							})
						},
					}
				},
			},
			actionIcon(cx, "detail-copy-totp", locales.CopyVerificationCode(cx), lucide.Copy, func() {
				m.GateReprompt(cx, c, RepromptCopyTOTP, func() {
					if code := m.TOTPCode.Get(); code != "" {
						m.CopySecretValue(locales.VerificationCodeCopied(cx), code)
					}
				})
			}),
		},
	}
}

func cardVisual(m *AppModel, c *state.Cipher) core.Node {
	p := paletteFor(c.Name, c.Type, c.Card.Brand)
	brand := strings.ToUpper(c.Card.Brand)
	if brand == "" {
		brand = locales.CardPictureBrand(m.Scope)
	}
	exp := ""
	if c.Card.ExpMonth != "" || c.Card.ExpYear != "" {
		yr := c.Card.ExpYear
		if len(yr) == 4 {
			yr = yr[2:]
		}
		exp = c.Card.ExpMonth + "/" + yr
	}
	white := func(a float32) core.Color { return core.RGBA(0xffffff, a) }
	label := func(s string) core.Node {
		return core.Text{Content: s, Style: core.Style{FontSize: 9, FontWeight: core.FontWeightSemibold, Color: white(0.65), LetterSpacing: 0.8}}
	}
	return core.View{
		Class: "items-center py-1",
		Children: []core.Node{
			core.View{
				Style: core.Style{
					Width: core.Pt(320), Height: core.Pt(196), Padding: core.All(20),
					CornerRadius: 16, BorderCurve: core.BorderCurveContinuous,
					JustifyContent: core.JustifySpaceBetween,
					Gradients: []core.Gradient{
						core.LinearGradient(135, core.RGBA(0xffffff, 0.18), core.RGBA(0xffffff, 0)),
						core.LinearGradient(160, core.RGB(p.top), core.RGB(p.bottom)),
					},
					Shadows: []core.BoxShadow{
						ui.Shadow(0, 14, 30, -12, core.RGBA(p.bottom, 0.6)),
						core.Ring(0.5, core.RGBA(0x000000, 0.12)),
					},
				},
				Children: []core.Node{
					core.View{
						Class: "flex-row items-center justify-between",
						Children: []core.Node{
							core.View{
								Style: core.Style{
									Width: core.Pt(36), Height: core.Pt(27), CornerRadius: 5,
									Gradients: []core.Gradient{core.LinearGradient(135, core.RGB(0xf6dd9a), core.RGB(0xc79a3c))},
									Shadows:   []core.BoxShadow{core.Ring(0.5, core.RGBA(0x000000, 0.2))},
								},
							},
							core.Text{Content: brand, Style: core.Style{FontSize: 17, FontWeight: core.FontWeightBold, Color: core.RGB(0xffffff), LetterSpacing: 1.2}},
						},
					},
					core.Text{
						Class:      "font-mono",
						Selectable: core.SelectableOff,
						ContentFunc: func() string {
							if m.RevealCard.Get() {
								return c.Card.Number
							}
							return maskCardNumber(c.Card.Number)
						},
						Style: core.Style{FontSize: 17, Color: core.RGB(0xffffff), LetterSpacing: 1},
					},
					core.View{
						Class: "flex-row items-end justify-between",
						Children: []core.Node{
							core.View{Class: "gap-0.5", Children: []core.Node{
								label(locales.CardPictureCardholder(m.Scope)),
								core.Text{Content: strings.ToUpper(c.Card.CardholderName), Style: core.Style{FontSize: 12.5, FontWeight: core.FontWeightMedium, Color: core.RGB(0xffffff), LetterSpacing: 0.6}},
							}},
							core.View{Class: "gap-0.5 items-end", Children: []core.Node{
								label(locales.CardPictureExpires(m.Scope)),
								core.Text{Class: "font-mono", Content: exp, Style: core.Style{FontSize: 12.5, Color: core.RGB(0xffffff)}},
							}},
						},
					},
				},
			},
		},
	}
}

func metadataFooter(cx *core.Scope, m *AppModel, c *state.Cipher, isTrash bool, offline func() bool) core.Node {
	var lines []core.Node
	if c.RevisionDate != nil {
		lines = append(lines, core.Text{Class: "text-[11.5px] text-gv-fg3", Content: locales.UpdatedOn(cx, c.RevisionDate.Local())})
	}
	if c.CreationDate != nil {
		lines = append(lines, core.Text{Class: "text-[11.5px] text-gv-fg3", Content: locales.CreatedOn(cx, c.CreationDate.Local())})
	}
	if isTrash && c.DeletedDate != nil {
		lines = append(lines, core.Text{Class: "text-[11.5px] text-gv-fg3", Content: locales.DeletedWhen(cx, formatRelativeTime(cx, *c.DeletedDate))})
	}
	children := []core.Node{core.View{Class: "flex-1 gap-0.5", Children: lines}}
	if !isTrash && !m.CipherReadOnly(c) {
		children = append(children, ui.Button{
			TestID:    "detail-trash",
			Text:      locales.MoveToTrash(cx),
			Variant:   ui.ButtonGhost,
			Size:      ui.SizeSmall,
			Icon:      lucide.Trash,
			Tint:      func() core.Color { return themeColor(cx, "gv-danger") },
			TextStyle: core.Style{Color: themeColor(cx, "gv-danger"), FontWeight: core.FontWeightMedium},
			Disabled:  offline,
			Busy:      m.TrashBusy.Get,
			OnPress:   m.SoftDeleteActive,
		})
	}
	return core.View{
		Class:    "flex-row items-center pt-1 px-1",
		Children: children,
	}
}

func maskCardNumber(num string) string {
	digits := strings.ReplaceAll(num, " ", "")
	if len(digits) <= 4 {
		return "••••"
	}
	return "•••• •••• •••• " + digits[len(digits)-4:]
}

func cipherURIs(c *state.Cipher) []string {
	if c == nil || c.Login == nil {
		return nil
	}
	out := make([]string, 0, len(c.Login.URIs))
	for _, u := range c.Login.URIs {
		out = append(out, u.URI)
	}
	return out
}
