package ui

import (
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const compactSearchWidth = 280

func searchField(cx *core.Scope, m *AppModel) core.Node {
	focused := core.NewSignal(cx, false)
	hint := cx.KeyLabel("mod+f")
	selectFirst := func() {
		if m.searchComposing || m.EditMode.Get() || m.FilteredItems.Len() == 0 {
			return
		}
		m.SelectCipher(cx, m.FilteredItems.KeyAt(0))
		m.itemListRef.ScrollTo(core.Point{}, false)
		m.listRef.Focus()
	}
	cx.OnKeyWith("down", core.KeyOptions{When: core.KeyAlways, FocusWithin: &m.SearchRef}, selectFirst)
	cx.Cleanup(func() { m.searchComposing = false })
	input := base.Input{
		TestID:              "vault-search",
		Ref:                 &m.SearchRef,
		Placeholder:         locales.SearchVault(cx),
		NoAutoCorrect:       true,
		Role:                core.RoleSearchField,
		Value:               m.SearchQuery.Get,
		OnChange:            m.SetSearchQuery,
		OnFocus:             func() { focused.Set(true) },
		OnBlur:              func() { focused.Set(false); m.searchComposing = false },
		OnCompositionChange: func(c core.Composition) { m.searchComposing = c.Composing },
		SubmitBehavior:      core.SubmitBehaviorSubmit,
		OnSubmit:            func(string) { selectFirst() },
		Class:               "flex-1 h-full text-[13px] text-gv-fg",
		StyleFunc: func() core.Style {
			return core.Style{PlaceholderColor: themeColor(cx, "gv-fg3"), CaretColor: themeColor(cx, "gv-accent"), Background: core.Transparent, BorderWidth: 0}
		},
	}
	children := []core.Node{
		icon(lucide.Search(), 13, "text-gv-fg3"),
		input,
		core.Show{
			When: func() bool { return m.ListW.Get() >= compactSearchWidth && m.SearchQuery.Get() == "" },
			Then: func(cx *core.Scope) core.Node { return keycap(hint) },
		},
		core.Show{
			When: func() bool { return m.SearchQuery.Get() != "" },
			Then: func(cx *core.Scope) core.Node {
				return ui.Button{
					TestID:   "vault-search-clear",
					Icon:     lucide.CircleX,
					Label:    locales.ClearSearch(cx),
					Variant:  ui.ButtonGhost,
					Side:     20,
					IconSize: 13,
					Tint:     func() core.Color { return themeColor(cx, "gv-fg3") },
					OnPress:  func() { m.SetSearchQuery("") },
				}
			},
		},
	}
	return core.View{
		ClassFunc: func() string {
			if focused.Get() {
				return "flex-row items-center gap-1.5 h-[30px] pl-2.5 pr-1.5 rounded-[8px] bg-gv-card border border-gv-accent"
			}
			return "flex-row items-center gap-1.5 h-[30px] pl-2.5 pr-1.5 rounded-[8px] bg-gv-fill border border-transparent"
		},
		StyleFunc: func() core.Style {
			if focused.Get() {
				return core.Style{Shadows: []core.BoxShadow{core.Ring(3, cx.Palette().Selection)}}
			}
			return core.Style{}
		},
		Children: children,
	}
}

func rowMenu(cx *core.Scope, m *AppModel, id string, at core.Point) {
	m.SelectCipher(cx, id)
	c := m.ActiveCipher.Get()
	if c == nil || c.ID != id {
		return
	}
	offline := m.SyncState.Get() == SyncOffline
	var items []desktop.MenuItem
	if c.Login != nil {
		items = append(items,
			desktop.MenuItem{Label: locales.CopyUsernameMenu(cx), Disabled: c.Login.Username == "", OnSelect: func() { m.CopyPlainValue(locales.UsernameCopied(cx), c.Login.Username) }},
			desktop.MenuItem{Label: locales.CopyPasswordMenu(cx), Disabled: c.Login.Password == "" || m.PasswordHidden(c), OnSelect: func() {
				m.GateReprompt(cx, c, RepromptCopyPassword, func() { m.CopySecretValue(locales.PasswordCopied(cx), c.Login.Password) })
			}},
		)
		if strings.TrimSpace(c.Login.TOTP) != "" {
			items = append(items, desktop.MenuItem{Label: locales.CopyVerificationCodeMenu(cx), OnSelect: func() {
				m.GateReprompt(cx, c, RepromptCopyTOTP, func() {
					if code := m.TOTPCode.Get(); code != "" {
						m.CopySecretValue(locales.VerificationCodeCopied(cx), code)
					}
				})
			}})
		}
		items = append(items, desktop.MenuItem{Separator: true})
	}
	if c.SSHKey != nil {
		items = append(items,
			desktop.MenuItem{Label: locales.CopyPublicKeyMenu(cx), Disabled: c.SSHKey.PublicKey == "", OnSelect: func() { m.CopyPlainValue(locales.PublicKeyCopied(cx), c.SSHKey.PublicKey) }},
			desktop.MenuItem{Separator: true},
		)
	}
	readOnly := m.CipherReadOnly(c)
	if c.DeletedDate != nil {
		items = append(items,
			desktop.MenuItem{Label: locales.Restore(cx), Disabled: offline || readOnly, OnSelect: m.RestoreActive},
			desktop.MenuItem{Label: locales.DeletePermanentlyMenu(cx), Disabled: offline || readOnly, OnSelect: func() { m.HardDeleteActive(cx) }},
		)
	} else {
		items = append(items,
			desktop.MenuItem{Label: locales.Edit(cx), Disabled: offline || !m.canEditItem(c), OnSelect: func() { m.StartEditCipher(cx) }},
			desktop.MenuItem{Label: locales.Clone(cx), Disabled: !m.CanClone(c), OnSelect: func() { m.CloneActive(cx) }},
			desktop.MenuItem{Label: favoriteLabel(cx, c), Disabled: offline || readOnly || !m.CanFavorite(c), OnSelect: m.ToggleFavorite},
			desktop.MenuItem{Separator: true},
		)
		items = m.collectionSubmenu(cx, items, []*state.Cipher{c})
		if c.ArchivedDate != nil {
			items = append(items, desktop.MenuItem{Label: locales.UnarchiveAction(cx), Disabled: !m.CanUnarchiveItem(c), OnSelect: func() { m.ArchiveActive(cx, false) }})
		} else {
			items = append(items, desktop.MenuItem{Label: locales.ArchiveAction(cx), Disabled: !m.CanArchiveItem(c), OnSelect: func() { m.ArchiveActive(cx, true) }})
		}
		items = append(items, desktop.MenuItem{Label: locales.MoveToTrash(cx), Disabled: offline || readOnly || m.TrashBusy.Get(), OnSelect: m.SoftDeleteActive})
	}
	desktop.PopupMenu(cx, items, at, nil)
}

func (m *AppModel) revealListItem(id string) {
	m.pendingListOffset = core.Point{}
	// Let the restored route and filter mount their rows before pinning one.
	m.Scope.Post(func() {
		if m.Route.Get() != RouteVault || m.SelectedID.Get() != id {
			return
		}
		if i := slices.Index(m.FilteredItems.Keys(), id); i >= 0 {
			m.itemListRef.ScrollToIndexAt(i, 0.5, 0, false)
		}
	})
}

// base.List owns selection and keyboard navigation but does not expose core.List.OnScroll.
func trackListScroll(list base.List, m *AppModel) core.Node {
	return core.Func(func(cx *core.Scope) core.Node {
		m.itemListOffset = core.Point{}
		outer := list.Render(cx).(core.View)
		outer.Ref = &m.listRef
		rows := outer.Children[0].(core.List)
		row := rows.Row
		rows.Row = func(cx *core.Scope, r core.ListRow) core.Node {
			v := row(cx, r).(core.View)
			press := v.OnPress
			v.OnPress = func(e core.PressEvent) {
				m.listRef.Focus()
				press(e)
			}
			return v
		}
		rows.OnLayout = func(core.Bounds) {
			if offset := m.pendingListOffset; offset != (core.Point{}) {
				m.pendingListOffset = core.Point{}
				m.itemListRef.ScrollTo(offset, false)
			}
		}
		rows.OnScroll = func(e core.ScrollEvent) {
			if !e.Stale && e.Offset != m.itemListOffset {
				m.cancelItemDrag()
				m.itemListOffset = e.Offset
			}
		}
		outer.Children[0] = rows
		return outer
	})
}

func itemListPane(cx *core.Scope, m *AppModel) core.Node {
	return core.View{
		TestID: "vault-list-pane",
		OnMouseUp: func(e core.MouseButtonEvent) {
			// NSGo releases a held mouse button with zero clicks on window blur.
			if e.Button == core.MouseButtonLeft && e.Clicks == 0 {
				m.cancelItemDrag()
			}
		},
		Class: "bg-gv-list",
		StyleFunc: func() core.Style {
			return core.Style{Width: core.Pt(core.Points(m.ListW.Get())), FlexShrink: core.NoShrink}
		},
		Children: []core.Node{
			listSearchBar(cx, m),
			searchScope(cx, m),
			trashBar(cx, m),
			trackListScroll(base.List{
				TestID:            "vault-item-list",
				Ref:               &m.itemListRef,
				Label:             locales.VaultItems(cx),
				Class:             "flex-1",
				ListClass:         "pt-2 pb-2",
				EstimatedSize:     52,
				Gap:               2,
				Count:             m.FilteredItems.Len,
				Key:               func(i int) any { return m.FilteredItems.KeyAt(i) },
				Selection:         m.ListSelection,
				OnSelectionChange: func(s *base.Selection) { m.listSelectionChanged(cx, s) },
				RowLabel: func(i int) string {
					it, _ := m.FilteredItems.At(i)
					if it.CardExpired {
						return it.Name + " · " + locales.ExpiredCard(cx)
					}
					return it.Name
				},
				ItemStyle: core.Style{FocusVisible: ui.FocusRing(cx, -2), CornerRadius: 8},
				Empty:     listEmptyState(m),
				Row: func(cx *core.Scope, row core.ListRow) core.Node {
					itemAt := func() (state.CipherSummary, bool) {
						return m.FilteredItems.At(row.Index())
					}
					selected := func() bool {
						it, ok := itemAt()
						return ok && m.ListSelection.Has(it.ID)
					}
					flag := func(pick func(state.CipherSummary) bool) func() bool {
						return func() bool {
							it, ok := itemAt()
							return ok && pick(it)
						}
					}
					indicator := func(when func() bool, glyph func() *core.SVG, size core.Points, normal string) core.Node {
						return core.Show{
							When: when,
							Then: func(cx *core.Scope) core.Node {
								return iconFunc(glyph, size, func() string {
									if selected() {
										return "text-white/90"
									}
									return normal
								})
							},
						}
					}
					labeledIcon := func(testID, label string, glyph func() *core.SVG, normal string) core.Node {
						return core.Dynamic(func(cx *core.Scope) core.Node {
							class := normal
							if selected() {
								class = "text-white/90"
							}
							return core.Icon{
								TestID: testID, SVG: glyph(), Label: label, Class: class,
								Style: core.Style{Width: core.Pt(12), Height: core.Pt(12)},
							}
						})
					}
					passkey := core.Show{
						When: flag(func(s state.CipherSummary) bool { return s.HasPasskey }),
						Then: func(cx *core.Scope) core.Node {
							return labeledIcon("vault-row-passkey", locales.HasPasskey(cx), lucide.KeyRound, "text-gv-fg3")
						},
					}
					expired := core.Show{
						When: flag(func(s state.CipherSummary) bool { return s.CardExpired }),
						Then: func(cx *core.Scope) core.Node {
							label := locales.ExpiredCard(cx)
							return ui.Tooltip{Text: label, Trigger: labeledIcon("vault-row-expired-card", label, lucide.CalendarX, "text-gv-warn")}
						},
					}
					rowView := core.View{
						TestID: "vault-row",
						ClassFunc: func() string {
							if selected() {
								return "flex-row items-center gap-2.5 h-[52px] px-2.5 rounded-[8px] bg-gv-accent"
							}
							return "flex-row items-center gap-2.5 h-[52px] px-2.5 rounded-[8px]"
						},
						OnContextMenu: func(ev core.ContextMenuEvent) {
							it, ok := itemAt()
							switch {
							case !ok:
							case m.MultiSelected() && m.ListSelection.Has(it.ID):
								selectionMenu(cx, m, ev.PagePosition)
							default:
								rowMenu(cx, m, it.ID, ev.PagePosition)
							}
						},
						Children: []core.Node{
							core.Dynamic(func(cx *core.Scope) core.Node {
								it, ok := itemAt()
								if !ok {
									return core.View{Style: core.Style{Width: core.Pt(32), Height: core.Pt(32)}}
								}
								return siteEmblem(m, it.URIs, it.Name, it.Type, it.Subtitle, 32)
							}),
							core.View{
								Class: "flex-1 overflow-hidden gap-[2px]",
								Children: []core.Node{
									core.Text{
										MaxLines: 1,
										ClassFunc: func() string {
											if selected() {
												return "text-[13px] font-semibold text-white"
											}
											return "text-[13px] font-semibold text-gv-fg"
										},
										ContentFunc: func() string {
											it, _ := itemAt()
											return it.Name
										},
									},
									core.Text{
										MaxLines: 1,
										ClassFunc: func() string {
											if selected() {
												return "text-[12px] text-white/80"
											}
											return "text-[12px] text-gv-fg2"
										},
										ContentFunc: func() string {
											it, ok := itemAt()
											if !ok {
												return ""
											}
											if it.Subtitle != "" {
												return it.Subtitle
											}
											return CipherTypeLabel(cx, it.Type)
										},
									},
								},
							},
							core.View{
								Class: "flex-row items-center gap-1.5",
								Children: []core.Node{
									indicator(flag(func(s state.CipherSummary) bool { return s.Reprompt == 1 }), lucide.LockKeyhole, 12, "text-gv-fg3"),
									indicator(flag(func(s state.CipherSummary) bool { return s.HasTOTP }), lucide.Timer, 12.5, "text-gv-fg3"),
									passkey,
									expired,
									indicator(flag(func(s state.CipherSummary) bool { return s.Favorite }), FilledStar, 11.5, "text-gv-star"),
								},
							},
						},
					}
					rowView.OnTouch = func(e core.TouchEvent) { m.itemTouch(e, itemAt) }
					return core.View{Class: "px-2", Children: []core.Node{rowView}}
				},
			}, m),
		},
	}
}

// listSearchBar holds the search that filters the list and the menu
// that chooses its order, which every view and search keeps. The sort
// is one icon button: its tooltip names the order in effect.
func listSearchBar(cx *core.Scope, m *AppModel) core.Node {
	var sortButton core.Ref
	order := func() string { return listSortLabel(cx, m.Prefs.Get().ListSort) }
	return core.View{
		Class: "flex-row items-center gap-2 px-3 pt-2",
		Children: []core.Node{
			core.View{
				Class: "flex-1",
				OnLayout: func(core.Bounds) {
					if m.pendingSearchFocus {
						m.pendingSearchFocus = false
						m.SearchRef.Focus()
					}
				},
				Children: []core.Node{searchField(cx, m)},
			},
			ui.Tooltip{
				TextFunc:  order,
				Placement: core.PlaceBottom,
				Trigger: core.View{
					Ref:    &sortButton,
					TestID: "vault-sort",
					Label:  locales.SortItems(cx),
					Role:   core.RoleButton,
					Class:  "w-[30px] h-[30px] shrink-0 items-center justify-center rounded-[8px] active:bg-gv-fill-strong",
					StyleFunc: func() core.Style {
						return core.Style{FocusVisible: ui.FocusRing(cx, -2)}
					},
					AccessibilityValue: func() core.AccessibilityValue {
						return core.AccessibilityValue{Text: order()}
					},
					OnPress: func(core.PressEvent) {
						if b, ok := sortButton.Bounds(); ok {
							sortMenu(cx, m, core.Point{X: b.Origin.X, Y: b.Origin.Y + b.Size.Height})
						}
					},
					Children: []core.Node{
						icon(lucide.ArrowUpDown(), 15, "text-gv-fg2"),
					},
				},
			},
		},
	}
}

// sortMenu offers the four list orders, the one in effect checked.
func sortMenu(cx *core.Scope, m *AppModel, at core.Point) {
	current := m.Prefs.Get().ListSort
	options := []ListSort{SortDefault, SortNameDesc, SortModifiedNewest, SortModifiedOldest}
	items := make([]desktop.MenuItem, len(options))
	for i, s := range options {
		items[i] = desktop.MenuItem{
			Label:    listSortLabel(cx, s),
			Radio:    true,
			Checked:  s == current,
			OnSelect: func() { m.SetListSort(s) },
		}
	}
	desktop.PopupMenu(cx, items, at, nil)
}

func listSortLabel(cx *core.Scope, s ListSort) string {
	switch s {
	case SortNameDesc:
		return locales.SortNameDescending(cx)
	case SortModifiedNewest:
		return locales.SortModifiedNewest(cx)
	case SortModifiedOldest:
		return locales.SortModifiedOldest(cx)
	default:
		return locales.SortNameAscending(cx)
	}
}

// trashBar offers Empty Trash while Trash holds items the user may delete.
func trashBar(cx *core.Scope, m *AppModel) core.Node {
	return core.Show{
		When: func() bool {
			m.AllCounts.Get()
			return m.SidebarFilter.Get().Category == state.FilterTrash && m.TrashDeletable() > 0
		},
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				Class: "flex-row items-center gap-2 mx-3 mt-2.5 pl-2.5 pr-1 py-1 min-h-[30px] rounded-[8px] bg-gv-fill",
				Children: []core.Node{
					core.Text{Class: "flex-1 text-[12px] text-gv-fg2", Content: locales.TrashCanRestore(cx)},
					ui.Button{
						TestID:   "trash-empty",
						Text:     locales.EmptyTrash(cx),
						Variant:  ui.ButtonGhost,
						Size:     ui.SizeSmall,
						Busy:     m.TrashBusy.Get,
						Disabled: func() bool { return m.SyncState.Get() == SyncOffline },
						OnPress:  func() { m.EmptyTrash(cx) },
					},
				},
			}
		},
	}
}

// searchScope shows where a query typed in a section searches, with one
// click to widen it to every item or narrow it back.
func searchScope(cx *core.Scope, m *AppModel) core.Node {
	return core.Show{
		When: m.SearchScoped,
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				TestID: "search-scope",
				Class:  "flex-row items-center gap-2 mx-3 mt-2.5 pl-2.5 pr-1 py-1 min-h-[30px] rounded-[8px] bg-gv-fill",
				Children: []core.Node{
					icon(lucide.Search(), 12, "text-gv-fg3"),
					core.Text{
						MaxLines: 1,
						Class:    "flex-1 text-[12px] text-gv-fg2",
						ContentFunc: func() string {
							if m.SearchIsGlobal() {
								return locales.SearchInAllItems(cx)
							}
							return locales.SearchIn(cx, m.sectionTitle())
						},
					},
					core.Dynamic(func(cx *core.Scope) core.Node {
						global := m.SearchIsGlobal()
						btn := ui.Button{
							TestID: "search-scope-all", Text: locales.SearchAllItems(cx),
							Variant: ui.ButtonGhost, Size: ui.SizeSmall,
							OnPress: func() { m.SetSearchAll(!global); m.FocusSearch() },
						}
						if global {
							btn.TestID, btn.Text = "search-scope-section", locales.SearchOnlyIn(cx, m.sectionTitle())
						} else if m.FilteredItems.Len() == 0 {
							btn.Variant = ui.ButtonPrimary
						}
						if m.ListW.Get() < compactSearchWidth {
							btn.Label, btn.Text, btn.Icon, btn.Side = btn.Text, "", lucide.Expand, 24
							if global {
								btn.Icon = lucide.Shrink
							}
							return ui.Tooltip{Text: btn.Label, Trigger: btn}
						}
						return btn
					}),
				},
			}
		},
	}
}

func listEmptyState(m *AppModel) core.Node {
	cx := m.Scope
	return core.View{
		Class: "flex-1 items-center justify-center px-8 py-16 gap-2",
		Children: []core.Node{
			core.View{
				Class: "w-[44px] h-[44px] rounded-full items-center justify-center bg-gv-fill mb-1",
				Children: []core.Node{
					iconFunc(func() *core.SVG {
						if m.SearchQuery.Get() != "" {
							return lucide.Search()
						}
						if m.SidebarFilter.Get().Category == state.FilterTrash {
							return lucide.Trash()
						}
						return lucide.KeyRound()
					}, 20, func() string { return "text-gv-fg3" }),
				},
			},
			core.Text{
				Class: "text-[13px] font-semibold text-gv-fg",
				ContentFunc: func() string {
					if m.SearchQuery.Get() != "" {
						return locales.NoResults(cx)
					}
					if m.SidebarFilter.Get().Category == state.FilterTrash {
						return locales.TrashIsEmpty(cx)
					}
					return locales.NoItems(cx)
				},
			},
			core.Text{
				Class: "text-[12px] text-gv-fg2 text-center",
				ContentFunc: func() string {
					if q := m.SearchQuery.Get(); q != "" && m.SearchScoped() && !m.SearchIsGlobal() {
						return locales.NothingInSectionMatches(cx, m.sectionTitle(), q)
					}
					if q := m.SearchQuery.Get(); q != "" {
						return locales.NothingMatches(cx, q)
					}
					if m.SidebarFilter.Get().Category == state.FilterTrash {
						return locales.TrashEmptyHint(cx)
					}
					return locales.NoItemsHint(cx)
				},
			},
			core.Show{
				When: func() bool { return m.SearchScoped() && !m.SearchIsGlobal() },
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						Class: "pt-2",
						Children: []core.Node{ui.Button{
							TestID:  "search-empty-all",
							Text:    locales.SearchAllItems(cx),
							Icon:    lucide.Search,
							Variant: ui.ButtonPrimary,
							OnPress: func() { m.SetSearchAll(true); m.FocusSearch() },
						}},
					}
				},
			},
		},
	}
}
