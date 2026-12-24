package ui

import (
	"fmt"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func UnlockedShellView(cx *core.Scope, m *AppModel) core.Node {
	shellW := core.NewSignal[float32](cx, 0)
	clamp := func() {
		sw, lw := ClampPaneWidths(m.SidebarW.Get(), m.ListW.Get(), shellW.Get())
		m.SidebarW.Set(sw)
		m.ListW.Set(lw)
	}
	cx.Cleanup(m.cancelItemDrag)
	return core.View{
		TestID: "vault-shell",
		Class:  "flex-1 flex-row bg-gv-list",
		OnLayout: func(b core.Bounds) {
			shellW.Set(float32(b.Size.Width))
			clamp()
		},
		Children: []core.Node{
			core.Dynamic(m.dragOverlay),
			sidebarView(cx, m),
			paneHandle(cx, "sidebar-resize", m.SidebarW, func(w float32) (float32, float32) {
				sw, _ := ClampPaneWidths(w, m.ListW.Get(), shellW.Get())
				return sw, DefaultSidebarWidth
			}, m.PersistPaneWidths),
			core.View{
				Class: "flex-1 overflow-hidden",
				Children: []core.Node{
					topToolbar(cx, m),
					core.Show{
						When: func() bool { return m.SyncState.Get() == SyncAuthExpired || m.CredentialsNotSaved.Get() },
						Then: func(cx *core.Scope) core.Node {
							return core.View{
								Class: "flex-row items-center gap-3 px-4 py-2 bg-gv-warn-soft border-b border-gv-line",
								Children: []core.Node{
									icon(lucide.TriangleAlert(), 14, "text-gv-warn"),
									core.Text{
										TestID: "signin-banner",
										Class:  "flex-1 text-[12px] text-gv-fg",
										ContentFunc: func() string {
											switch {
											case m.LocalOnly.Get():
												return locales.SignInAgainToSync(cx)
											case m.SyncState.Get() == SyncAuthExpired:
												return locales.SessionExpiredBanner(cx)
											}
											return locales.SignInNotSaved(cx)
										},
									},
									ui.Button{
										TestID:  "signin-banner-action",
										Text:    locales.SignInAgain(cx),
										Variant: ui.ButtonSecondary,
										Size:    ui.SizeSmall,
										OnPress: m.SignInAgain,
									},
								},
							}
						},
					},
					core.Dynamic(func(cx *core.Scope) core.Node {
						switch m.Route.Get() {
						case RouteGenerator:
							return GeneratorView(cx, m)
						case RouteSettings:
							// Keep mount-time preference reads out of the route selector.
							return core.Func(func(cx *core.Scope) core.Node { return SettingsView(cx, m) })
						case RouteHealth:
							return HealthView(cx, m)
						case RouteImport:
							return ImportView(cx, m)
						default:
							return vaultSplitPanes(cx, m, shellW)
						}
					}),
				},
			},
		},
	}
}

func (m *AppModel) filterTitle() string {
	cx := m.Scope
	switch m.Route.Get() {
	case RouteGenerator:
		return locales.Generator(cx)
	case RouteSettings:
		return locales.Settings(cx)
	case RouteHealth:
		return locales.VaultHealth(cx)
	case RouteImport:
		return locales.ImportTitle(cx)
	}
	if m.SearchIsGlobal() {
		return locales.AllItems(cx)
	}
	return m.sectionTitle()
}

// typePluralLabel names the sidebar category of an item type.
func typePluralLabel(cx *core.Scope, t api.CipherType) string {
	switch t {
	case api.CipherTypeLogin:
		return locales.TypeLogins(cx)
	case api.CipherTypeCard:
		return locales.TypeCards(cx)
	case api.CipherTypeIdentity:
		return locales.TypeIdentities(cx)
	case api.CipherTypeSecureNote:
		return locales.TypeSecureNotes(cx)
	case api.CipherTypeSSHKey:
		return locales.TypeSSHKeys(cx)
	case api.CipherTypeBankAccount:
		return locales.TypeBankAccounts(cx)
	case api.CipherTypeDriversLicense:
		return locales.TypeDriversLicenses(cx)
	case api.CipherTypePassport:
		return locales.TypePassports(cx)
	}
	return locales.AllItems(cx)
}

func (m *AppModel) sectionTitle() string {
	cx := m.Scope
	f := m.SidebarFilter.Get()
	if f.Type != nil {
		return typePluralLabel(cx, *f.Type)
	}
	if f.CollectionID != "" {
		for _, col := range m.Collections.Get() {
			if col.ID == f.CollectionID {
				return col.Name
			}
		}
		return locales.Collection(cx)
	}
	if f.FolderID != "" {
		for _, folder := range m.Folders.Get() {
			if folder.ID == f.FolderID {
				return folder.Name
			}
		}
		return locales.Folder(cx)
	}
	switch f.Category {
	case state.FilterFavorites:
		return locales.Favorites(cx)
	case state.FilterTrash:
		return locales.Trash(cx)
	case state.FilterArchive:
		return locales.Archive(cx)
	case state.FilterNoFolder:
		return locales.NoFolder(cx)
	}
	return locales.AllItems(cx)
}

func topToolbar(cx *core.Scope, m *AppModel) core.Node {
	toolIcon := func(testID, label string, glyph func() *core.SVG, busy func() bool, onPress func()) core.Node {
		return ui.Button{
			TestID:   testID,
			Icon:     glyph,
			Label:    label,
			Variant:  ui.ButtonGhost,
			Side:     30,
			IconSize: 16,
			Busy:     busy,
			Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
			OnPress:  onPress,
		}
	}
	navButton := func(testID, label string, glyph func() *core.SVG, enabled func() bool, onPress func()) core.Node {
		return ui.Button{
			TestID:   testID,
			Icon:     glyph,
			Label:    label,
			Variant:  ui.ButtonGhost,
			Side:     26,
			IconSize: 15,
			Disabled: func() bool { return !enabled() },
			Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
			OnPress:  onPress,
		}
	}
	return core.View{
		Class:   "flex-row items-center gap-3 pl-3 pr-3 border-b border-gv-line bg-gv-list",
		Style:   core.Style{Height: core.Pt(titleBarHeight)},
		Desktop: dragRegion(),
		Children: []core.Node{
			core.View{
				Class: "flex-row items-center gap-0.5",
				Children: []core.Node{
					navButton("toolbar-back", locales.Back(cx), lucide.ChevronLeft, m.CanGoBack.Get, func() { m.GoBack(cx) }),
					navButton("toolbar-forward", locales.Forward(cx), lucide.ChevronRight, m.CanGoForward.Get, func() { m.GoForward(cx) }),
				},
			},
			core.View{
				Class: "flex-row items-baseline gap-2 shrink",
				Children: []core.Node{
					core.Text{
						TestID:      "toolbar-title",
						MaxLines:    1,
						Class:       "text-[15px] font-semibold text-gv-fg",
						ContentFunc: m.filterTitle,
					},
					core.Text{
						Class: "text-[12px] text-gv-fg3 tabular-nums",
						ContentFunc: func() string {
							if m.Route.Get() != RouteVault {
								return ""
							}
							return locales.ItemCount(cx, m.FilteredItems.Len())
						},
					},
				},
			},
			core.View{Class: "flex-1"},
			core.View{
				Class: "flex-row items-center gap-1",
				Children: []core.Node{
					core.Show{
						When: func() bool { return m.SyncState.Get() == SyncOffline },
						Then: func(cx *core.Scope) core.Node {
							return core.View{
								Class: "flex-row items-center gap-1.5 h-[22px] px-2 mr-1 rounded-full bg-gv-warn-soft",
								Children: []core.Node{
									icon(lucide.CloudOff(), 12, "text-gv-warn"),
									core.Text{Class: "text-[11.5px] font-medium text-gv-warn", Content: locales.Offline(cx)},
								},
							}
						},
					},
					toolIcon("toolbar-sync", locales.SyncNowLabel(cx), lucide.RefreshCw,
						func() bool { return m.SyncState.Get() == SyncInProgress },
						func() { m.SyncNow(false) }),
					toolIcon("toolbar-lock", locales.LockVault(cx), lucide.Lock, nil, m.Lock),
					core.View{Class: "w-px h-[18px] mx-1.5 bg-gv-line"},
					ui.Button{
						TestID:   "toolbar-new-item",
						Text:     locales.NewItem(cx),
						Icon:     lucide.Plus,
						Variant:  ui.ButtonPrimary,
						Disabled: func() bool { return m.SyncState.Get() == SyncOffline },
						OnPress:  func() { m.StartCreateCipher(cx) },
					},
				},
			},
		},
	}
}

type sidebarEntry struct {
	key    string
	testID string
	label  string
	glyph  func() *core.SVG
	tint   uint32
	count  func() int
	badge  bool
	active func() bool
	press  func()
	drop   *dropTarget
}

type sidebarMotion struct {
	refs map[string]*core.Ref
}

func newSidebarMotion() *sidebarMotion {
	return &sidebarMotion{refs: map[string]*core.Ref{}}
}

func (s *sidebarMotion) ref(key string) *core.Ref {
	if r := s.refs[key]; r != nil {
		return r
	}
	r := new(core.Ref)
	s.refs[key] = r
	return r
}

// sidebarSelectionSlide is how the selected row's highlight travels to
// another row, like a tab list's indicator.
var sidebarSelectionSlide = core.LayoutTransition{Curve: core.LayoutSpring, Response: 280 * time.Millisecond, DampingRatio: 0.85}

// sidebarActiveKey names the row the sidebar selection indicator follows.
func sidebarActiveKey(m *AppModel) string {
	switch m.Route.Get() {
	case RouteGenerator:
		return "sidebar-generator"
	case RouteHealth:
		return "sidebar-health"
	case RouteSettings:
		return "sidebar-settings"
	case RouteVault:
	default:
		return ""
	}
	f := m.SidebarFilter.Get()
	if f.Type != nil {
		switch *f.Type {
		case api.CipherTypeLogin:
			return "sidebar-type-login"
		case api.CipherTypeCard:
			return "sidebar-type-card"
		case api.CipherTypeIdentity:
			return "sidebar-type-identity"
		case api.CipherTypeSecureNote:
			return "sidebar-type-note"
		case api.CipherTypeSSHKey:
			return "sidebar-type-ssh"
		case api.CipherTypeBankAccount:
			return "sidebar-type-bank-account"
		case api.CipherTypeDriversLicense:
			return "sidebar-type-drivers-license"
		case api.CipherTypePassport:
			return "sidebar-type-passport"
		}
		return ""
	}
	if f.CollectionID != "" {
		return "collection:" + f.CollectionID
	}
	if f.FolderID != "" {
		return "folder:" + f.FolderID
	}
	switch f.Category {
	case state.FilterFavorites:
		return "sidebar-favorites"
	case state.FilterArchive:
		return "sidebar-archive"
	case state.FilterTrash:
		return "sidebar-trash"
	case state.FilterNoFolder:
		return "sidebar-no-folder"
	}
	if IsAllItemsFilter(f) {
		return "sidebar-all"
	}
	return ""
}

func sidebarIndicator(m *AppModel, motion *sidebarMotion) core.Node {
	return core.View{
		TestID:                      "sidebar-indicator",
		PointerEvents:               core.PointerEventsNone,
		AccessibilityElementsHidden: func() bool { return true },
		Follow: func() *core.Ref {
			key := sidebarActiveKey(m)
			if key == "" {
				return nil
			}
			return motion.refs[key]
		},
		FollowTransition: &sidebarSelectionSlide,
		Style:            core.Style{Position: core.Absolute, Left: core.Pt(10), Right: core.Pt(10)},
		StyleFunc: func() core.Style {
			if sidebarActiveKey(m) == "" {
				return core.Style{Display: core.DisplayNone}
			}
			return core.Style{}
		},
		Class: "rounded-[6px] bg-gv-sel",
	}
}

func sidebarView(cx *core.Scope, m *AppModel) core.Node {
	motion := newSidebarMotion()
	vaultActive := func(match func(f state.SearchFilter) bool) func() bool {
		return func() bool { return m.Route.Get() == RouteVault && match(m.SidebarFilter.Get()) }
	}
	typeEntry := func(testID, label string, t api.CipherType, glyph func() *core.SVG, tint uint32, count func(VaultCounts) int) sidebarEntry {
		ct := t
		return sidebarEntry{
			testID: testID, label: label, glyph: glyph, tint: tint,
			count:  func() int { return count(m.AllCounts.Get()) },
			active: vaultActive(func(f state.SearchFilter) bool { return f.Type != nil && *f.Type == ct }),
			press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll, Type: &ct}) },
		}
	}
	route := func(r MainRoute) func() {
		return func() {
			m.GuardDirty(cx, func() {
				m.ResetIdleTimer()
				m.Route.Set(r)
			})
		}
	}

	content := core.View{
		Class: "px-2.5 pb-3",
		Children: []core.Node{
			sidebarIndicator(m, motion),
			core.View{
				Class: "pb-1.5 gap-px",
				Children: []core.Node{
					sidebarRow(m, motion, sidebarEntry{
						testID: "sidebar-all", label: locales.AllItems(cx), glyph: lucide.LayoutGrid, tint: 0x2f6fe4,
						count:  func() int { return m.AllCounts.Get().All },
						active: vaultActive(IsAllItemsFilter),
						press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll}) },
					}),
					sidebarRow(m, motion, sidebarEntry{
						testID: "sidebar-favorites", label: locales.Favorites(cx), glyph: lucide.Star, tint: 0xf0a20b,
						count:  func() int { return m.AllCounts.Get().Favorites },
						active: vaultActive(func(f state.SearchFilter) bool { return f.Category == state.FilterFavorites }),
						press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterFavorites}) },
					}),
				},
			},
			collapsibleHeader("sidebar-categories-toggle", locales.Categories(cx),
				func() bool { return m.Prefs.Get().CategoriesCollapsed },
				func() {
					m.UpdatePrefs(func(p UserPrefs) UserPrefs {
						p.CategoriesCollapsed = !p.CategoriesCollapsed
						return p
					})
				}, nil, nil),
			core.Show{
				When: func() bool { return !m.Prefs.Get().CategoriesCollapsed },
				Then: func(cx *core.Scope) core.Node {
					return core.View{Children: []core.Node{
						sidebarRow(m, motion, typeEntry("sidebar-type-login", typePluralLabel(cx, api.CipherTypeLogin), api.CipherTypeLogin, lucide.Globe, 0x0a84ff, func(c VaultCounts) int { return c.Login })),
						sidebarRow(m, motion, typeEntry("sidebar-type-card", typePluralLabel(cx, api.CipherTypeCard), api.CipherTypeCard, lucide.CreditCard, 0x2fb35a, func(c VaultCounts) int { return c.Card })),
						sidebarRow(m, motion, typeEntry("sidebar-type-identity", typePluralLabel(cx, api.CipherTypeIdentity), api.CipherTypeIdentity, lucide.IdCard, 0xa25ddc, func(c VaultCounts) int { return c.Identity })),
						sidebarRow(m, motion, typeEntry("sidebar-type-note", typePluralLabel(cx, api.CipherTypeSecureNote), api.CipherTypeSecureNote, lucide.StickyNote, 0xf08a0a, func(c VaultCounts) int { return c.SecureNote })),
						sidebarRow(m, motion, typeEntry("sidebar-type-ssh", typePluralLabel(cx, api.CipherTypeSSHKey), api.CipherTypeSSHKey, lucide.KeyRound, 0x6b7a90, func(c VaultCounts) int { return c.SSHKey })),
						sidebarRow(m, motion, typeEntry("sidebar-type-bank-account", typePluralLabel(cx, api.CipherTypeBankAccount), api.CipherTypeBankAccount, lucide.Landmark, 0x0b9688, func(c VaultCounts) int { return c.BankAccount })),
						sidebarRow(m, motion, typeEntry("sidebar-type-drivers-license", typePluralLabel(cx, api.CipherTypeDriversLicense), api.CipherTypeDriversLicense, lucide.CarFront, 0x3576cf, func(c VaultCounts) int { return c.DriversLicense })),
						sidebarRow(m, motion, typeEntry("sidebar-type-passport", typePluralLabel(cx, api.CipherTypePassport), api.CipherTypePassport, lucide.BookUser, 0x8860c5, func(c VaultCounts) int { return c.Passport })),
					}}
				},
			},
			foldersHeader(m, ui.Button{
				TestID:   "sidebar-add-folder",
				Icon:     lucide.Plus,
				Label:    locales.NewFolder(cx),
				Variant:  ui.ButtonGhost,
				Side:     20,
				IconSize: 13,
				Tint:     func() core.Color { return themeColor(cx, "gv-fg3") },
				Disabled: func() bool { return m.SyncState.Get() == SyncOffline },
				OnPress:  m.OpenNewFolderModal,
			}),
			core.Show{
				When: func() bool { return !m.Prefs.Get().FoldersCollapsed },
				Then: func(cx *core.Scope) core.Node {
					return foldersList(cx, m, motion, vaultActive)
				},
			},
			core.Show{
				When: func() bool { return len(m.Collections.Get()) > 0 },
				Then: func(cx *core.Scope) core.Node {
					return core.View{Children: []core.Node{
						collapsibleHeader("sidebar-collections-toggle", locales.Collections(cx),
							func() bool { return m.Prefs.Get().CollectionsCollapsed },
							func() {
								m.UpdatePrefs(func(p UserPrefs) UserPrefs {
									p.CollectionsCollapsed = !p.CollectionsCollapsed
									return p
								})
							},
							func() int { return len(m.Collections.Get()) }, nil),
						core.Show{
							When: func() bool { return !m.Prefs.Get().CollectionsCollapsed },
							Then: func(cx *core.Scope) core.Node { return collectionsList(m, motion, vaultActive) },
						},
					}}
				},
			},
			collapsibleHeader("sidebar-tools-toggle", locales.Tools(cx),
				func() bool { return m.Prefs.Get().ToolsCollapsed },
				func() {
					m.UpdatePrefs(func(p UserPrefs) UserPrefs {
						p.ToolsCollapsed = !p.ToolsCollapsed
						return p
					})
				}, nil, nil),
			core.Show{
				When: func() bool { return !m.Prefs.Get().ToolsCollapsed },
				Then: func(cx *core.Scope) core.Node {
					return core.View{Children: []core.Node{
						sidebarRow(m, motion, sidebarEntry{
							testID: "sidebar-generator", label: locales.Generator(cx), glyph: lucide.WandSparkles, tint: 0x14a3b8,
							active: func() bool { return m.Route.Get() == RouteGenerator },
							press:  route(RouteGenerator),
						}),
						sidebarRow(m, motion, sidebarEntry{
							testID: "sidebar-health", label: locales.VaultHealth(cx), glyph: lucide.HeartPulse, tint: 0xe5484d,
							count:  func() int { return m.Health.Get().TotalIssues() },
							badge:  true,
							active: func() bool { return m.Route.Get() == RouteHealth },
							press:  route(RouteHealth),
						}),
						sidebarRow(m, motion, sidebarEntry{
							testID: "sidebar-archive", label: locales.Archive(cx), glyph: lucide.Archive, tint: 0x8e8e93,
							count:  func() int { return m.AllCounts.Get().Archive },
							active: vaultActive(func(f state.SearchFilter) bool { return f.Category == state.FilterArchive }),
							press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterArchive}) },
						}),
						sidebarRow(m, motion, sidebarEntry{
							testID: "sidebar-trash", label: locales.Trash(cx), glyph: lucide.Trash, tint: 0x8e8e93,
							count:  func() int { return m.AllCounts.Get().Trash },
							active: vaultActive(func(f state.SearchFilter) bool { return f.Category == state.FilterTrash }),
							press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterTrash}) },
						}),
						sidebarRow(m, motion, sidebarEntry{
							testID: "sidebar-settings", label: locales.Settings(cx), glyph: lucide.Settings, tint: 0x7c7c84,
							active: func() bool { return m.Route.Get() == RouteSettings },
							press:  route(RouteSettings),
						}),
					}}
				},
			},
		},
	}

	return core.View{
		TestID: "vault-sidebar",
		Class:  "bg-gv-sidebar",
		StyleFunc: func() core.Style {
			return core.Style{Width: core.Pt(core.Points(m.SidebarW.Get())), FlexShrink: core.NoShrink}
		},
		Children: []core.Node{
			core.View{Style: core.Style{Height: core.Pt(titleBarHeight)}, Desktop: dragRegion()},
			core.Scroll{
				Class:    "flex-1",
				OnScroll: func(core.ScrollEvent) { m.cancelItemDrag() },
				Children: []core.Node{content},
			},
			syncFooter(m),
		},
	}
}

func foldersList(cx *core.Scope, m *AppModel, motion *sidebarMotion, vaultActive func(func(state.SearchFilter) bool) func() bool) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		folders := m.Folders.Get()
		rows := make([]core.Node, 0, len(folders)+1)
		for _, f := range folders {
			rows = append(rows, folderRow(cx, m, motion, f))
		}
		rows = append(rows, sidebarRow(m, motion, sidebarEntry{
			testID: "sidebar-no-folder", label: locales.NoFolder(cx), glyph: lucide.Folder,
			count:  func() int { return m.AllCounts.Get().NoFolder },
			active: vaultActive(func(f state.SearchFilter) bool { return f.Category == state.FilterNoFolder }),
			press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterNoFolder}) },
			// Dropping here moves items out of every folder.
			drop: &dropTarget{},
		}))
		return core.View{Class: "gap-px", Children: rows}
	})
}

func foldersHeader(m *AppModel, trailing core.Node) core.Node {
	return collapsibleHeader("sidebar-folders-toggle", locales.Folders(m.Scope),
		func() bool { return m.Prefs.Get().FoldersCollapsed },
		func() {
			m.UpdatePrefs(func(p UserPrefs) UserPrefs {
				p.FoldersCollapsed = !p.FoldersCollapsed
				return p
			})
		},
		func() int { return len(m.Folders.Get()) }, trailing)
}

func collapsibleHeader(testID, title string, collapsed func() bool, toggle func(), count func() int, trailing core.Node) core.Node {
	children := []core.Node{
		core.View{
			TestID:   testID,
			Role:     core.RoleButton,
			Label:    title,
			Expanded: func() bool { return !collapsed() },
			Class:    "flex-1 flex-row items-center gap-1 pl-2 h-full",
			OnPress:  func(core.PressEvent) { toggle() },
			Children: []core.Node{
				core.Text{Class: "text-[11px] font-semibold text-gv-fg3", Content: title},
				iconFunc(func() *core.SVG {
					if collapsed() {
						return lucide.ChevronRight()
					}
					return lucide.ChevronDown()
				}, 11, func() string { return "text-gv-fg3" }),
				core.Show{
					When: func() bool { return count != nil && collapsed() },
					Then: func(cx *core.Scope) core.Node {
						return core.Text{
							Class:       "text-[11px] text-gv-fg3 tabular-nums",
							ContentFunc: func() string { return fmt.Sprintf("%d", count()) },
						}
					},
				},
			},
		},
	}
	if trailing != nil {
		children = append(children, trailing)
	}
	return core.View{
		Class:    "flex-row items-center h-[22px] mt-3.5 mb-0.5 pr-1",
		Children: children,
	}
}

func collectionsList(m *AppModel, motion *sidebarMotion, vaultActive func(func(state.SearchFilter) bool) func() bool) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		cols := m.Collections.Get()
		orgs := m.Organizations.Get()
		var rows []core.Node
		appendCols := func(orgID string) {
			for _, col := range cols {
				if orgID != "" && col.OrganizationID != orgID {
					continue
				}
				id := col.ID
				rows = append(rows, sidebarRow(m, motion, sidebarEntry{
					key:    "collection:" + id,
					testID: "sidebar-collection", label: col.Name, glyph: lucide.Library,
					drop:   &dropTarget{collection: col},
					count:  func() int { return m.AllCounts.Get().ByCollection[id] },
					active: vaultActive(func(f state.SearchFilter) bool { return f.CollectionID == id }),
					press:  func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll, CollectionID: id}) },
				}))
			}
		}
		if len(orgs) > 1 {
			for _, org := range orgs {
				rows = append(rows, core.Text{
					MaxLines: 1,
					Class:    "pl-2 pt-1.5 pb-0.5 text-[10.5px] font-medium text-gv-fg3",
					Content:  org.Name,
				})
				appendCols(org.ID)
			}
		} else {
			appendCols("")
		}
		return core.View{TestID: "sidebar-collections", Class: "gap-px", Children: rows}
	})
}

func sidebarRow(m *AppModel, motion *sidebarMotion, e sidebarEntry) core.Node {
	var lead core.Node
	if e.tint != 0 {
		lead = iconTile(e.glyph, e.tint)
	} else {
		lead = core.View{
			Class:    "w-[20px] items-center",
			Children: []core.Node{icon(e.glyph(), 15, "text-gv-accent")},
		}
	}
	children := []core.Node{
		lead,
		core.Text{
			MaxLines: 1,
			ClassFunc: func() string {
				if e.active() {
					return "flex-1 text-[13px] font-medium text-gv-fg"
				}
				return "flex-1 text-[13px] text-gv-fg"
			},
			Content: e.label,
		},
	}
	if e.count != nil && e.badge {
		children = append(children, core.Show{
			When: func() bool { return e.count() > 0 },
			Then: func(cx *core.Scope) core.Node {
				return core.View{
					Class: "h-[17px] min-w-[17px] px-1.5 rounded-full items-center justify-center bg-gv-warn-soft",
					Children: []core.Node{core.Text{
						TestID:      e.testID + "-badge",
						Class:       "text-[11px] font-semibold text-gv-warn tabular-nums",
						ContentFunc: func() string { return fmt.Sprintf("%d", e.count()) },
					}},
				}
			},
		})
	} else if e.count != nil {
		children = append(children, core.Text{
			Class:       "text-[12px] text-gv-fg3 tabular-nums",
			ContentFunc: func() string { return fmt.Sprintf("%d", e.count()) },
		})
	}
	row := core.View{
		TestID:     e.testID,
		Accessible: true,
		Label:      e.label,
		AccessibilityDescriptionFunc: func() string {
			if e.count == nil || e.badge && e.count() == 0 {
				return ""
			}
			return fmt.Sprintf("%d", e.count())
		},
		ClassFunc: func() string {
			if e.drop != nil && m.dropHighlighted(*e.drop) {
				return "flex-row items-center gap-2 h-[28px] px-2 rounded-[6px] bg-gv-accent-soft"
			}
			return "flex-row items-center gap-2 h-[28px] px-2 rounded-[6px]"
		},
		StyleFunc: func() core.Style {
			if e.drop != nil {
				return m.dropStyle(*e.drop)
			}
			return core.Style{}
		},
		OnPress:  func(core.PressEvent) { e.press() },
		Children: children,
	}
	var node core.Node = row
	if e.drop != nil {
		node = sidebarDropTarget(m, *e.drop, row)
	}
	key := e.key
	if key == "" {
		key = e.testID
	}
	return core.View{Ref: motion.ref(key), Children: []core.Node{sidebarTooltip(e.label, node)}}
}

// sidebarTooltip shows a sidebar row's whole label as the pointer rests on
// it, so a label cut off in a narrow sidebar can still be read. The row
// names itself with the label and describes itself with its count, so
// screen readers, which NSGo gives a tooltip as a description where the
// row's text differs from it, read the label once.
func sidebarTooltip(label string, row core.Node) core.Node {
	return ui.Tooltip{Text: label, Placement: core.PlaceRight, Trigger: row}
}

func folderMenu(cx *core.Scope, m *AppModel, folder state.Folder, at core.Point) {
	offline := func() bool { return m.SyncState.Get() == SyncOffline }
	desktop.PopupMenu(cx, []desktop.MenuItem{
		{Label: locales.RenameFolderMenu(cx), Disabled: offline(), OnSelect: func() { m.OpenRenameFolderModal(folder) }},
		{Separator: true},
		{Label: locales.DeleteFolder(cx), Disabled: offline(), OnSelect: func() { m.DeleteFolder(cx, folder) }},
	}, at, nil)
}

func folderRow(cx *core.Scope, m *AppModel, motion *sidebarMotion, folder state.Folder) core.Node {
	active := func() bool {
		return m.Route.Get() == RouteVault && m.SidebarFilter.Get().FolderID == folder.ID
	}
	view := core.View{
		TestID: "sidebar-folder",
		// One element for screen readers, whose actions are the folder menu's.
		Accessible: true,
		Label:      folder.Name,
		AccessibilityDescriptionFunc: func() string {
			return fmt.Sprintf("%d", m.AllCounts.Get().ByFolder[folder.ID])
		},
		AccessibilityActions: []core.AccessibilityAction{
			{Name: "rename", Label: locales.RenameFolderMenu(cx)},
			{Name: "delete", Label: locales.DeleteFolder(cx)},
		},
		OnAccessibilityAction: func(name string) {
			if m.SyncState.Get() == SyncOffline {
				return
			}
			switch name {
			case "rename":
				m.OpenRenameFolderModal(folder)
			case "delete":
				m.DeleteFolder(cx, folder)
			}
		},
		ClassFunc: func() string {
			if m.folderDropHighlighted(folder.ID) {
				return "flex-row items-center gap-2 h-[28px] pl-2 pr-1 rounded-[6px] bg-gv-accent-soft"
			}
			return "flex-row items-center gap-2 h-[28px] pl-2 pr-1 rounded-[6px]"
		},
		StyleFunc: func() core.Style { return m.dropStyle(dropTarget{folderID: folder.ID}) },
		OnPress: func(core.PressEvent) {
			m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll, FolderID: folder.ID})
		},
		OnContextMenu: func(ev core.ContextMenuEvent) { folderMenu(cx, m, folder, ev.PagePosition) },
		Children: []core.Node{
			core.View{
				Class:    "w-[20px] items-center",
				Children: []core.Node{icon(lucide.Folder(), 15, "text-gv-accent")},
			},
			core.Text{
				MaxLines: 1,
				ClassFunc: func() string {
					if active() {
						return "flex-1 text-[13px] font-medium text-gv-fg"
					}
					return "flex-1 text-[13px] text-gv-fg"
				},
				Content: folder.Name,
			},
			core.Show{
				When: active,
				Then: func(cx *core.Scope) core.Node {
					return core.View{
						TestID:  "sidebar-folder-menu",
						Label:   locales.FolderActions(cx),
						Class:   "w-[20px] h-[20px] items-center justify-center rounded-[5px] active:bg-gv-fill-strong",
						OnPress: func(ev core.PressEvent) { folderMenu(cx, m, folder, ev.PagePosition) },
						Children: []core.Node{
							icon(lucide.Ellipsis(), 14, "text-gv-fg2"),
						},
					}
				},
				Else: func(cx *core.Scope) core.Node {
					return core.Text{
						Class: "pr-1 text-[12px] text-gv-fg3 tabular-nums",
						ContentFunc: func() string {
							return fmt.Sprintf("%d", m.AllCounts.Get().ByFolder[folder.ID])
						},
					}
				},
			},
		},
	}
	return core.View{Ref: motion.ref("folder:" + folder.ID), Children: []core.Node{
		sidebarTooltip(folder.Name, sidebarDropTarget(m, dropTarget{folderID: folder.ID}, view)),
	}}
}

func syncFooter(m *AppModel) core.Node {
	switcher := m.Hooks.ListAccounts != nil && m.Hooks.SwitchAccount != nil
	view := core.View{
		TestID: "account-switcher",
		Class:  "flex-row items-center gap-2.5 px-3.5 py-3 border-t border-gv-line",
		Children: []core.Node{
			avatar(func() string { return m.Prefs.Get().Email }, 28),
			core.View{
				Class: "flex-1 gap-[1px]",
				Children: []core.Node{
					core.Text{
						MaxLines:    1,
						Class:       "text-[12px] font-medium text-gv-fg",
						ContentFunc: func() string { return m.Prefs.Get().Email },
					},
					core.Show{When: func() bool { return len(m.Accounts()) > 1 }, Then: func(*core.Scope) core.Node {
						return core.Text{Class: "text-[11px] text-gv-fg2", MaxLines: 1, ContentFunc: m.activeServerLabel}
					}},
					core.View{
						Class: "flex-row items-center gap-1.5",
						Children: []core.Node{
							core.View{
								ClassFunc: func() string {
									switch m.SyncState.Get() {
									case SyncInProgress, SyncPending:
										return "w-[6px] h-[6px] rounded-full bg-gv-accent"
									case SyncOffline, SyncAuthExpired:
										return "w-[6px] h-[6px] rounded-full bg-gv-warn"
									default:
										return "w-[6px] h-[6px] rounded-full bg-gv-success"
									}
								},
							},
							core.Text{
								TestID: "sync-status",
								Class:  "flex-1 text-[11px] text-gv-fg3",
								ContentFunc: func() string {
									cx := m.Scope
									switch m.SyncState.Get() {
									case SyncInProgress:
										return locales.Syncing(cx)
									case SyncPending:
										return locales.SyncPending(cx)
									case SyncOffline:
										return locales.SyncOfflineCached(cx)
									case SyncAuthExpired:
										return locales.SessionExpired(cx)
									default:
										ts := m.LastSync.Get()
										if ts.IsZero() {
											return locales.Synced(cx)
										}
										return locales.SyncedWhen(cx, formatRelativeTime(cx, ts))
									}
								},
							},
						},
					},
				},
			},
		},
	}
	if switcher {
		view.Role = core.RoleButton
		view.Label = locales.SwitchAccount(m.Scope)
		view.Class += " active:bg-gv-fill"
		view.OnPress = func(ev core.PressEvent) {
			if items := m.AccountMenuItems(); items != nil {
				desktop.PopupMenu(m.navScope(), items, ev.PagePosition, nil)
			}
		}
	}
	return view
}

func paneHandle(cx *core.Scope, testID string, width *core.Signal[float32], clamp func(float32) (float32, float32), persist func()) core.Node {
	var start float32
	return ui.ResizeHandle{
		TestID:      testID,
		Label:       locales.ResizePane(cx),
		OnDragStart: func() { start = width.Get() },
		OnDragMove: func(offset core.Points) {
			w, _ := clamp(start + float32(offset))
			width.Set(w)
		},
		OnDragEnd: func(core.Points) { persist() },
		OnDoublePress: func() {
			_, def := clamp(0)
			w, _ := clamp(def)
			width.Set(w)
			persist()
		},
	}
}

func vaultSplitPanes(cx *core.Scope, m *AppModel, shellW *core.Signal[float32]) core.Node {
	draftSession := core.NewMemo(cx, func() uint64 {
		if d := m.EditDraft.Get(); d != nil {
			return d.session
		}
		return 0
	})
	return core.View{
		Class: "flex-1 flex-row overflow-hidden",
		Children: []core.Node{
			itemListPane(cx, m),
			paneHandle(cx, "list-resize", m.ListW, func(w float32) (float32, float32) {
				_, lw := ClampPaneWidths(m.SidebarW.Get(), w, shellW.Get())
				return lw, DefaultListWidth
			}, m.PersistPaneWidths),
			core.View{
				Class: "flex-1 bg-gv-canvas overflow-hidden",
				Children: []core.Node{
					core.Dynamic(func(cx *core.Scope) core.Node {
						if !m.EditMode.Get() {
							return DetailPaneView(cx, m)
						}
						draftSession.Get()
						return EditorPaneView(cx, m)
					}),
				},
			},
		},
	}
}
