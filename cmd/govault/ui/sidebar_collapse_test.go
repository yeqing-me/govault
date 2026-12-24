package ui

import (
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSidebarSectionsRememberCollapseState(t *testing.T) {
	const key = "govault.sidebar-collapse-test"
	start := func(storage map[string]string) *nsgotest.App {
		return nsgotest.Start(t, func(cx *core.Scope) core.Node {
			m := NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{PrefsKey: key})
			m.MainWinVisible.Set(true)
			m.RefreshVaultData()
			return MainWindowView(cx, m)
		}, nsgotest.Storage(storage), nsgotest.Size(1100, 1000), nsgotest.Environment(core.Environment{Idiom: core.IdiomDesktop, Locale: "en-US"}))
	}
	app := start(map[string]string{})
	check := func(categories, tools bool) {
		t.Helper()
		for _, section := range []struct {
			id       string
			expanded bool
			rows     []string
		}{
			{"id:sidebar-categories-toggle", categories, []string{"type-login", "type-card", "type-identity", "type-note", "type-ssh", "type-bank-account", "type-drivers-license", "type-passport"}},
			{"id:sidebar-tools-toggle", tools, []string{"generator", "archive", "trash", "settings"}},
		} {
			p := app.Find(section.id).Props
			if !p.Expandable || p.Expanded != section.expanded {
				t.Fatalf("%s: expandable=%v expanded=%v, want true, %v", section.id, p.Expandable, p.Expanded, section.expanded)
			}
			if app.Exists(section.id + " >> text:/[0-9]/") {
				t.Fatalf("%s shows a count", section.id)
			}
			for _, row := range section.rows {
				if app.Exists("id:sidebar-"+row) != section.expanded {
					t.Fatalf("sidebar-%s: want visible=%v", row, section.expanded)
				}
			}
		}
	}

	check(true, true)
	app.Press("id:sidebar-categories-toggle")
	check(false, true)
	app.Press("id:sidebar-tools-toggle")
	check(false, false)

	saved, ok := app.Storage().GetItem(key)
	if !ok {
		t.Fatal("sidebar preferences were not saved")
	}
	app = start(map[string]string{key: saved})
	check(false, false)
	app.Press("id:sidebar-categories-toggle")
	check(true, false)
	app.Press("id:sidebar-tools-toggle")
	check(true, true)
}
