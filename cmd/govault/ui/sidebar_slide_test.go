package ui

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func startSidebarSlideApp(t *testing.T, env core.Environment, opts ...nsgotest.Option) (*nsgotest.App, *AppModel) {
	t.Helper()
	svc := newMockVaultService(state.StatusUnlocked)
	svc.organizations = []state.Organization{{ID: "org-1", Name: "Acme", Enabled: true}}
	svc.collections = []state.Collection{{ID: "col-ops", OrganizationID: "org-1", Name: "Operations"}}
	var m *AppModel
	options := []nsgotest.Option{
		nsgotest.Size(1100, 900),
		nsgotest.Environment(env),
		nsgotest.ManualFrames(),
	}
	options = append(options, opts...)
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{PrefsKey: "govault.sidebar-slide-test"})
		m.MainWinVisible.Set(true)
		m.RefreshVaultData()
		return MainWindowView(cx, m)
	}, options...)
	return app, m
}

func TestSidebarSelectionSlidesToSelectedRow(t *testing.T) {
	app, _ := startSidebarSlideApp(t, core.Environment{OS: core.OSLinux, Idiom: core.IdiomDesktop, Locale: "en-US"})
	indicator := func() *nsgotest.View { return app.Find("id:sidebar-indicator") }
	checkAligned := func(id string) {
		t.Helper()
		if got, want := indicator().Bounds(), app.Find(id).Bounds(); got != want {
			t.Fatalf("indicator on %s = %v, want %v", id, got, want)
		}
	}

	checkAligned("id:sidebar-all")

	app.Press("id:sidebar-type-login")
	checkAligned("id:sidebar-type-login")
	app.Advance(time.Second)
	loginY := indicator().Frame.Origin.Y
	if indicator().ShownFrame.Origin.Y != loginY {
		t.Fatalf("indicator settling on login at %v, want %v", indicator().ShownFrame.Origin.Y, loginY)
	}

	app.Press("id:sidebar-settings")
	checkAligned("id:sidebar-settings")
	settingsY := indicator().Frame.Origin.Y
	start := indicator().ShownFrame
	if settingsY <= loginY {
		t.Fatalf("settings row is not below login: login=%v settings=%v", loginY, settingsY)
	}
	if start.Origin.Y != loginY {
		t.Fatalf("indicator starts at %v, want previous row %v", start.Origin.Y, loginY)
	}
	app.Advance(40 * time.Millisecond)
	mid := indicator().ShownFrame.Origin.Y
	if mid <= start.Origin.Y || mid >= settingsY {
		t.Fatalf("indicator mid-flight at %v, want between %v and %v", mid, start.Origin.Y, settingsY)
	}
	app.Advance(time.Second)
	if got := indicator().ShownFrame.Origin.Y; got != settingsY {
		t.Fatalf("indicator settled at %v, want %v", got, settingsY)
	}

	// Going back up the sidebar slides upward from Settings to Login.
	app.Press("id:sidebar-type-login")
	checkAligned("id:sidebar-type-login")
	if got := indicator().ShownFrame.Origin.Y; got != settingsY {
		t.Fatalf("upward slide starts at %v, want %v", got, settingsY)
	}
	app.Advance(40 * time.Millisecond)
	mid = indicator().ShownFrame.Origin.Y
	if mid >= settingsY || mid <= loginY {
		t.Fatalf("upward slide mid-flight at %v, want between %v and %v", mid, loginY, settingsY)
	}
	app.Advance(time.Second)
	if got := indicator().ShownFrame.Origin.Y; got != loginY {
		t.Fatalf("upward slide settled at %v, want %v", got, loginY)
	}

	// Collapsing the active row's section hides the indicator; expanding
	// places it back on the active row.
	app.Press("id:sidebar-categories-toggle")
	app.Settle()
	if app.Exists("id:sidebar-type-login") {
		t.Fatal("categories stayed visible after collapse")
	}
	if app.Exists("id:sidebar-indicator") {
		t.Fatal("indicator still shown with its active row collapsed")
	}
	app.Press("id:sidebar-categories-toggle")
	app.Settle()
	app.Advance(time.Second)
	checkAligned("id:sidebar-type-login")

	app.Press("id:sidebar-folder")
	app.Advance(time.Second)
	checkAligned("id:sidebar-folder")

	app.Press("id:sidebar-collection")
	app.Advance(time.Second)
	checkAligned("id:sidebar-collection")
}

func TestSidebarSelectionSlidesImmediatelyWithReducedMotion(t *testing.T) {
	app, _ := startSidebarSlideApp(t, core.Environment{OS: core.OSLinux, Idiom: core.IdiomDesktop, Locale: "en-US", ReduceMotion: true})
	app.Press("id:sidebar-settings")
	indicator := app.Find("id:sidebar-indicator")
	if got, want := indicator.Bounds(), app.Find("id:sidebar-settings").Bounds(); got != want {
		t.Fatalf("indicator on settings = %v, want %v", got, want)
	}
	if indicator.ShownFrame != indicator.Frame {
		t.Fatalf("reduced-motion indicator animated: shown=%v layout=%v", indicator.ShownFrame, indicator.Frame)
	}
}
