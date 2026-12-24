package ui

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestExpiredCardIndicator(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	for id, year := range map[string]string{"Old card": "2001", "Valid card": "9999"} {
		svc.ciphers[id] = &state.Cipher{ID: id, Type: api.CipherTypeCard, Name: id, Card: &state.Card{ExpMonth: "1", ExpYear: year}}
		svc.order = append(svc.order, id)
	}
	app, m := startVaultDesktopApp(t, svc)
	const icon = "id:vault-row-expired-card"
	app.WaitFor(icon, 2*time.Second)
	app.Find("label:Old card · Expired card >> " + icon)
	app.Find("id:vault-row >> text:Valid card")
	app.Find("id:vault-row >> text:GitHub")
	if n := len(app.Query(icon)); n != 1 {
		t.Fatalf("%d rows marked expired, want only the old card", n)
	}
	if label := app.Find(icon).Props.Label; label != "Expired card" {
		t.Fatalf("expiry icon label = %q", label)
	}
	app.Hover(icon)
	app.Advance(600 * time.Millisecond)
	app.WaitFor("text:Expired card", time.Second)
	app.HoverOut()

	app.Press("id:vault-row >> text:Old card")
	app.WaitFor("id:detail-view >> text:Expired card", 2*time.Second)
	app.Press("id:vault-row >> text:Valid card")
	app.WaitFor("id:detail-view >> text:Valid card", 2*time.Second)
	if app.Exists("id:detail-view >> text:Expired card") {
		t.Fatal("valid card marked expired in detail")
	}

	app.Post(func() {
		svc.ciphers["Old card"].Card.ExpYear = "9999"
		m.RefreshVaultData()
	})
	app.WaitUntil(2*time.Second, func() bool { return !app.Exists(icon) })
	app.Find("id:vault-row >> text:Old card")
}
