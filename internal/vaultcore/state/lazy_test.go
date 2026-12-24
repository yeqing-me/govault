package state

import (
	"context"
	"encoding/json"
	"testing"
	"unsafe"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func sliceWithin(inner, outer json.RawMessage) bool {
	if len(inner) == 0 || len(outer) == 0 {
		return false
	}
	ip := uintptr(unsafe.Pointer(unsafe.SliceData(inner)))
	op := uintptr(unsafe.Pointer(unsafe.SliceData(outer)))
	return ip >= op && ip+uintptr(len(inner)) <= op+uintptr(len(outer))
}

func TestServiceLazyCipherLoadsDetailOnDemand(t *testing.T) {
	env := newVaultTestEnv(t)
	svc := loggedInTestService(t, env)

	svc.mu.RLock()
	stored := svc.ciphers["c-1"]
	light := stored != nil && stored.lazy != nil &&
		stored.Login != nil && stored.Login.Password == "" && stored.Login.TOTP == "" &&
		len(stored.Login.URIs) == 1 && stored.Login.URIs[0].URI == "https://github.com" &&
		stored.Login.URIs[0].Checksum == nil && stored.Login.URIs[0].Extra == nil && stored.Login.URIs[0].Shape == nil
	svc.mu.RUnlock()
	if !light {
		t.Fatalf("stored cipher was not kept in lazy form: %+v", stored)
	}

	var summary *CipherSummary
	for _, s := range svc.Search("", SearchFilter{}) {
		if s.ID == "c-1" {
			cp := s
			summary = &cp
		}
	}
	if summary == nil || !summary.HasTOTP || summary.Subtitle != "alice" || len(summary.URIs) != 1 || summary.URIs[0] != "https://github.com" {
		t.Fatalf("lazy summary = %+v", summary)
	}
	if got := svc.Search("github", SearchFilter{}); len(got) != 1 || got[0].ID != "c-1" {
		t.Fatalf("search over lazy cipher = %+v", got)
	}

	full, err := svc.GetCipher("c-1")
	if err != nil {
		t.Fatal(err)
	}
	if full.Login == nil || full.Login.Password != "gh-secret" || full.Login.TOTP != "JBSWY3DPEHPK3PXP" || len(full.Login.URIs) != 1 || full.Login.URIs[0].URI != "https://github.com" {
		t.Fatalf("full cipher = %+v", full)
	}
	svc.mu.RLock()
	stored = svc.ciphers["c-1"]
	stillLight := stored.lazy != nil && stored.Login.Password == "" && stored.Login.TOTP == ""
	svc.mu.RUnlock()
	if !stillLight {
		t.Fatal("GetCipher replaced the stored lazy cipher with full detail")
	}
}

func TestServiceLazyCipherKeepsSearchableSealedItemAndReindexes(t *testing.T) {
	env := newVaultTestEnv(t)
	seedSealedLogin(t, env)
	svc := loggedInTestService(t, env)

	svc.mu.RLock()
	stored := svc.ciphers["c-1"]
	light := stored != nil && stored.lazy != nil &&
		stored.Extra == nil && stored.ProvenSealed == nil && stored.SealedKeyID == "" &&
		stored.PasswordHistory == nil && stored.Attachments == nil &&
		stored.Login != nil && stored.Login.Password == "" && stored.Login.TOTP == "" &&
		stored.Login.Extra == nil && stored.Login.Shape == nil && stored.Login.Fido2Credentials == nil &&
		len(stored.Login.URIs) == 1 && stored.Login.URIs[0].Checksum == nil && stored.Login.URIs[0].Extra == nil &&
		len(stored.Fields) == 1 && stored.Fields[0].Name == "PIN" && stored.Fields[0].Value == "1234" && stored.Fields[0].Extra == nil
	svc.mu.RUnlock()
	if !light {
		t.Fatalf("stored sealed cipher was not kept in lazy form: %+v", stored)
	}

	var summary *CipherSummary
	for _, s := range svc.Search("", SearchFilter{}) {
		if s.ID == "c-1" {
			cp := s
			summary = &cp
		}
	}
	if summary == nil || !summary.HasPasskey || summary.Subtitle != "alice" {
		t.Fatalf("lazy sealed summary = %+v", summary)
	}
	if got := svc.Search("1234", SearchFilter{}); len(got) != 1 || got[0].ID != "c-1" {
		t.Fatalf("search did not use lazy custom fields: %+v", got)
	}

	full, err := svc.GetCipher("c-1")
	if err != nil {
		t.Fatal(err)
	}
	if full.Login.Password != "gh-secret" || len(full.PasswordHistory) != 1 || full.PasswordHistory[0].Password != "older-password" {
		t.Fatalf("detail fields missing from full cipher: %+v", full.Login)
	}
	if len(full.Login.Fido2Credentials) != 1 || full.Login.Fido2Credentials[0].RpID != "github.com" {
		t.Fatalf("passkey missing from full cipher: %+v", full.Login.Fido2Credentials)
	}
	if len(full.Fields) != 1 || full.Fields[0].Extra["futureFieldField"] == nil || full.Extra["sealedCipherField"] == nil {
		t.Fatalf("sealed metadata missing from full cipher: %+v", full)
	}
	if full.SealedKeyID == "" || len(full.ProvenSealed) == 0 {
		t.Fatalf("sealed proof missing from full cipher: %q %v", full.SealedKeyID, full.ProvenSealed)
	}

	full.Name = "GitHub Renamed"
	saved, err := svc.SaveCipher(context.Background(), full)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Login.Password != "gh-secret" || len(saved.Login.Fido2Credentials) != 1 {
		t.Fatalf("saved cipher = %+v", saved)
	}

	svc.mu.RLock()
	defer svc.mu.RUnlock()
	stored = svc.ciphers["c-1"]
	if stored == nil || stored.lazy == nil || stored.Name != "GitHub Renamed" || stored.Login.Password != "" {
		t.Fatalf("stored cipher after save = %+v", stored)
	}
	for id, c := range svc.ciphers {
		if c.lazy == nil {
			continue
		}
		if !sliceWithin(c.lazy.raw, svc.snapshot.RawSyncJSON) {
			t.Fatalf("lazy source of %s still references an old snapshot buffer", id)
		}
	}
	raws, err := cipherRawSlices(svc.snapshot.RawSyncJSON)
	if err != nil || len(raws) != 2 {
		t.Fatalf("snapshot raw ciphers = %d, %v", len(raws), err)
	}
}

func TestCipherRawSlices(t *testing.T) {
	raw := []byte(` {"profile":{},"ciphers":[{"id":"a","name":"x\"}"},{"id":"b","nested":{"s":[]},"arr":[1,{"k":true}]}],"folders":[]}`)
	got, err := cipherRawSlices(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || string(got[0]) != `{"id":"a","name":"x\"}"}` || string(got[1]) != `{"id":"b","nested":{"s":[]},"arr":[1,{"k":true}]}` {
		t.Fatalf("raw ciphers = %q, %q", got[0], got[1])
	}
	if !sliceWithin(got[0], raw) || !sliceWithin(got[1], raw) {
		t.Fatal("raw cipher slices copied the snapshot bytes")
	}
	var resp api.SyncResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	m := cipherRawMap(raw, resp.Ciphers)
	if len(m) != 2 || string(m["a"]) != string(got[0]) || string(m["b"]) != string(got[1]) {
		t.Fatalf("raw cipher map = %q", m)
	}
	for _, bad := range []string{``, `{"ciphers":`, `{"ciphers":[{]}`, `{"ciphers":[1,]}`} {
		if _, err := cipherRawSlices([]byte(bad)); err == nil {
			t.Fatalf("cipherRawSlices(%q) unexpectedly succeeded", bad)
		}
	}
}
