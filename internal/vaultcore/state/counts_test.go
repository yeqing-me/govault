package state

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func TestVaultCountsExcludeTrashAndArchiveFromActiveFilters(t *testing.T) {
	now := time.Now()
	folder := "work"
	var counts VaultCounts
	for _, c := range []*Cipher{
		{Type: api.CipherTypeBankAccount, FolderID: &folder, CollectionIDs: []string{"a", "b"}, Favorite: true},
		{Type: api.CipherTypeDriversLicense},
		{Type: api.CipherTypePassport},
		{Type: api.CipherTypeCard, ArchivedDate: &now, FolderID: &folder, Favorite: true},
		{Type: api.CipherTypeLogin, DeletedDate: &now, ArchivedDate: &now, CollectionIDs: []string{"a"}},
	} {
		counts.Add(c)
	}
	if counts.All != 3 || counts.Archive != 1 || counts.Trash != 1 || counts.Favorites != 1 ||
		counts.ByFolder[folder] != 1 || counts.NoFolder != 2 || counts.ByCollection["a"] != 1 || counts.ByCollection["b"] != 1 ||
		counts.BankAccount != 1 || counts.DriversLicense != 1 || counts.Passport != 1 || counts.Card != 0 || counts.Login != 0 {
		t.Fatalf("unexpected sidebar counts: %+v", counts)
	}
}
