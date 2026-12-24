package state

import "github.com/txchen/govault/internal/vaultcore/api"

// VaultCounts summarizes the vault for sidebar counts. Trash takes precedence
// over Archive, as in matchesFilter.
type VaultCounts struct {
	All            int
	Favorites      int
	Trash          int
	Archive        int
	NoFolder       int
	Login          int
	Card           int
	Identity       int
	SecureNote     int
	SSHKey         int
	BankAccount    int
	DriversLicense int
	Passport       int
	ByFolder       map[string]int
	ByCollection   map[string]int
}

// Add includes item in the counts.
func (c *VaultCounts) Add(item *Cipher) {
	if item == nil {
		return
	}
	if item.DeletedDate != nil {
		c.Trash++
		return
	}
	if item.ArchivedDate != nil {
		c.Archive++
		return
	}
	c.All++
	if c.ByFolder == nil {
		c.ByFolder = make(map[string]int)
	}
	if c.ByCollection == nil {
		c.ByCollection = make(map[string]int)
	}
	for _, id := range item.CollectionIDs {
		c.ByCollection[id]++
	}
	if item.Favorite {
		c.Favorites++
	}
	if item.FolderID == nil || *item.FolderID == "" {
		c.NoFolder++
	} else {
		c.ByFolder[*item.FolderID]++
	}
	switch item.Type {
	case api.CipherTypeLogin:
		c.Login++
	case api.CipherTypeSecureNote:
		c.SecureNote++
	case api.CipherTypeCard:
		c.Card++
	case api.CipherTypeIdentity:
		c.Identity++
	case api.CipherTypeSSHKey:
		c.SSHKey++
	case api.CipherTypeBankAccount:
		c.BankAccount++
	case api.CipherTypeDriversLicense:
		c.DriversLicense++
	case api.CipherTypePassport:
		c.Passport++
	}
}

// VaultCounts returns sidebar counts without copying the decrypted items.
func (s *Service) VaultCounts() VaultCounts {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var counts VaultCounts
	if s.status != StatusUnlocked {
		return counts
	}
	for _, c := range s.ciphers {
		counts.Add(c)
	}
	return counts
}
