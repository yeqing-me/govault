package state

import (
	"encoding/json"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

// lazyCipher holds the compact encrypted source of an item whose detail-only
// fields were not decrypted when the vault was unlocked or synced. raw is an
// immutable slice of the snapshot's raw sync JSON.
type lazyCipher struct {
	raw        json.RawMessage
	hasTOTP    bool
	hasPasskey bool
}

func isLazy(c *Cipher) bool { return c != nil && c.lazy != nil }

// decryptStoredCipherLocked returns the full decrypted copy of a stored
// item. The caller holds s.mu. Items without a lazy source are already full
// (for example test fixtures) and are cloned.
func (s *Service) decryptStoredCipherLocked(c *Cipher) (*Cipher, error) {
	if c == nil {
		return nil, ErrCipherNotFound
	}
	if c.lazy == nil {
		return cloneCipher(c), nil
	}
	var enc api.EncryptedCipher
	if err := json.Unmarshal(c.lazy.raw, &enc); err != nil {
		return nil, err
	}
	base := s.userKey
	if enc.OrganizationID != nil && *enc.OrganizationID != "" {
		base = s.orgKeys[*enc.OrganizationID]
		if base == nil {
			return nil, ErrOrganizationKeyMissing
		}
	}
	if base == nil {
		return nil, ErrLocked
	}
	return decryptCipher(&enc, base)
}

// decryptCipherLight decrypts the fields the item list, sidebar counts and
// search need, keeping the encrypted source for the rest.
func decryptCipherLight(enc *api.EncryptedCipher, userKey *crypto.SymmetricKey, raw json.RawMessage) (*Cipher, error) {
	if len(enc.Data) > 0 && enc.Name == "" {
		return nil, ErrUnsupportedCipherFormat
	}

	activeKey := userKey
	if enc.Key != nil && *enc.Key != "" {
		rawKey, err := decryptBytesFromString(*enc.Key, userKey)
		if err != nil {
			return nil, err
		}
		cipherKey, err := crypto.SymmetricKeyFromBytes(rawKey)
		crypto.ZeroBytes(rawKey)
		if err != nil {
			return nil, err
		}
		defer cipherKey.Zero()
		activeKey = cipherKey
	}

	name, err := decryptRequired(enc.Name, activeKey)
	if err != nil {
		return nil, err
	}
	notes, err := decryptOptional(enc.Notes, activeKey)
	if err != nil {
		return nil, err
	}

	c := &Cipher{
		ID:               enc.ID,
		Type:             enc.Type,
		FolderID:         cloneStringPtr(enc.FolderID),
		OrganizationID:   cloneStringPtr(enc.OrganizationID),
		Favorite:         enc.Favorite,
		Reprompt:         enc.Reprompt,
		Key:              cloneStringPtr(enc.Key),
		Name:             name,
		Notes:            notes,
		RevisionDate:     cloneTimePtr(enc.RevisionDate),
		CreationDate:     cloneTimePtr(enc.CreationDate),
		DeletedDate:      cloneTimePtr(enc.DeletedDate),
		ArchivedDate:     cloneTimePtr(enc.ArchivedDate),
		EncryptedFor:     cloneStringPtr(enc.EncryptedFor),
		EncryptedByKeyID: cloneStringPtr(enc.EncryptedByKeyID),
		CollectionIDs:    append([]string(nil), enc.CollectionIDs...),
		ReadOnly:         enc.Edit != nil && !*enc.Edit,
		HidePassword:     hidesPassword(enc),
		lazy:             &lazyCipher{raw: raw},
	}

	if err := decryptRecordLight(c, enc, activeKey); err != nil {
		c.ReadOnly = true
		c.lazy = nil
		return c, err
	}

	if enc.Login != nil {
		login := &Login{}
		if enc.Login.Username != nil {
			login.Username, err = decryptOptional(enc.Login.Username, activeKey)
			if err != nil {
				return nil, err
			}
		}
		if len(enc.Login.URIs) > 0 {
			login.URIs = make([]LoginURI, len(enc.Login.URIs))
			for i, u := range enc.Login.URIs {
				uri, err := decryptOptional(u.URI, activeKey)
				if err != nil {
					return nil, err
				}
				login.URIs[i] = LoginURI{URI: uri}
			}
		}
		c.Login = login
		c.lazy.hasTOTP = enc.Login.TOTP != nil && *enc.Login.TOTP != ""
		c.lazy.hasPasskey = len(enc.Login.Fido2Credentials) > 0
	}
	if enc.SecureNote != nil {
		c.SecureNote = &SecureNote{Type: enc.SecureNote.Type}
	}
	if enc.Card != nil {
		card, err := decryptCard(enc.Card, activeKey)
		if err != nil {
			return nil, err
		}
		card.Extra, card.Shape = nil, nil
		c.Card = card
	}
	if enc.Identity != nil {
		identity, err := decryptIdentityLight(enc.Identity, activeKey)
		if err != nil {
			return nil, err
		}
		c.Identity = identity
	}
	if enc.SSHKey != nil {
		fingerprint, err := decryptOptional(enc.SSHKey.KeyFingerprint, activeKey)
		if err != nil {
			return nil, err
		}
		c.SSHKey = &SSHKey{KeyFingerprint: fingerprint}
	}
	if len(enc.Fields) > 0 {
		c.Fields = make([]CustomField, len(enc.Fields))
		for i, f := range enc.Fields {
			fn, err := decryptOptional(f.Name, activeKey)
			if err != nil {
				return nil, err
			}
			fv, err := decryptOptional(f.Value, activeKey)
			if err != nil {
				return nil, err
			}
			c.Fields[i] = CustomField{Name: fn, Value: fv, Type: f.Type}
		}
	}
	return c, nil
}

// decryptIdentityLight decrypts the identity fields search and subtitles use.
func decryptIdentityLight(enc *api.EncryptedIdentity, key *crypto.SymmetricKey) (*Identity, error) {
	fields := []**string{
		&enc.Title, &enc.FirstName, &enc.MiddleName, &enc.LastName,
		&enc.Address1, &enc.Address2, &enc.Address3, &enc.City,
		&enc.State, &enc.PostalCode, &enc.Country, &enc.Company,
		&enc.Email, &enc.Phone, &enc.SSN, &enc.Username,
	}
	out := make([]string, len(fields))
	for i, f := range fields {
		v, err := decryptOptional(*f, key)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return &Identity{
		Title: out[0], FirstName: out[1], MiddleName: out[2], LastName: out[3],
		Address1: out[4], Address2: out[5], Address3: out[6], City: out[7],
		State: out[8], PostalCode: out[9], Country: out[10], Company: out[11],
		Email: out[12], Phone: out[13], SSN: out[14], Username: out[15],
	}, nil
}

// decryptRecordLight validates and decrypts a record body, keeping its
// searchable fields but discarding secret field values and metadata maps.
func decryptRecordLight(c *Cipher, enc *api.EncryptedCipher, key *crypto.SymmetricKey) error {
	if err := decryptRecord(c, enc, key); err != nil {
		return err
	}
	stripRecordSecrets(c)
	if b := c.BankAccount; b != nil {
		b.Extra, b.Shape = nil, nil
	}
	if d := c.DriversLicense; d != nil {
		d.Extra, d.Shape = nil, nil
	}
	if p := c.Passport; p != nil {
		p.Extra, p.Shape = nil, nil
	}
	return nil
}

// lightenCipher reduces a fully decrypted item to its searchable summary
// while keeping raw as the encrypted source for detail fields.
func lightenCipher(c *Cipher, raw json.RawMessage) *Cipher {
	if c == nil {
		return nil
	}
	l := &Cipher{
		ID:               c.ID,
		Type:             c.Type,
		FolderID:         cloneStringPtr(c.FolderID),
		OrganizationID:   cloneStringPtr(c.OrganizationID),
		Favorite:         c.Favorite,
		Reprompt:         c.Reprompt,
		Key:              cloneStringPtr(c.Key),
		Name:             c.Name,
		Notes:            c.Notes,
		RevisionDate:     cloneTimePtr(c.RevisionDate),
		CreationDate:     cloneTimePtr(c.CreationDate),
		DeletedDate:      cloneTimePtr(c.DeletedDate),
		ArchivedDate:     cloneTimePtr(c.ArchivedDate),
		EncryptedFor:     cloneStringPtr(c.EncryptedFor),
		EncryptedByKeyID: cloneStringPtr(c.EncryptedByKeyID),
		CollectionIDs:    append([]string(nil), c.CollectionIDs...),
		ReadOnly:         c.ReadOnly,
		HidePassword:     c.HidePassword,
		lazy:             &lazyCipher{raw: raw},
	}
	if c.Login != nil {
		login := &Login{Username: c.Login.Username}
		if len(c.Login.URIs) > 0 {
			login.URIs = make([]LoginURI, len(c.Login.URIs))
			for i, u := range c.Login.URIs {
				login.URIs[i] = LoginURI{URI: u.URI}
			}
		}
		l.Login = login
		l.lazy.hasTOTP = strings.TrimSpace(c.Login.TOTP) != ""
		l.lazy.hasPasskey = len(c.Login.Fido2Credentials) > 0
	}
	if c.SecureNote != nil {
		l.SecureNote = &SecureNote{Type: c.SecureNote.Type}
	}
	if c.Card != nil {
		card := *c.Card
		card.Extra, card.Shape = nil, nil
		l.Card = &card
	}
	if c.Identity != nil {
		id := *c.Identity
		id.Extra, id.Shape = nil, nil
		id.PassportNumber, id.LicenseNumber = "", ""
		l.Identity = &id
	}
	if c.SSHKey != nil {
		l.SSHKey = &SSHKey{KeyFingerprint: c.SSHKey.KeyFingerprint}
	}
	if c.BankAccount != nil {
		b := *c.BankAccount
		b.Extra, b.Shape = nil, nil
		l.BankAccount = &b
	}
	if c.DriversLicense != nil {
		d := *c.DriversLicense
		d.Extra, d.Shape = nil, nil
		l.DriversLicense = &d
	}
	if c.Passport != nil {
		p := *c.Passport
		p.Extra, p.Shape = nil, nil
		l.Passport = &p
	}
	stripRecordSecrets(l)
	if len(c.Fields) > 0 {
		l.Fields = make([]CustomField, len(c.Fields))
		for i, f := range c.Fields {
			l.Fields[i] = CustomField{Name: f.Name, Value: f.Value, Type: f.Type}
		}
	}
	return l
}

func stripRecordSecrets(c *Cipher) {
	for _, f := range c.RecordFields() {
		if f.Secret {
			*f.Value = ""
		}
	}
}
