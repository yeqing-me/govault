package state

import (
	"context"
	"errors"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func (s *Service) DownloadAttachment(ctx context.Context, cipherID, attachmentID string) ([]byte, string, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, "", err
	}
	defer o.end()

	c, att, err := o.lookupAttachment(cipherID, attachmentID, false)
	if err != nil {
		return nil, "", err
	}
	cipherKey, err := o.cipherKey(c)
	if err != nil {
		return nil, "", err
	}
	defer cipherKey.Zero()

	meta, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedAttachment, error) {
		return o.client.GetAttachment(ctx, tok, cipherID, attachmentID)
	})
	if err != nil {
		return nil, "", err
	}
	if meta.Key != nil && *meta.Key != "" {
		att.Key = meta.Key
	}
	encData, err := withAuth(o, func(ctx context.Context, tok string) ([]byte, error) {
		return o.client.DownloadAttachmentBytes(ctx, tok, meta.URL)
	})
	if err != nil {
		return nil, "", err
	}

	attKey, err := attachmentKey(att.Key, cipherKey)
	if err != nil {
		return nil, "", err
	}
	defer attKey.Zero()
	plain, err := crypto.DecryptBuffer(encData, attKey)
	if err != nil {
		return nil, "", err
	}
	if !o.current() {
		crypto.ZeroBytes(plain)
		return nil, "", ErrLocked
	}
	return plain, att.FileName, nil
}

func (s *Service) UploadAttachment(ctx context.Context, cipherID, fileName string, plain []byte) (*Cipher, error) {
	if len(plain) > api.MaxAttachmentSize {
		return nil, api.ErrAttachmentTooLarge
	}
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()

	c, err := o.editableCipher(cipherID)
	if err != nil {
		return nil, err
	}
	cipherKey, err := o.cipherKey(c)
	if err != nil {
		return nil, err
	}
	defer cipherKey.Zero()

	attKey, err := crypto.GenerateSymmetricKey()
	if err != nil {
		return nil, err
	}
	defer attKey.Zero()
	rawAttKey := attKey.Bytes()
	encAttKey, err := crypto.EncryptBytes(rawAttKey[:], cipherKey)
	crypto.ZeroBytes(rawAttKey[:])
	if err != nil {
		return nil, err
	}
	encName, err := crypto.EncryptString(fileName, cipherKey)
	if err != nil {
		return nil, err
	}
	data, err := crypto.EncryptBuffer(plain, attKey)
	if err != nil {
		return nil, err
	}

	created, err := withAuth(o, func(ctx context.Context, tok string) (*api.AttachmentUploadResponse, error) {
		return o.client.CreateAttachmentV2(ctx, tok, cipherID, api.AttachmentUploadRequest{
			Key: encAttKey.String(), FileName: encName, FileSize: int64(len(data)),
		})
	})
	if err != nil {
		return nil, err
	}
	switch created.FileUploadType {
	case api.FileUploadTypeDirect:
		_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
			return struct{}{}, o.client.UploadAttachmentData(ctx, tok, cipherID, created.AttachmentID, encName, data)
		})
	case api.FileUploadTypeAzure:
		// The server validates the blob once storage reports it.
		uploadURL := created.URL
		if api.AzureUploadExpired(uploadURL, time.Now()) {
			uploadURL, err = withAuth(o, func(ctx context.Context, tok string) (string, error) {
				return o.client.RenewAttachmentUploadURL(ctx, tok, cipherID, created.AttachmentID)
			})
		}
		if err == nil {
			err = o.client.UploadAzureBlob(o.ctx, uploadURL, data)
		}
	default:
		err = ErrUnsupportedUpload
	}
	if err != nil {
		if derr := o.discardAttachment(cipherID, created.AttachmentID); derr != nil {
			return nil, errors.Join(err, derr)
		}
		return nil, err
	}
	return o.refreshCipher(c, created.CipherResponse)
}

func (s *Service) DeleteAttachment(ctx context.Context, cipherID, attachmentID string) (*Cipher, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()

	c, _, err := o.lookupAttachment(cipherID, attachmentID, true)
	if err != nil {
		return nil, err
	}
	_, err = withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.DeleteAttachment(ctx, tok, cipherID, attachmentID)
	})
	if err != nil {
		return nil, err
	}
	return o.refreshCipher(c, nil)
}

// discardTimeout bounds the removal of an unfinished attachment.
const discardTimeout = 30 * time.Second

// discardAttachment removes an attachment the server allocated but did not
// receive. It runs on a fresh context, so a cancelled upload still cleans
// up, and reports a removal that failed.
func (o *op) discardAttachment(cipherID, attachmentID string) error {
	if attachmentID == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(o.ctx), discardTimeout)
	defer cancel()
	outer := o.ctx
	o.ctx = ctx
	defer func() { o.ctx = outer }()
	_, err := withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.DeleteAttachment(ctx, tok, cipherID, attachmentID)
	})
	if err != nil {
		return &AttachmentNotRemovedError{AttachmentID: attachmentID}
	}
	return nil
}

// AttachmentNotRemovedError means an upload failed and the attachment the
// server allocated for it could not be removed; the item lists it until
// it is deleted.
type AttachmentNotRemovedError struct{ AttachmentID string }

func (e *AttachmentNotRemovedError) Error() string {
	return "state: the unfinished attachment " + e.AttachmentID + " could not be removed from the server; delete it"
}

// lookupAttachment finds the attachment after checking the organization
// permissions: hidden passwords forbid downloads, read-only forbids changes.
func (o *op) lookupAttachment(cipherID, attachmentID string, modify bool) (*Cipher, Attachment, error) {
	o.s.mu.RLock()
	defer o.s.mu.RUnlock()
	if !o.currentLocked() {
		return nil, Attachment{}, ErrLocked
	}
	c, ok := o.s.ciphers[cipherID]
	if !ok {
		return nil, Attachment{}, ErrCipherNotFound
	}
	if modify && o.s.effectiveReadOnlyLocked(c) {
		return nil, Attachment{}, ErrReadOnlyCipher
	}
	if !modify && o.s.effectiveHidePasswordLocked(c) {
		return nil, Attachment{}, ErrHiddenByOrganization
	}
	full, err := o.s.decryptStoredCipherLocked(c)
	if err != nil {
		return nil, Attachment{}, err
	}
	for _, a := range full.Attachments {
		if a.ID == attachmentID {
			return full, a, nil
		}
	}
	return nil, Attachment{}, ErrAttachmentNotFound
}

// cipherKey returns a copy of the key that encrypts the fields of c.
func (o *op) cipherKey(c *Cipher) (*crypto.SymmetricKey, error) {
	key, err := o.itemKey(c.OrganizationID)
	if err != nil {
		return nil, err
	}
	if c.Key == nil || *c.Key == "" {
		return key, nil
	}
	defer key.Zero()
	raw, err := decryptBytesFromString(*c.Key, key)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	return crypto.SymmetricKeyFromBytes(raw)
}

func attachmentKey(encKey *string, cipherKey *crypto.SymmetricKey) (*crypto.SymmetricKey, error) {
	if encKey == nil || *encKey == "" {
		raw := cipherKey.Bytes()
		defer crypto.ZeroBytes(raw[:])
		return crypto.SymmetricKeyFromBytes(raw[:])
	}
	raw, err := decryptBytesFromString(*encKey, cipherKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	return crypto.SymmetricKeyFromBytes(raw)
}

// refreshCipher reloads the cipher from the server, falling back to fallback,
// and stores it in memory and in the encrypted snapshot.
func (o *op) refreshCipher(prev *Cipher, fallback *api.EncryptedCipher) (*Cipher, error) {
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.GetCipher(ctx, tok, prev.ID)
	})
	if err != nil {
		if fallback == nil {
			return nil, err
		}
		enc = fallback
	}
	key, err := o.itemKey(enc.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	decrypted, err := decryptCipher(enc, key)
	if err != nil {
		return nil, err
	}
	if len(decrypted.CollectionIDs) == 0 {
		decrypted.CollectionIDs = append([]string(nil), prev.CollectionIDs...)
	}

	return o.commitCipher(decrypted, enc, mergeLatest)
}
