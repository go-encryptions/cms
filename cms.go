// Package cms implements the CMS EnvelopedData content type of RFC 5652 §6
// with RSA key transport: what a PDF public-key security handler
// (ISO 32000-1 §7.6.4) stores in its Recipients array.
//
// Encrypt writes it, Parse and Decrypt read it. Content encryption is AES in
// CBC mode (RFC 3565); 3DES and RC4 are decrypted on request only. The content
// encryption key travels under RSAES-PKCS1-v1_5 (RFC 3370 §4.2.1) or
// RSAES-OAEP (RFC 3560).
//
// EnvelopedData is NOT authenticated: nothing detects a modified ciphertext.
// Do not answer a remote party differently according to why, or whether,
// decryption failed.
//
// SignedData is not here: see github.com/go-authn/cms.
package cms

import "errors"

// Errors. Every error returned by this package wraps one of them.
var (
	// ErrSyntax: the input is not a DER EnvelopedData.
	ErrSyntax = errors.New("cms: malformed EnvelopedData")
	// ErrUnsupported: well formed, but an algorithm or encoding this
	// package does not implement.
	ErrUnsupported = errors.New("cms: unsupported")
	// ErrNotRecipient: no recipient matches the certificate.
	ErrNotRecipient = errors.New("cms: the certificate is not a recipient")
	// ErrDecrypt: the key or the content could not be decrypted. It says no
	// more on purpose.
	ErrDecrypt = errors.New("cms: decryption failed")
	// ErrOptions: the request is not one this package will carry out.
	ErrOptions = errors.New("cms: invalid options")
)

// Limits, applied both when reading and when writing.
const (
	// MaxSize is the largest EnvelopedData, in bytes.
	MaxSize = 64 << 20
	// MaxRecipients is the largest number of RecipientInfo.
	MaxRecipients = 4096
)
