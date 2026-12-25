package cms

import (
	"bytes"
	"crypto"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"slices"
)

// KeyTransport is how the content-encryption key is sent to a recipient.
type KeyTransport int

const (
	// PKCS1v15 is RSAES-PKCS1-v1_5, the zero value: what RFC 3370 requires
	// of CMS and what readers of older formats expect.
	PKCS1v15 KeyTransport = iota
	// OAEP is RSAES-OAEP (RFC 3560).
	OAEP
)

// Options says what Encrypt emits. The zero value is AES-256-CBC under
// RSAES-PKCS1-v1_5, recipients named by issuer and serial number.
type Options struct {
	// Cipher is AES256CBC, AES128CBC or AES192CBC.
	Cipher Cipher
	// KeyTransport is PKCS1v15 or OAEP.
	KeyTransport KeyTransport
	// OAEPHash is the hash of OAEP and of its MGF1: crypto.SHA1 (the
	// default, as in RFC 8017), SHA256, SHA384 or SHA512.
	OAEPHash crypto.Hash
	// SubjectKeyID names the recipients by their subjectKeyIdentifier
	// instead of issuer and serial number.
	SubjectKeyID bool
	// IgnoreKeyUsage accepts a certificate whose keyUsage lacks
	// keyEncipherment, which RFC 5652 §6.2.1 forbids.
	IgnoreKeyUsage bool
}

// randReader is where keys, IVs and padding come from; tests replace it.
var randReader io.Reader = rand.Reader

// Encrypt returns a DER ContentInfo holding an EnvelopedData of content,
// readable by the holder of the private key of any of the recipients. A nil
// o is the zero Options.
func Encrypt(content []byte, recipients []*x509.Certificate, o *Options) ([]byte, error) {
	if o == nil {
		o = &Options{}
	}
	if o.Cipher != AES256CBC && o.Cipher != AES128CBC && o.Cipher != AES192CBC {
		return nil, fmt.Errorf("%w: content is encrypted with AES only, not %v", ErrOptions, o.Cipher)
	}
	if len(recipients) == 0 || len(recipients) > MaxRecipients {
		return nil, fmt.Errorf("%w: %d recipients (1 to %d)", ErrOptions, len(recipients), MaxRecipients)
	}
	if len(content) > MaxSize {
		return nil, fmt.Errorf("%w: content of %d bytes", ErrOptions, len(content))
	}
	keAlg, oaep, err := o.keyAlgorithm()
	if err != nil {
		return nil, err
	}

	info := ciphers[o.Cipher]
	secret := make([]byte, info.keyLen+16)
	if _, err := io.ReadFull(randReader, secret); err != nil {
		return nil, fmt.Errorf("cms: random source: %w", err)
	}
	cek, iv := secret[:info.keyLen], secret[info.keyLen:]

	version := byte(0) // RFC 5652 §6.1
	infos := make([][]byte, len(recipients))
	total := 0
	for i, cert := range recipients {
		ri, err := o.recipientInfo(cert, cek, keAlg, oaep)
		if err != nil {
			return nil, fmt.Errorf("recipient %d: %w", i, err)
		}
		infos[i] = ri
		total += len(ri)
	}
	if o.SubjectKeyID {
		version = 2
	}
	slices.SortFunc(infos, bytes.Compare) // DER SET OF

	block, _ := info.block(cek) // the key has the cipher's length
	pad := block.BlockSize() - len(content)%block.BlockSize()
	n := len(content) + pad // of the ciphertext

	// Everything before the ciphertext, built from the inside out: each
	// element counts the n bytes still to come.
	head := derOpen(tagContext0, n)
	head = derOpen(tagSequence, n, oidDER(oidData), algID(info.oid, der(tagOctetString, iv)), head)
	head = derOpen(tagSequence, n, []byte{tagInteger, 1, version}, der(tagSet, infos...), head)
	head = derOpen(tagContext0C, n, head)
	head = derOpen(tagSequence, n, oidDER(oidEnvelopedData), head)

	out := make([]byte, len(head)+n)
	padded := out[copy(out, head):]
	// 128 is more than all the headers around the two large parts.
	if total+len(padded) > MaxSize-128 {
		return nil, fmt.Errorf("%w: the result would exceed %d bytes", ErrOptions, MaxSize)
	}
	for i := copy(padded, content); i < n; i++ {
		padded[i] = byte(pad) // RFC 5652 §6.3
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded, padded)
	return out, nil
}

// keyAlgorithm is the keyEncryptionAlgorithm, and the OAEP options when the
// transport is OAEP.
func (o *Options) keyAlgorithm() ([]byte, *rsa.OAEPOptions, error) {
	switch o.KeyTransport {
	case PKCS1v15:
		if o.OAEPHash != 0 {
			return nil, nil, fmt.Errorf("%w: OAEPHash without OAEP", ErrOptions)
		}
		return algID(oidRSAEncryption, derNull), nil, nil
	case OAEP:
		h := o.OAEPHash
		if h == 0 {
			h = crypto.SHA1
		}
		var oid asn1.ObjectIdentifier
		for _, row := range oaepHashes {
			if row.hash == h {
				oid = row.oid
			}
		}
		if oid == nil {
			return nil, nil, fmt.Errorf("%w: OAEP hash %v", ErrOptions, h)
		}
		var params []byte // RFC 4055 §4.1: SHA-1 defaults are omitted
		if h != crypto.SHA1 {
			hashID := algID(oid, nil)
			params = append(der(tagContext0C, hashID), der(tagContext1C, algID(oidMGF1, hashID))...)
		}
		return algID(oidRSAESOAEP, der(tagSequence, params)), &rsa.OAEPOptions{Hash: h, MGFHash: h}, nil
	}
	return nil, nil, fmt.Errorf("%w: key transport %d", ErrOptions, o.KeyTransport)
}

// recipientInfo is one KeyTransRecipientInfo (RFC 5652 §6.2.1).
func (o *Options) recipientInfo(cert *x509.Certificate, cek, keAlg []byte, oaep *rsa.OAEPOptions) ([]byte, error) {
	if cert == nil || len(cert.RawIssuer) == 0 || cert.SerialNumber == nil {
		return nil, fmt.Errorf("%w: not a parsed certificate", ErrOptions)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: a %T key; only RSA key transport is implemented", ErrUnsupported, cert.PublicKey)
	}
	if !o.IgnoreKeyUsage && cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		return nil, fmt.Errorf("%w: the certificate's keyUsage lacks keyEncipherment", ErrOptions)
	}

	var version byte
	var rid []byte
	if o.SubjectKeyID {
		if len(cert.SubjectKeyId) == 0 {
			return nil, fmt.Errorf("%w: the certificate has no subjectKeyIdentifier", ErrOptions)
		}
		version, rid = 2, der(tagContext0, cert.SubjectKeyId)
	} else {
		serial, _ := asn1.Marshal(cert.SerialNumber) // a *big.Int always marshals
		rid = der(tagSequence, cert.RawIssuer, serial)
	}

	var ek []byte
	var err error
	if oaep != nil {
		ek, err = rsa.EncryptOAEPWithOptions(randReader, pub, cek, oaep)
	} else {
		// Deprecated as a scheme, and still what RFC 3370 and existing
		// readers require.
		ek, err = rsa.EncryptPKCS1v15(randReader, pub, cek) //nolint:staticcheck
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOptions, err)
	}
	return der(tagSequence, []byte{tagInteger, 1, version}, rid, keAlg, der(tagOctetString, ek)), nil
}
