package cms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	_ "crypto/sha1" // OAEP's default hash (RFC 8017 A.2.1)
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/asn1"
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3} // RFC 5652 §6.1

	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1} // RFC 3370 §4.2.1
	oidRSAESOAEP     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7} // RFC 3560 §3
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}

	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	// RFC 3565 §4.1.
	oidAES128CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	// RFC 3370 §5.1, and RSADSI's rc4. Decryption only.
	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidRC4        = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 4}
)

var oaepHashes = []struct {
	hash crypto.Hash
	oid  asn1.ObjectIdentifier
}{
	{crypto.SHA1, oidSHA1},
	{crypto.SHA256, oidSHA256},
	{crypto.SHA384, oidSHA384},
	{crypto.SHA512, oidSHA512},
}

// Cipher is a content-encryption algorithm.
type Cipher int

// The content ciphers. The zero value is AES256CBC. TripleDESCBC and RC4 are
// read, never written.
const (
	AES256CBC Cipher = iota
	AES128CBC
	AES192CBC
	TripleDESCBC
	RC4
)

type cipherInfo struct {
	name   string
	oid    asn1.ObjectIdentifier
	keyLen int // 0: variable (RC4)
	block  func([]byte) (cipher.Block, error)
	legacy bool
}

var ciphers = [...]cipherInfo{
	AES256CBC:    {"AES-256-CBC", oidAES256CBC, 32, aes.NewCipher, false},
	AES128CBC:    {"AES-128-CBC", oidAES128CBC, 16, aes.NewCipher, false},
	AES192CBC:    {"AES-192-CBC", oidAES192CBC, 24, aes.NewCipher, false},
	TripleDESCBC: {"DES-EDE3-CBC", oidDESEDE3CBC, 24, des.NewTripleDESCipher, true},
	RC4:          {"RC4", oidRC4, 0, nil, true},
}

// String names the cipher.
func (c Cipher) String() string {
	if c < 0 || int(c) >= len(ciphers) {
		return "unknown cipher"
	}
	return ciphers[c].name
}

func cipherByOID(oid []byte) (Cipher, bool) {
	for i, c := range ciphers {
		if bytes.Equal(oidDER(c.oid), oid) {
			return Cipher(i), true
		}
	}
	return 0, false
}
