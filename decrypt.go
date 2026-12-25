package cms

import (
	"bytes"
	"crypto"
	"crypto/cipher"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// Envelope is a parsed EnvelopedData. It refers to the bytes given to Parse,
// which must not change while it is in use.
type Envelope struct {
	contentType []byte // OID element
	cipherOID   []byte // OID element
	params      element
	ciphertext  []byte
	recipients  []recipient
}

// recipient is a KeyTransRecipientInfo.
type recipient struct {
	issuer, serial []byte // whole elements; nil when named by key identifier
	keyID          []byte
	algorithm      []byte // OID element
	params         element
	key            []byte
}

// Parse reads a DER ContentInfo holding an EnvelopedData. Recipients of other
// kinds than key transport are passed over, as are originatorInfo and
// unprotectedAttrs.
func Parse(data []byte) (*Envelope, error) {
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: %d bytes, more than %d", ErrSyntax, len(data), MaxSize)
	}
	top := &reader{rest: data}
	ci := top.sub(tagSequence)
	if err := top.done(); err != nil {
		return nil, err
	}
	contentType := ci.read(tagOID)
	if ci.err == nil && !bytes.Equal(contentType.full, oidDER(oidEnvelopedData)) {
		return nil, fmt.Errorf("%w: the content type is not enveloped-data", ErrUnsupported)
	}
	explicit := ci.sub(tagContext0C)
	if err := ci.done(); err != nil {
		return nil, err
	}
	ed := explicit.sub(tagSequence)
	if err := explicit.done(); err != nil {
		return nil, err
	}

	version := ed.version()
	if ed.peek() == tagContext0C { // originatorInfo
		ed.next()
	}
	set := ed.sub(tagSet)
	eci := ed.sub(tagSequence)
	if ed.peek() == tagContext1C { // unprotectedAttrs
		ed.next()
	}
	if err := ed.done(); err != nil {
		return nil, err
	}
	if version != 0 && version != 2 && version != 3 && version != 4 {
		return nil, fmt.Errorf("%w: EnvelopedData version %d", ErrUnsupported, version)
	}

	e := &Envelope{}
	count := 0
	for set.err == nil && len(set.rest) != 0 {
		if count++; count > MaxRecipients {
			return nil, fmt.Errorf("%w: more than %d recipients", ErrSyntax, MaxRecipients)
		}
		if set.peek() != tagSequence { // kari, kekri, pwri, ori
			set.next()
			continue
		}
		if r, ok := parseRecipient(set); ok {
			e.recipients = append(e.recipients, r)
		}
	}
	if err := set.done(); err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fmt.Errorf("%w: no recipient", ErrSyntax)
	}

	e.contentType = eci.read(tagOID).full
	oid, params := eci.algorithm()
	e.cipherOID, e.params = oid.full, params
	switch eci.peek() {
	case tagContext0:
		e.ciphertext = eci.next().body
	case tagContext0C:
		return nil, fmt.Errorf("%w: constructed (BER) encryptedContent", ErrUnsupported)
	default:
		eci.fail("no encryptedContent")
	}
	if err := eci.done(); err != nil {
		return nil, err
	}
	return e, nil
}

// parseRecipient reads one KeyTransRecipientInfo. It reports false for a
// version this package does not know (RFC 5652 §6.2) and on error, which
// stays in set.
func parseRecipient(set *reader) (recipient, bool) {
	var r recipient
	s := set.sub(tagSequence)
	version := s.version()
	known := true
	switch s.peek() {
	case tagSequence:
		ias := s.sub(tagSequence)
		r.issuer = ias.read(tagSequence).full
		r.serial = ias.read(tagInteger).full
		if err := ias.done(); err != nil {
			s.err = err
		}
		known = version == 0
	case tagContext0:
		r.keyID = s.next().body
		known = version == 2
	default:
		s.fail("no recipient identifier")
	}
	oid, params := s.algorithm()
	r.algorithm, r.params = oid.full, params
	r.key = s.read(tagOctetString).body
	if err := s.done(); err != nil {
		set.err, set.rest = err, nil
		return r, false
	}
	return r, known
}

// ContentType is the type of the encrypted content, id-data for a PDF.
func (e *Envelope) ContentType() (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(e.contentType, &oid); err != nil {
		return nil, fmt.Errorf("%w: content type: %v", ErrSyntax, err)
	}
	return oid, nil
}

// Cipher is the content-encryption algorithm, or ErrUnsupported.
func (e *Envelope) Cipher() (Cipher, error) {
	c, ok := cipherByOID(e.cipherOID)
	if !ok {
		return 0, fmt.Errorf("%w: content-encryption algorithm", ErrUnsupported)
	}
	return c, nil
}

// DecryptOptions relaxes what Decrypt accepts. The zero value reads AES only.
type DecryptOptions struct {
	// Legacy also decrypts DES-EDE3-CBC and RC4 content.
	Legacy bool
	// RC4KeyLen is the length in bytes of an RC4 key carried under
	// RSAES-PKCS1-v1_5, where it must be known beforehand: 16 when zero.
	// A message with another length yields garbage, not an error.
	RC4KeyLen int
}

// Decrypt is Parse followed by Envelope.Decrypt.
func Decrypt(data []byte, cert *x509.Certificate, key crypto.Decrypter, o *DecryptOptions) ([]byte, error) {
	e, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return e.Decrypt(cert, key, o)
}

// Decrypt returns the content, for the first recipient matching cert. key is
// cert's private key: an *rsa.PrivateKey, or a crypto.Decrypter that honours
// *rsa.PKCS1v15DecryptOptions.SessionKeyLen and *rsa.OAEPOptions.
func (e *Envelope) Decrypt(cert *x509.Certificate, key crypto.Decrypter, o *DecryptOptions) ([]byte, error) {
	if o == nil {
		o = &DecryptOptions{}
	}
	if cert == nil || cert.SerialNumber == nil || key == nil {
		return nil, fmt.Errorf("%w: a certificate and its private key are both required", ErrOptions)
	}
	r := e.find(cert)
	if r == nil {
		return nil, ErrNotRecipient
	}
	c, err := e.Cipher()
	if err != nil {
		return nil, err
	}
	info := ciphers[c]
	if info.legacy && !o.Legacy {
		return nil, fmt.Errorf("%w: %v content needs DecryptOptions.Legacy", ErrUnsupported, c)
	}

	// Everything that can be refused without the private key is refused
	// first, so the key is not used on a message that cannot be read.
	keyLen := info.keyLen
	var iv []byte
	if info.block != nil {
		blockSize := 16
		if c == TripleDESCBC {
			blockSize = 8
		}
		if e.params.tag != tagOctetString || len(e.params.body) != blockSize {
			return nil, fmt.Errorf("%w: %v needs a %d-byte IV", ErrSyntax, c, blockSize)
		}
		iv = e.params.body
		if len(e.ciphertext) == 0 || len(e.ciphertext)%blockSize != 0 {
			return nil, ErrDecrypt
		}
	} else {
		keyLen = o.RC4KeyLen
		if keyLen == 0 {
			keyLen = 16
		}
		if keyLen < 5 || keyLen > 32 { // ISO 32000-1: up to 256 bits
			return nil, fmt.Errorf("%w: RC4 key of %d bytes", ErrOptions, keyLen)
		}
	}

	cek, err := r.unwrap(key, keyLen)
	if err != nil {
		return nil, err
	}
	if info.block == nil {
		// Under OAEP the key brings its own length.
		if len(cek) < 5 || len(cek) > 32 {
			return nil, ErrDecrypt
		}
		s, _ := rc4.NewCipher(cek) // the length was just checked
		out := make([]byte, len(e.ciphertext))
		s.XORKeyStream(out, e.ciphertext)
		return out, nil
	}
	if len(cek) != keyLen {
		return nil, ErrDecrypt
	}
	block, _ := info.block(cek) // the key has the cipher's length
	out := make([]byte, len(e.ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, e.ciphertext)
	return unpad(out, block.BlockSize())
}

func (e *Envelope) find(cert *x509.Certificate) *recipient {
	serial, _ := asn1.Marshal(cert.SerialNumber) // a *big.Int always marshals
	for i := range e.recipients {
		r := &e.recipients[i]
		if r.issuer == nil {
			if len(cert.SubjectKeyId) != 0 && bytes.Equal(r.keyID, cert.SubjectKeyId) {
				return r
			}
		} else if bytes.Equal(r.issuer, cert.RawIssuer) && bytes.Equal(r.serial, serial) {
			return r
		}
	}
	return nil
}

// unwrap decrypts the content-encryption key.
func (r *recipient) unwrap(key crypto.Decrypter, keyLen int) ([]byte, error) {
	var opts crypto.DecrypterOpts
	switch {
	case bytes.Equal(r.algorithm, oidDER(oidRSAEncryption)):
		// SessionKeyLen makes a bad padding yield a random key of this
		// length instead of an error. That keeps the two kinds of damage
		// in one error, but does not make Decrypt safe to expose: the key
		// is drawn afresh on each call, so replaying a message can still
		// tell a damaged padding from a good one (RFC 8017 §7.2 warns of
		// Bleichenbacher's attack).
		opts = &rsa.PKCS1v15DecryptOptions{SessionKeyLen: keyLen}
	case bytes.Equal(r.algorithm, oidDER(oidRSAESOAEP)):
		o, err := parseOAEP(r.params)
		if err != nil {
			return nil, err
		}
		opts = o
	default:
		return nil, fmt.Errorf("%w: key-encryption algorithm", ErrUnsupported)
	}
	cek, err := key.Decrypt(randReader, r.key, opts)
	if err != nil {
		return nil, ErrDecrypt
	}
	return cek, nil
}

// parseOAEP reads RSAES-OAEP-params (RFC 4055 §4.1).
func parseOAEP(params element) (*rsa.OAEPOptions, error) {
	o := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	if params.tag != tagSequence {
		return nil, fmt.Errorf("%w: RSAES-OAEP without parameters", ErrSyntax)
	}
	s := &reader{rest: params.body}
	var err error
	if s.peek() == tagContext0C {
		f := s.sub(tagContext0C)
		if o.Hash, err = hashAlgorithm(f); err != nil {
			return nil, err
		}
	}
	if s.peek() == tagContext1C {
		f := s.sub(tagContext1C)
		mgf := f.sub(tagSequence)
		oid := mgf.read(tagOID)
		if mgf.err == nil && !bytes.Equal(oid.full, oidDER(oidMGF1)) {
			return nil, fmt.Errorf("%w: mask generation function", ErrUnsupported)
		}
		if o.MGFHash, err = hashAlgorithm(mgf); err != nil {
			return nil, err
		}
		if err := f.done(); err != nil {
			return nil, err
		}
	}
	if s.peek() == tagContext2C {
		f := s.sub(tagContext2C)
		oid, label := f.algorithm()
		if err := f.done(); err != nil {
			return nil, err
		}
		if !bytes.Equal(oid.full, oidDER(oidPSpecified)) || label.tag != tagOctetString {
			return nil, fmt.Errorf("%w: OAEP label source", ErrUnsupported)
		}
		o.Label = label.body
	}
	if err := s.done(); err != nil {
		return nil, err
	}
	return o, nil
}

// hashAlgorithm reads the one AlgorithmIdentifier left in f, naming a hash.
func hashAlgorithm(f *reader) (crypto.Hash, error) {
	oid, params := f.algorithm()
	if err := f.done(); err != nil {
		return 0, err
	}
	if params.full != nil && !bytes.Equal(params.full, derNull) {
		return 0, fmt.Errorf("%w: hash parameters", ErrSyntax)
	}
	for _, row := range oaepHashes {
		if bytes.Equal(oid.full, oidDER(row.oid)) {
			return row.hash, nil
		}
	}
	return 0, fmt.Errorf("%w: OAEP hash", ErrUnsupported)
}

// unpad removes the padding of RFC 5652 §6.3 from b, whose length is a
// positive multiple of size.
func unpad(b []byte, size int) ([]byte, error) {
	n := int(b[len(b)-1])
	if n == 0 || n > size {
		return nil, ErrDecrypt
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, ErrDecrypt
		}
	}
	return b[:len(b)-n], nil
}
