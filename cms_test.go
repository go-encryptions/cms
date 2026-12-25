package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"sync"
	"testing"
	"time"
)

type party struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func certFor(t testing.TB, pub, priv any, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func template(serial int64, usage x509.KeyUsage, ski []byte) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "recipient"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     usage,
		SubjectKeyId: ski,
	}
}

var parties = sync.OnceValue(func() [2]*rsa.PrivateKey {
	var k [2]*rsa.PrivateKey
	for i := range k {
		k[i], _ = rsa.GenerateKey(rand.Reader, 2048)
	}
	return k
})

func newParty(t testing.TB, i int) party {
	t.Helper()
	k := parties()[i]
	return party{certFor(t, &k.PublicKey, k, template(int64(1000+i), x509.KeyUsageKeyEncipherment, []byte{byte(i), 2, 3, 4})), k}
}

func TestRoundTrip(t *testing.T) {
	a, b := newParty(t, 0), newParty(t, 1)
	certs := []*x509.Certificate{a.cert, b.cert}
	for _, o := range []*Options{
		nil,
		{Cipher: AES128CBC},
		{Cipher: AES192CBC, SubjectKeyID: true},
		{KeyTransport: OAEP},
		{KeyTransport: OAEP, OAEPHash: crypto.SHA256},
		{KeyTransport: OAEP, OAEPHash: crypto.SHA384, SubjectKeyID: true},
		{KeyTransport: OAEP, OAEPHash: crypto.SHA512},
	} {
		for _, n := range []int{0, 1, 15, 16, 20, 24, 4096} {
			content := bytes.Repeat([]byte{7}, n)
			der, err := Encrypt(content, certs, o)
			if err != nil {
				t.Fatalf("%+v: %v", o, err)
			}
			e, err := Parse(der)
			if err != nil {
				t.Fatalf("%+v: %v", o, err)
			}
			if ct, err := e.ContentType(); err != nil || !ct.Equal(oidData) {
				t.Fatal(ct, err)
			}
			want := AES256CBC
			if o != nil {
				want = o.Cipher
			}
			if c, err := e.Cipher(); err != nil || c != want {
				t.Fatal(c, err)
			}
			for _, p := range []party{a, b} {
				got, err := Decrypt(der, p.cert, p.key, nil)
				if err != nil || !bytes.Equal(got, content) {
					t.Fatalf("%+v, %d bytes: %v", o, n, err)
				}
			}
		}
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestEncryptRefusals(t *testing.T) {
	a := newParty(t, 0)
	k := a.key
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := certFor(t, &ec.PublicKey, ec, template(1, 0, nil))
	signOnly := certFor(t, &k.PublicKey, k, template(2, x509.KeyUsageDigitalSignature, nil))
	noUsage := certFor(t, &k.PublicKey, k, template(3, 0, nil))
	noUsage.SubjectKeyId = nil
	one := []*x509.Certificate{a.cert}
	big9 := make([]byte, MaxSize+1)

	for name, tc := range map[string]struct {
		content []byte
		certs   []*x509.Certificate
		o       Options
		want    error
	}{
		"3des":             {nil, one, Options{Cipher: TripleDESCBC}, ErrOptions},
		"rc4":              {nil, one, Options{Cipher: RC4}, ErrOptions},
		"no recipient":     {nil, nil, Options{}, ErrOptions},
		"too many":         {nil, make([]*x509.Certificate, MaxRecipients+1), Options{}, ErrOptions},
		"too large":        {big9, one, Options{}, ErrOptions},
		"output too large": {big9[:MaxSize], one, Options{}, ErrOptions},
		"transport":        {nil, one, Options{KeyTransport: 9}, ErrOptions},
		"hash sans oaep":   {nil, one, Options{OAEPHash: crypto.SHA256}, ErrOptions},
		"hash":             {nil, one, Options{KeyTransport: OAEP, OAEPHash: crypto.MD5}, ErrOptions},
		"nil cert":         {nil, []*x509.Certificate{nil}, Options{}, ErrOptions},
		"ec":               {nil, []*x509.Certificate{ecCert}, Options{}, ErrUnsupported},
		"key usage":        {nil, []*x509.Certificate{signOnly}, Options{}, ErrOptions},
		"no ski":           {nil, []*x509.Certificate{noUsage}, Options{SubjectKeyID: true}, ErrOptions},
	} {
		if _, err := Encrypt(tc.content, tc.certs, &tc.o); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Encrypt(nil, []*x509.Certificate{signOnly}, &Options{IgnoreKeyUsage: true}); err != nil {
		t.Error(err)
	}
	// A key the padding cannot fit in.
	small := &x509.Certificate{RawIssuer: a.cert.RawIssuer, SerialNumber: big.NewInt(1),
		PublicKey: &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), 1023, 1), E: 65537}}
	if _, err := Encrypt(nil, []*x509.Certificate{small}, &Options{KeyTransport: OAEP, OAEPHash: crypto.SHA512}); !errors.Is(err, ErrOptions) {
		t.Error(err)
	}

	defer func(r io.Reader) { randReader = r }(randReader)
	randReader = failReader{}
	if _, err := Encrypt(nil, one, nil); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Error(err)
	}
}

// message is an EnvelopedData built field by field.
type message struct {
	version    []byte
	originator []byte
	recipients [][]byte
	ctype      []byte
	cipher     []byte // contentEncryptionAlgorithm
	content    []byte // the whole encryptedContent element
	attrs      []byte
}

func (m message) bytes() []byte {
	return wrap(der(tagSequence, m.version, m.originator, der(tagSet, m.recipients...),
		der(tagSequence, m.ctype, m.cipher, m.content), m.attrs))
}

func wrap(ed []byte) []byte {
	return der(tagSequence, oidDER(oidEnvelopedData), der(tagContext0C, ed))
}

var v0 = []byte{tagInteger, 1, 0}

// ktri is a KeyTransRecipientInfo for cert.
func ktri(cert *x509.Certificate, alg, key []byte) []byte {
	serial, _ := asn1.Marshal(cert.SerialNumber)
	return der(tagSequence, v0, der(tagSequence, cert.RawIssuer, serial), alg, der(tagOctetString, key))
}

func rsaAlg() []byte { return algID(oidRSAEncryption, derNull) }

func v15(t testing.TB, p party, cek []byte) []byte {
	t.Helper()
	ek, err := rsa.EncryptPKCS1v15(rand.Reader, &p.key.PublicKey, cek)
	if err != nil {
		t.Fatal(err)
	}
	return ek
}

// base is a well-formed AES-128 message for p, its content one block of
// ciphertext that need not decrypt to anything.
func base(t testing.TB, p party) message {
	return message{
		version:    v0,
		recipients: [][]byte{ktri(p.cert, rsaAlg(), v15(t, p, make([]byte, 16)))},
		ctype:      oidDER(oidData),
		cipher:     algID(oidAES128CBC, der(tagOctetString, make([]byte, 16))),
		content:    der(tagContext0, make([]byte, 16)),
	}
}

func TestParseRefusals(t *testing.T) {
	p := newParty(t, 0)
	b := base(t, p)
	good := b.bytes()
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	with := func(f func(*message)) []byte {
		m := b
		f(&m)
		return m.bytes()
	}
	recip := func(parts ...[]byte) []byte {
		return with(func(m *message) { m.recipients = [][]byte{der(tagSequence, parts...)} })
	}
	ias := der(tagSequence, p.cert.RawIssuer, []byte{tagInteger, 1, 1})
	key := der(tagOctetString, []byte{1})

	for name, tc := range map[string]struct {
		in   []byte
		want error
	}{
		"empty":              {nil, ErrSyntax},
		"too large":          {make([]byte, MaxSize+1), ErrSyntax},
		"one byte":           {[]byte{0x30}, ErrSyntax},
		"high tag":           {[]byte{0x30, 2, 0x1f, 0}, ErrSyntax},
		"indefinite":         {[]byte{0x30, 0x80, 0, 0}, ErrUnsupported},
		"five length octets": {[]byte{0x30, 0x85, 1, 0, 0, 0, 0}, ErrSyntax},
		"length cut":         {[]byte{0x30, 0x82, 1}, ErrSyntax},
		"leading zero":       {[]byte{0x30, 0x82, 0, 0x80}, ErrSyntax},
		"long form of short": {[]byte{0x30, 0x81, 1, 0}, ErrSyntax},
		"past the end":       {[]byte{0x30, 3, 0}, ErrSyntax},
		"4 GiB":              {[]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, ErrSyntax},
		"trailing":           {append(bytes.Clone(good), 0), ErrSyntax},
		"not a sequence":     {[]byte{0x04, 0}, ErrSyntax},
		"signed data":        {der(tagSequence, oidDER(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})), ErrUnsupported},
		"no content":         {der(tagSequence, oidDER(oidEnvelopedData)), ErrSyntax},
		"two contents": {der(tagSequence, oidDER(oidEnvelopedData),
			der(tagContext0C, der(tagSequence), der(tagSequence))), ErrSyntax},
		"version 1":    {with(func(m *message) { m.version = []byte{tagInteger, 1, 1} }), ErrUnsupported},
		"bad version":  {with(func(m *message) { m.version = []byte{tagInteger, 1, 0x80} }), ErrSyntax},
		"long version": {with(func(m *message) { m.version = []byte{tagInteger, 2, 0, 0} }), ErrSyntax},
		"no recipient": {with(func(m *message) { m.recipients = nil }), ErrSyntax},
		"too many": {with(func(m *message) {
			for range MaxRecipients + 1 {
				m.recipients = append(m.recipients, der(tagContext1C))
			}
		}), ErrSyntax},
		"broken in set":      {with(func(m *message) { m.recipients = [][]byte{{0xa1, 9}} }), ErrSyntax},
		"high tag in set":    {with(func(m *message) { m.recipients = [][]byte{{0x1f, 0}} }), ErrSyntax},
		"ktri empty":         {recip(), ErrSyntax},
		"no rid":             {recip(v0, []byte{0x02, 0}), ErrSyntax},
		"short rid":          {recip(v0, der(tagSequence, p.cert.RawIssuer), rsaAlg(), key), ErrSyntax},
		"no algorithm":       {recip(v0, ias, key), ErrSyntax},
		"two params":         {recip(v0, ias, der(tagSequence, oidDER(oidRSAEncryption), derNull, derNull), key), ErrSyntax},
		"broken params":      {recip(v0, ias, der(tagSequence, oidDER(oidRSAEncryption), []byte{5}), key), ErrSyntax},
		"no key":             {recip(v0, ias, rsaAlg()), ErrSyntax},
		"no ctype":           {with(func(m *message) { m.ctype = nil }), ErrSyntax},
		"no encrypted":       {with(func(m *message) { m.content = nil }), ErrSyntax},
		"ber content":        {with(func(m *message) { m.content = der(tagContext0C) }), ErrUnsupported},
		"after content":      {with(func(m *message) { m.content = append(bytes.Clone(b.content), derNull...) }), ErrSyntax},
		"after unprotected":  {with(func(m *message) { m.attrs = derNull }), ErrSyntax},
		"ed trailing inside": {wrap(der(tagSequence, v0)), ErrSyntax},
	} {
		if _, err := Parse(tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// TestPassedOver: what RFC 5652 lets a reader ignore is ignored.
func TestPassedOver(t *testing.T) {
	p := newParty(t, 0)
	m := base(t, p)
	m.version = []byte{tagInteger, 1, 2}
	m.originator = der(tagContext0C)
	m.attrs = der(tagContext1C)
	serial, _ := asn1.Marshal(p.cert.SerialNumber)
	future := der(tagSequence, []byte{tagInteger, 1, 2}, der(tagSequence, p.cert.RawIssuer, serial), rsaAlg(), der(tagOctetString))
	futureKID := der(tagSequence, v0, der(tagContext0, p.cert.SubjectKeyId), rsaAlg(), der(tagOctetString))
	m.recipients = append([][]byte{der(tagContext1C), future, futureKID}, m.recipients...)
	e, err := Parse(m.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(e.recipients) != 1 {
		t.Fatalf("%d recipients", len(e.recipients))
	}
}

func TestContentTypeAndCipherName(t *testing.T) {
	m := base(t, newParty(t, 0))
	m.ctype = []byte{tagOID, 0}
	e, err := Parse(m.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ContentType(); !errors.Is(err, ErrSyntax) {
		t.Error(err)
	}
	for c, want := range map[Cipher]string{AES256CBC: "AES-256-CBC", RC4: "RC4", -1: "unknown cipher", 99: "unknown cipher"} {
		if c.String() != want {
			t.Errorf("%d: %s", int(c), c)
		}
	}
}

type decrypter struct {
	out []byte
	err error
}

func (decrypter) Public() crypto.PublicKey { return nil }
func (d decrypter) Decrypt(io.Reader, []byte, crypto.DecrypterOpts) ([]byte, error) {
	return d.out, d.err
}

func TestDecryptRefusals(t *testing.T) {
	p, other := newParty(t, 0), newParty(t, 1)
	b := base(t, p)
	legacy := &DecryptOptions{Legacy: true}
	run := func(name string, m message, key crypto.Decrypter, o *DecryptOptions, want error) {
		t.Helper()
		if _, err := Decrypt(m.bytes(), p.cert, key, o); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	with := func(f func(*message)) message {
		m := b
		f(&m)
		return m
	}
	cipherIs := func(oid asn1.ObjectIdentifier, params []byte) message {
		return with(func(m *message) { m.cipher = algID(oid, params) })
	}
	iv8 := der(tagOctetString, make([]byte, 8))

	if _, err := Decrypt(nil, p.cert, p.key, nil); !errors.Is(err, ErrSyntax) {
		t.Error(err)
	}
	for _, c := range []struct {
		cert *x509.Certificate
		key  crypto.Decrypter
	}{{nil, p.key}, {&x509.Certificate{}, p.key}, {p.cert, nil}} {
		if _, err := Decrypt(b.bytes(), c.cert, c.key, nil); !errors.Is(err, ErrOptions) {
			t.Error(err)
		}
	}
	if _, err := Decrypt(b.bytes(), other.cert, other.key, nil); !errors.Is(err, ErrNotRecipient) {
		t.Error(err)
	}
	run("cipher", cipherIs(oidData, nil), p.key, nil, ErrUnsupported)
	run("3des off", cipherIs(oidDESEDE3CBC, iv8), p.key, nil, ErrUnsupported)
	run("rc4 off", cipherIs(oidRC4, nil), p.key, nil, ErrUnsupported)
	run("no iv", cipherIs(oidAES128CBC, nil), p.key, nil, ErrSyntax)
	run("aes iv of 8", cipherIs(oidAES128CBC, iv8), p.key, nil, ErrSyntax)
	run("empty content", with(func(m *message) { m.content = der(tagContext0) }), p.key, nil, ErrDecrypt)
	run("odd content", with(func(m *message) { m.content = der(tagContext0, []byte{1}) }), p.key, nil, ErrDecrypt)
	run("rc4 length 4", cipherIs(oidRC4, nil), p.key, &DecryptOptions{Legacy: true, RC4KeyLen: 4}, ErrOptions)
	run("rc4 length 33", cipherIs(oidRC4, nil), p.key, &DecryptOptions{Legacy: true, RC4KeyLen: 33}, ErrOptions)
	run("key refuses", b, decrypter{err: io.EOF}, nil, ErrDecrypt)
	// RC4 has no padding to fail on: only the error itself can refuse this.
	run("key refuses with bytes", cipherIs(oidRC4, nil), decrypter{out: make([]byte, 16), err: io.EOF}, legacy, ErrDecrypt)
	run("short cek", b, decrypter{out: make([]byte, 15)}, nil, ErrDecrypt)
	run("rc4 short cek", cipherIs(oidRC4, nil), decrypter{out: make([]byte, 4)}, legacy, ErrDecrypt)
	run("rc4 long cek", cipherIs(oidRC4, nil), decrypter{out: make([]byte, 33)}, legacy, ErrDecrypt)
	run("transport", with(func(m *message) {
		m.recipients = [][]byte{ktri(p.cert, algID(oidData, nil), []byte{1})}
	}), p.key, nil, ErrUnsupported)
	run("oaep without params", with(func(m *message) {
		m.recipients = [][]byte{ktri(p.cert, algID(oidRSAESOAEP, nil), []byte{1})}
	}), p.key, nil, ErrSyntax)
}

// recorder keeps the options Decrypt hands to the private key.
type recorder struct {
	decrypter
	opts *crypto.DecrypterOpts
}

func (r recorder) Decrypt(_ io.Reader, _ []byte, o crypto.DecrypterOpts) ([]byte, error) {
	*r.opts = o
	return r.out, r.err
}

// TestImplicitRejection: a damaged PKCS#1 v1.5 key is not told apart from a
// damaged content.
func TestImplicitRejection(t *testing.T) {
	p := newParty(t, 0)
	m := base(t, p)

	// The private key is asked for a key of the content cipher's length.
	for _, c := range []struct {
		cipher []byte
		o      *DecryptOptions
		want   int
	}{
		{m.cipher, nil, 16},
		{algID(oidRC4, nil), &DecryptOptions{Legacy: true}, 16},
		{algID(oidRC4, nil), &DecryptOptions{Legacy: true, RC4KeyLen: 5}, 5},
	} {
		m := m
		m.cipher = c.cipher
		var got crypto.DecrypterOpts
		Decrypt(m.bytes(), p.cert, recorder{decrypter{err: io.EOF}, &got}, c.o)
		if o, ok := got.(*rsa.PKCS1v15DecryptOptions); !ok || o.SessionKeyLen != c.want {
			t.Errorf("options %#v, want SessionKeyLen %d", got, c.want)
		}
	}

	// With a real key, damage gives no error of its own. RC4 has no padding,
	// so any error here would be the key transport's.
	bad := v15(t, p, make([]byte, 16))
	bad[len(bad)-1] ^= 1
	m.recipients = [][]byte{ktri(p.cert, rsaAlg(), bad)}
	m.cipher = algID(oidRC4, nil)
	if _, err := Decrypt(m.bytes(), p.cert, p.key, &DecryptOptions{Legacy: true}); err != nil {
		t.Error(err)
	}
}

// TestShortRC4Key: a 40-bit RC4 key is read when its length is given.
func TestShortRC4Key(t *testing.T) {
	p := newParty(t, 0)
	key, want := []byte{1, 2, 3, 4, 5}, []byte("forty bits")
	s, err := rc4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := make([]byte, len(want))
	s.XORKeyStream(sealed, want)
	m := base(t, p)
	m.recipients = [][]byte{ktri(p.cert, rsaAlg(), v15(t, p, key))}
	m.cipher = algID(oidRC4, nil)
	m.content = der(tagContext0, sealed)
	got, err := Decrypt(m.bytes(), p.cert, p.key, &DecryptOptions{Legacy: true, RC4KeyLen: len(key)})
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("%q, %v", got, err)
	}
}

// TestParseRefusesWellFormedExcess: each input is valid but for the one thing
// named, so only the check for that thing can refuse it.
func TestParseRefusesWellFormedExcess(t *testing.T) {
	m := base(t, newParty(t, 0))
	ed := der(tagSequence, m.version, der(tagSet, m.recipients...),
		der(tagSequence, m.ctype, m.cipher, m.content))
	if _, err := Parse(wrap(ed)); err != nil {
		t.Fatal(err)
	}
	big := m
	big.content = der(tagContext0, make([]byte, MaxSize))
	for name, in := range map[string][]byte{
		"over MaxSize": big.bytes(),
		"element after the content of ContentInfo": der(tagSequence,
			oidDER(oidEnvelopedData), der(tagContext0C, ed), derNull),
		"element after EnvelopedData": der(tagSequence,
			oidDER(oidEnvelopedData), der(tagContext0C, ed, derNull)),
	} {
		if _, err := Parse(in); !errors.Is(err, ErrSyntax) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestReader: what the reader refuses on its own, before any field is read.
func TestReader(t *testing.T) {
	long := append([]byte{tagOctetString, 0x82, 0, 0x80}, make([]byte, 0x80)...)
	for name, in := range map[string][]byte{
		"leading zero in the length":  long,
		"long form of a short length": {tagOctetString, 0x81, 1, 0},
	} {
		r := &reader{rest: in}
		if e := r.next(); r.err == nil || e.full != nil {
			t.Errorf("%s: read", name)
		}
	}
	// After an error nothing more is read.
	r := &reader{rest: derNull, err: ErrSyntax}
	if e := r.read(tagNull); e.full != nil {
		t.Error("read after an error")
	}
}

// TestContentTooLarge: refused before any work, so the random source, which
// fails here, is never reached.
func TestContentTooLarge(t *testing.T) {
	p := newParty(t, 0)
	defer func(r io.Reader) { randReader = r }(randReader)
	randReader = failReader{}
	if _, err := Encrypt(make([]byte, MaxSize+1), []*x509.Certificate{p.cert}, nil); !errors.Is(err, ErrOptions) {
		t.Error(err)
	}
}

func TestUnpad(t *testing.T) {
	for _, bad := range [][]byte{{1, 0}, {1, 9}, {3, 2}} {
		if _, err := unpad(bad, 8); err != ErrDecrypt {
			t.Errorf("%v: %v", bad, err)
		}
	}
	if b, err := unpad([]byte{9, 2, 2}, 8); err != nil || !bytes.Equal(b, []byte{9}) {
		t.Error(b, err)
	}
}

func TestOAEPParams(t *testing.T) {
	sha256ID := algID(oidSHA256, derNull)
	f0 := der(tagContext0C, sha256ID)
	f1 := der(tagContext1C, algID(oidMGF1, sha256ID))
	f2 := der(tagContext2C, algID(oidPSpecified, der(tagOctetString, []byte("L"))))
	parse := func(parts ...[]byte) (*rsa.OAEPOptions, error) {
		r := &reader{rest: der(tagSequence, parts...)}
		return parseOAEP(r.next())
	}
	o, err := parse(f0, f1, f2)
	if err != nil || o.Hash != crypto.SHA256 || o.MGFHash != crypto.SHA256 || string(o.Label) != "L" {
		t.Fatal(o, err)
	}
	for name, tc := range map[string]struct {
		part []byte
		want error
	}{
		"hash unknown":     {der(tagContext0C, algID(oidData, nil)), ErrUnsupported},
		"hash params":      {der(tagContext0C, algID(oidSHA256, v0)), ErrSyntax},
		"hash not an alg":  {der(tagContext0C, v0), ErrSyntax},
		"mgf other":        {der(tagContext1C, algID(oidData, sha256ID)), ErrUnsupported},
		"mgf hash unknown": {der(tagContext1C, algID(oidMGF1, algID(oidData, nil))), ErrUnsupported},
		"mgf trailing":     {der(tagContext1C, algID(oidMGF1, sha256ID), derNull), ErrSyntax},
		"label trailing":   {der(tagContext2C, algID(oidPSpecified, der(tagOctetString)), derNull), ErrSyntax},
		"label source":     {der(tagContext2C, algID(oidData, der(tagOctetString))), ErrUnsupported},
		"label type":       {der(tagContext2C, algID(oidPSpecified, derNull)), ErrUnsupported},
		"unknown field":    {derNull, ErrSyntax},
	} {
		if _, err := parse(tc.part); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
}

// TestOAEPLabel: a non-empty label is honoured.
func TestOAEPLabel(t *testing.T) {
	p := newParty(t, 0)
	content := []byte("0123456789abcdefghij")
	whole, err := Encrypt(content, []*x509.Certificate{p.cert}, &Options{Cipher: AES128CBC})
	if err != nil {
		t.Fatal(err)
	}
	e, err := Parse(whole)
	if err != nil {
		t.Fatal(err)
	}
	cek, err := e.recipients[0].unwrap(p.key, 16)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := rsa.EncryptOAEP(crypto.SHA1.New(), rand.Reader, &p.key.PublicKey, cek, []byte("L"))
	if err != nil {
		t.Fatal(err)
	}
	alg := algID(oidRSAESOAEP, der(tagSequence, der(tagContext2C, algID(oidPSpecified, der(tagOctetString, []byte("L"))))))
	m := message{
		version:    v0,
		recipients: [][]byte{ktri(p.cert, alg, ek)},
		ctype:      oidDER(oidData),
		cipher:     algID(oidAES128CBC, e.params.full),
		content:    der(tagContext0, e.ciphertext),
	}
	got, err := Decrypt(m.bytes(), p.cert, p.key, nil)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal(got, err)
	}
}
