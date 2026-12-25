package cms

import (
	"crypto"
	"crypto/x509"
	"testing"
)

// FuzzParse feeds Parse, and Decrypt behind it, arbitrary bytes. The private
// key is replaced by one that answers with the input, so the content paths are
// reached without the cost of RSA.
func FuzzParse(f *testing.F) {
	p := newParty(f, 0)
	for _, o := range []*Options{nil, {SubjectKeyID: true}, {KeyTransport: OAEP, OAEPHash: crypto.SHA256}} {
		der, err := Encrypt([]byte("seed"), []*x509.Certificate{p.cert}, o)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := Parse(data)
		if err != nil {
			return
		}
		e.ContentType()
		for _, n := range []int{16, 24, 32} {
			e.Decrypt(p.cert, decrypter{out: make([]byte, n)}, &DecryptOptions{Legacy: true})
		}
		for i := range e.recipients {
			if e.recipients[i].params.full != nil {
				parseOAEP(e.recipients[i].params)
			}
		}
	})
}
