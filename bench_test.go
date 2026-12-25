package cms

import (
	"bytes"
	"crypto/x509"
	"os/exec"
	"testing"
)

// The sizes: a PDF seed with its permissions, and two payloads large enough
// for the content cipher to outweigh both RSA and a process start.
var benchSizes = []struct {
	name string
	n    int
}{{"24B", 24}, {"1MiB", 1 << 20}, {"16MiB", 16 << 20}}

// Each operation is measured here and through OpenSSL's cms command, with the
// same key, cipher (AES-256-CBC) and key transport (PKCS#1 v1.5). The command
// pays for a process, its key files and two pipes; BenchmarkOpenSSLStart
// measures the first of these alone.
func BenchmarkCMS(b *testing.B) {
	o := newOracle(b)
	certs := []*x509.Certificate{o.p.cert}
	openssl := func(b *testing.B, in []byte, args ...string) {
		cmd := exec.Command("openssl", args...)
		cmd.Stdin = bytes.NewReader(in)
		if _, err := cmd.Output(); err != nil {
			b.Fatal(err)
		}
	}
	for _, s := range benchSizes {
		content := make([]byte, s.n)
		der, err := Encrypt(content, certs, nil)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("Encrypt/"+s.name+"/go", func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := Encrypt(content, certs, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Encrypt/"+s.name+"/openssl", func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				openssl(b, content, "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", o.cert)
			}
		})
		b.Run("Decrypt/"+s.name+"/go", func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				if _, err := Decrypt(der, o.p.cert, o.p.key, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Decrypt/"+s.name+"/openssl", func(b *testing.B) {
			b.SetBytes(int64(s.n))
			for b.Loop() {
				openssl(b, der, "cms", "-decrypt", "-binary", "-inform", "DER", "-recip", o.cert, "-inkey", o.key)
			}
		})
	}
}

func BenchmarkOpenSSLStart(b *testing.B) {
	newOracle(b)
	for b.Loop() {
		if err := exec.Command("openssl", "version").Run(); err != nil {
			b.Fatal(err)
		}
	}
}
