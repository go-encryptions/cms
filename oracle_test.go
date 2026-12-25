package cms

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// OpenSSL's cms command is the judge. Where CMS_REQUIRE_OPENSSL is set its
// absence fails the test instead of skipping it.
type oracle struct {
	t         testing.TB
	dir       string
	cert, key string
	p         party
}

func newOracle(t testing.TB) *oracle {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		if os.Getenv("CMS_REQUIRE_OPENSSL") != "" {
			t.Fatal("openssl is required and absent")
		}
		t.Skip("no openssl")
	}
	o := &oracle{t: t, dir: t.TempDir(), p: newParty(t, 0)}
	der, err := x509.MarshalPKCS8PrivateKey(o.p.key)
	if err != nil {
		t.Fatal(err)
	}
	o.cert = o.file("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: o.p.cert.Raw}))
	o.key = o.file("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	return o
}

func (o *oracle) file(name string, b []byte) string {
	o.t.Helper()
	path := filepath.Join(o.dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		o.t.Fatal(err)
	}
	return path
}

func (o *oracle) run(args ...string) []byte {
	o.t.Helper()
	out := filepath.Join(o.dir, "out")
	cmd := exec.Command("openssl", append(args, "-out", out)...)
	if msg, err := cmd.CombinedOutput(); err != nil {
		o.t.Fatalf("openssl %v: %v\n%s", args, err, msg)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		o.t.Fatal(err)
	}
	return b
}

var oracleContent = []byte("20-byte seed + perms\x00\x01\xff\n")

func TestOpenSSLDecryptsOurs(t *testing.T) {
	o := newOracle(t)
	for _, opts := range []Options{
		{}, {Cipher: AES128CBC}, {Cipher: AES192CBC},
		{SubjectKeyID: true},
		{KeyTransport: OAEP},
		{KeyTransport: OAEP, OAEPHash: crypto.SHA256},
		{KeyTransport: OAEP, OAEPHash: crypto.SHA512, SubjectKeyID: true},
	} {
		der, err := Encrypt(oracleContent, []*x509.Certificate{o.p.cert}, &opts)
		if err != nil {
			t.Fatal(err)
		}
		got := o.run("cms", "-decrypt", "-binary", "-inform", "DER", "-in", o.file("in.der", der),
			"-recip", o.cert, "-inkey", o.key)
		if !bytes.Equal(got, oracleContent) {
			t.Errorf("%+v: openssl read %q", opts, got)
		}
	}
}

func TestWeDecryptOpenSSL(t *testing.T) {
	o := newOracle(t)
	oaep := []string{"-keyopt", "rsa_padding_mode:oaep"}
	with := func(more ...string) []string { return append(append([]string{}, oaep...), more...) }
	for name, c := range map[string]struct {
		args  []string // after the certificate: per-recipient options
		flags []string // before it
		want  Cipher
	}{
		"aes128":     {flags: []string{"-aes-128-cbc"}, want: AES128CBC},
		"aes192":     {flags: []string{"-aes-192-cbc"}, want: AES192CBC},
		"aes256":     {flags: []string{"-aes-256-cbc"}, want: AES256CBC},
		"key id":     {flags: []string{"-aes-256-cbc", "-keyid"}, want: AES256CBC},
		"oaep":       {flags: []string{"-aes-256-cbc"}, args: oaep, want: AES256CBC},
		"oaep 256":   {flags: []string{"-aes-256-cbc"}, args: with("-keyopt", "rsa_oaep_md:sha256"), want: AES256CBC},
		"oaep mixed": {flags: []string{"-aes-128-cbc"}, args: with("-keyopt", "rsa_oaep_md:sha384", "-keyopt", "rsa_mgf1_md:sha1"), want: AES128CBC},
		"oaep label": {flags: []string{"-aes-256-cbc"}, args: with("-keyopt", "rsa_oaep_label:c0ffee"), want: AES256CBC},
		"3des":       {flags: []string{"-des-ede3-cbc"}, want: TripleDESCBC},
		"rc4":        {flags: []string{"-rc4", "-provider", "default", "-provider", "legacy"}, want: RC4},
	} {
		t.Run(name, func(t *testing.T) {
			// The OpenSSL of the Windows runner ships without legacy.dll.
			// Elsewhere a missing legacy provider still fails the test.
			if c.want == RC4 && runtime.GOOS == "windows" &&
				exec.Command("openssl", "list", "-providers", "-provider", "legacy").Run() != nil {
				t.Skip("this openssl cannot load its legacy provider")
			}
			o := &oracle{t: t, dir: o.dir, cert: o.cert, key: o.key, p: o.p}
			args := append([]string{"cms", "-encrypt", "-binary", "-outform", "DER",
				"-in", o.file("in", oracleContent)}, c.flags...)
			args = append(args, "-recip", o.cert)
			der := o.run(append(args, c.args...)...)
			e, err := Parse(der)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := e.Cipher(); err != nil || got != c.want {
				t.Fatal(got, err)
			}
			got, err := e.Decrypt(o.p.cert, o.p.key, &DecryptOptions{Legacy: true})
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, oracleContent) {
				t.Fatalf("read %q", got)
			}
		})
	}
}
