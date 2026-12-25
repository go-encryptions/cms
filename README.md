# cms

CMS EnvelopedData ([RFC 5652](https://www.rfc-editor.org/rfc/rfc5652) §6):
encrypt content to X.509 certificates and decrypt it, in pure Go, with no
dependency outside the standard library. It is what the PDF public-key
security handler (ISO 32000-1 §7.6.4) puts in its `Recipients` strings.

CMS SignedData is a different module:
[go-authn/cms](https://github.com/go-authn/cms).

```sh
go get github.com/go-encryptions/cms
```

```go
der, err := cms.Encrypt(content, []*x509.Certificate{recipient}, nil)
// ...
content, err = cms.Decrypt(der, recipient, key, nil) // key: *rsa.PrivateKey or any crypto.Decrypter
```

## What is supported

| | encrypt | decrypt |
|---|---|---|
| AES-128/192/256-CBC ([RFC 3565](https://www.rfc-editor.org/rfc/rfc3565)) | yes (AES-256 by default) | yes |
| Triple DES CBC, RC4 | no | only with `DecryptOptions.Legacy` |
| RSA PKCS#1 v1.5 key transport ([RFC 8017](https://www.rfc-editor.org/rfc/rfc8017)) | yes (default) | yes |
| RSAES-OAEP, SHA-1/256/384/512 | yes | yes: MGF1 with any of those four hashes, any label |
| Recipient by issuer and serial number, or subject key identifier | both | both |

ISO 32000-1 §7.6.4.3 also allows RC2 (up to 128 bits) and single DES for the
`Recipients` objects of a PDF. Both are refused, even with `Legacy`, so a PDF
whose writer chose one of them cannot be opened with this module. Also refused:
KeyAgree, KEK and password recipients (they are passed over), detached
content (no `encryptedContent`), and BER input (indefinite lengths,
constructed content, as written by `openssl cms -stream`). When several
recipients match the certificate, only the first is tried.

## Security

- **EnvelopedData is not authenticated.** Whoever can alter a message can
  alter what it decrypts to without being noticed. Do not treat a successful
  `Decrypt` as proof of origin or integrity.
- CBC padding errors are observable by the caller. Do not expose `Decrypt` to
  an attacker who can submit chosen messages and observe the outcome.
- For PKCS#1 v1.5, a bad encrypted key is replaced by a random one and is not
  reported separately from bad content. The random key differs on each call,
  so this does not protect a service that lets an attacker replay messages.
  An RC4 message carries no key length: it is taken to be 16 bytes unless
  `DecryptOptions.RC4KeyLen` says otherwise.
- Input is bounded (`MaxSize`, `MaxRecipients`), parsed without recursion,
  and fuzzed.

The default key transport is PKCS#1 v1.5, the `rsaEncryption` transport of
[RFC 3370](https://www.rfc-editor.org/rfc/rfc3370) §4.2.1; choose
`KeyTransport: cms.OAEP` when both ends are yours.

## Performance

One core of an AMD EPYC 7702, Go 1.27.5, OpenSSL 3.5.10, AES-256-CBC and
RSA-2048 with PKCS#1 v1.5 (`go test -bench .`):

| operation | this module | `openssl cms` command |
|---|---|---|
| encrypt 24 B | 42 µs | 4.2 ms |
| decrypt 24 B | 1.22 ms | 5.5 ms |
| encrypt 16 MiB | 28 ms | 96 ms |
| decrypt 16 MiB | 21 ms | 64 ms |

The command pays for a process (2.3 ms for `openssl version`) and reads its
input through a pipe, so the table does not say the primitives are faster. They are not:
measured with `openssl speed`, the OpenSSL library decrypts AES-CBC several
times faster than the Go standard library used here, and its RSA is about
twice as fast.

## Tests

OpenSSL's `cms` command is the judge in both directions: it decrypts what this
module writes, and this module decrypts what it writes. Set
`CMS_REQUIRE_OPENSSL=1` to make its absence a failure.
