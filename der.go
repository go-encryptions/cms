package cms

import (
	"encoding/asn1"
	"fmt"
	"math/big"
)

// The DER this package reads and writes is small and fixed in shape, so both
// directions are done by hand. Reading never recurses: the structure is walked
// field by field, so the nesting depth is bounded by the code, not by the
// input. Every tag used is below 31.

// Tags used by EnvelopedData.
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagNull        = 0x05
	tagOID         = 0x06
	tagSequence    = 0x30
	tagSet         = 0x31
	tagContext0    = 0x80 // [0], primitive
	tagContext0C   = 0xA0 // [0], constructed
	tagContext1C   = 0xA1
	tagContext2C   = 0xA2
)

// element is one TLV.
type element struct {
	tag  byte
	body []byte // the contents octets
	full []byte // tag, length and contents
}

// reader walks the elements of one constructed body. The first error sticks,
// so a caller reads all its fields and checks once.
type reader struct {
	rest []byte
	err  error
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: "+format, append([]any{ErrSyntax}, args...)...)
	}
	r.rest = nil
}

// peek is the next tag, or 0 when nothing is left.
func (r *reader) peek() byte {
	if len(r.rest) == 0 {
		return 0
	}
	return r.rest[0]
}

// next reads any element, in DER: definite, minimal length, low tag number.
func (r *reader) next() element {
	b := r.rest
	if len(b) < 2 {
		r.fail("truncated element")
		return element{}
	}
	tag := b[0]
	if tag&0x1f == 0x1f {
		r.fail("high tag number")
		return element{}
	}
	head, n := 2, uint64(b[1])
	if b[1] == 0x80 {
		if r.err == nil {
			r.err = fmt.Errorf("%w: BER indefinite length (only DER is read)", ErrUnsupported)
		}
		r.rest = nil
		return element{}
	}
	if b[1] > 0x80 {
		k := int(b[1] & 0x7f)
		// Four octets are more than MaxSize needs; the cap also keeps n
		// from wrapping.
		if k > 4 || len(b) < 2+k {
			r.fail("bad length")
			return element{}
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | uint64(c)
		}
		if b[2] == 0 || n < 0x80 {
			r.fail("length is not minimal")
			return element{}
		}
		head += k
	}
	// Compared in uint64: int(n) would be negative on a 32-bit platform.
	if n > uint64(len(b)-head) {
		r.fail("element longer than its container")
		return element{}
	}
	end := head + int(n)
	r.rest = b[end:]
	return element{tag: tag, body: b[head:end], full: b[:end]}
}

// read reads an element that must carry tag.
func (r *reader) read(tag byte) element {
	if r.err == nil && r.peek() != tag {
		r.fail("tag %#02x where %#02x is required", r.peek(), tag)
	}
	if r.err != nil {
		return element{}
	}
	return r.next()
}

// sub reads a constructed element and returns a reader over its body. An
// error already met is inherited.
func (r *reader) sub(tag byte) *reader {
	e := r.read(tag)
	return &reader{rest: e.body, err: r.err}
}

// done reports the first error, or trailing elements nothing asked for.
func (r *reader) done() error {
	if r.err == nil && len(r.rest) != 0 {
		r.fail("unexpected trailing data")
	}
	return r.err
}

// version reads a CMSVersion, a small non-negative INTEGER.
func (r *reader) version() int {
	e := r.read(tagInteger)
	if r.err == nil && (len(e.body) != 1 || e.body[0] > 0x7f) {
		r.fail("bad version")
	}
	if r.err != nil {
		return -1
	}
	return int(e.body[0])
}

// algorithm reads an AlgorithmIdentifier: the OID element and the parameters
// element, which is zero when absent.
func (r *reader) algorithm() (oid, params element) {
	s := r.sub(tagSequence)
	oid = s.read(tagOID)
	if s.err == nil && len(s.rest) != 0 {
		params = s.next()
	}
	if err := s.done(); err != nil {
		r.err, r.rest = err, nil
	}
	return oid, params
}

// --- writing

// der encodes one element from the concatenation of parts.
func der(tag byte, parts ...[]byte) []byte {
	return derOpen(tag, 0, parts...)
}

// derOpen is der for an element whose last tail bytes of contents the caller
// writes itself: the header and the parts, sized for the whole. It lets a
// large ciphertext be written once, where it ends up.
func derOpen(tag byte, tail int, parts ...[]byte) []byte {
	n, known := tail, 0
	for _, p := range parts {
		n += len(p)
		known += len(p)
	}
	out := make([]byte, 1, 6+known) // six is the longest header below 4 GiB
	out[0] = tag
	if n < 0x80 {
		out = append(out, byte(n))
	} else {
		l := big.NewInt(int64(n)).Bytes()
		out = append(out, 0x80|byte(len(l)))
		out = append(out, l...)
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// oidDER encodes a constant OID.
func oidDER(oid asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(oid) // constants only: cannot fail
	return b
}

// algID is AlgorithmIdentifier; params is the complete DER of the parameters,
// or nil for absent.
func algID(oid asn1.ObjectIdentifier, params []byte) []byte {
	return der(tagSequence, oidDER(oid), params)
}

var derNull = []byte{tagNull, 0}
