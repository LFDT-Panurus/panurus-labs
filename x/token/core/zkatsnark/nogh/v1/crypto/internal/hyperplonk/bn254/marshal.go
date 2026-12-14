/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package hyperplonk

import (
	"encoding/binary"
	"io"
	"math"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/whir"
)

// Binary encodings of keys and proofs.
//
// Rules of the format:
//
//   - Every object starts with a 4-byte magic and a version byte.
//   - Integers are 4-byte big-endian. Field elements are 32-byte big-endian
//     and must be canonical (below the modulus): each value has one encoding.
//   - Every variable-length part is preceded by its length, and every length
//     is checked against a fixed bound before anything is allocated, so a
//     short malicious input cannot make the decoder allocate much. Memory
//     use follows the amount of data actually present.
//   - Decoding checks the shape only. Whether a proof is valid is decided by
//     Verify, which checks every length again against the verifying key.

// MaxLogSize bounds log₂ of the number of rows accepted when decoding a key.
// Decoding a proving key recomputes the commitment, which encodes two
// polynomials of 2^(MaxLogSize+3) values at rate 1/8: about 1 GB at 17.
const MaxLogSize = 17

const version = 5

var (
	magicVK    = [4]byte{'g', 'h', 'p', 'V'}
	magicPK    = [4]byte{'g', 'h', 'p', 'K'}
	magicProof = [4]byte{'g', 'h', 'p', 'P'}
)

// ErrInvalidKey is returned (wrapped) when a decoded key is inconsistent.
var ErrInvalidKey = errors.New("hyperplonk: invalid key encoding")

// Bounds on the variable-length parts of a proof. They exceed what any
// supported size produces (PLAN.md, D7: k = 4, at most 26 variables).
const (
	maxRounds  = 32   // sumcheck rounds in one message group
	maxDegree  = 8    // values per sumcheck round
	maxPolys   = 16   // rows of the evaluation table
	maxPoints  = 64   // columns of the evaluation table (forms)
	maxIter    = 32   // WHIR iterations
	maxQueries = 1024 // openings per oracle
	maxTrees   = 8    // commitments opened per query
	maxLeaf    = 1024 // field elements per leaf
	maxPath    = 64   // digests per Merkle path
	maxFinal   = 256  // values of the final polynomial
	readChunk  = 1 << 12
)

type writer struct {
	w    io.Writer
	n    int64
	err  error
	buf  [4096]byte
	nBuf int
}

func (w *writer) flush() {
	if w.err != nil || w.nBuf == 0 {
		return
	}
	k, err := w.w.Write(w.buf[:w.nBuf])
	w.n += int64(k)
	w.nBuf = 0
	if err != nil {
		w.err = err
	}
}

func (w *writer) bytes(b []byte) {
	if w.err != nil || len(b) == 0 {
		return
	}
	if w.nBuf+len(b) <= len(w.buf) {
		w.nBuf += copy(w.buf[w.nBuf:], b)

		return
	}
	w.flush()
	if w.err != nil {
		return
	}
	if len(b) < len(w.buf) {
		w.nBuf = copy(w.buf[:], b)

		return
	}
	k, err := w.w.Write(b)
	w.n += int64(k)
	w.err = err
}

func (w *writer) u32(v int) {
	if w.err != nil {
		return
	}
	if v < 0 || v > math.MaxUint32 {
		w.err = errors.Errorf("hyperplonk: length %d does not fit in 32 bits", v)

		return
	}
	if w.nBuf+4 > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	binary.BigEndian.PutUint32(w.buf[w.nBuf:w.nBuf+4], uint32(v))
	w.nBuf += 4
}

func (w *writer) elem(e *fr.Element) {
	if w.err != nil {
		return
	}
	if w.nBuf+fr.Bytes > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	b := e.Bytes()
	copy(w.buf[w.nBuf:w.nBuf+fr.Bytes], b[:])
	w.nBuf += fr.Bytes
}

func (w *writer) elems(es []fr.Element) {
	w.u32(len(es))
	for i := range es {
		w.elem(&es[i])
	}
}

func (w *writer) elemStd(e *fr.Element) {
	if w.err != nil {
		return
	}
	if w.nBuf+fr.Bytes > len(w.buf) {
		w.flush()
		if w.err != nil {
			return
		}
	}
	dst := w.buf[w.nBuf : w.nBuf+fr.Bytes]
	binary.BigEndian.PutUint64(dst[0:8], e[3])
	binary.BigEndian.PutUint64(dst[8:16], e[2])
	binary.BigEndian.PutUint64(dst[16:24], e[1])
	binary.BigEndian.PutUint64(dst[24:32], e[0])
	w.nBuf += fr.Bytes
}

func (w *writer) elemsStd(es []fr.Element) {
	w.u32(len(es))
	for i := range es {
		w.elemStd(&es[i])
	}
}

func (w *writer) rounds(rs [][]fr.Element) {
	w.u32(len(rs))
	for _, r := range rs {
		w.elems(r)
	}
}

type proofArena struct {
	elems      []fr.Element
	elemSlices [][]fr.Element
	digests    []whir.Digest
	digestRows [][]whir.Digest
	salts      []byte
	saltRows   [][]byte
	queries    []whir.Query
}

func (a *proofArena) reset() {
	clear(a.elemSlices)
	clear(a.digestRows)
	clear(a.saltRows)
	clear(a.queries)
	a.elems = a.elems[:0]
	a.elemSlices = a.elemSlices[:0]
	a.digests = a.digests[:0]
	a.digestRows = a.digestRows[:0]
	a.salts = a.salts[:0]
	a.saltRows = a.saltRows[:0]
	a.queries = a.queries[:0]
}

// Reset clears pointer-bearing arena slices so a pooled ProofDecoder does not
// retain references to decoded proof slices between calls.
func (d *ProofDecoder) Reset() {
	d.arena.reset()
	clear(d.piop.Layers)
	d.piop.Layers = d.piop.Layers[:0]
	clear(d.proof.Values)
	d.proof.Values = d.proof.Values[:0]
	clear(d.opening.Rounds)
	d.opening.Rounds = d.opening.Rounds[:0]
}

// ApproxCapBytes returns an approximate byte capacity currently retained by
// the decoder's reusable arenas, allowing pool callers to drop oversized
// decoders.
func (d *ProofDecoder) ApproxCapBytes() int {
	return cap(d.arena.elems)*fr.Bytes +
		cap(d.arena.digests)*len(whir.Digest{}) +
		cap(d.arena.salts)
}

func (a *proofArena) allocElems(n, maxCap int) []fr.Element {
	if n == 0 {
		return nil
	}
	if cap(a.elems)-len(a.elems) < n {
		newCap := max(n, min(max(cap(a.elems)*2, 1024), max(n, maxCap)))
		a.elems = make([]fr.Element, 0, newCap)
	}
	start := len(a.elems)
	a.elems = a.elems[:start+n]

	return a.elems[start : start+n : start+n]
}

func (a *proofArena) allocElemSlices(n int) [][]fr.Element {
	if n == 0 {
		return nil
	}
	if cap(a.elemSlices)-len(a.elemSlices) < n {
		a.elemSlices = make([][]fr.Element, 0, max(n, max(cap(a.elemSlices)*2, 256)))
	}
	start := len(a.elemSlices)
	a.elemSlices = a.elemSlices[:start+n]

	return a.elemSlices[start : start+n : start+n]
}

func (a *proofArena) allocDigests(n, maxCap int) []whir.Digest {
	if n == 0 {
		return nil
	}
	if cap(a.digests)-len(a.digests) < n {
		newCap := max(n, min(max(cap(a.digests)*2, 512), max(n, maxCap)))
		a.digests = make([]whir.Digest, 0, newCap)
	}
	start := len(a.digests)
	a.digests = a.digests[:start+n]

	return a.digests[start : start+n : start+n]
}

func (a *proofArena) allocDigestRows(n int) [][]whir.Digest {
	if n == 0 {
		return nil
	}
	if cap(a.digestRows)-len(a.digestRows) < n {
		a.digestRows = make([][]whir.Digest, 0, max(n, max(cap(a.digestRows)*2, 256)))
	}
	start := len(a.digestRows)
	a.digestRows = a.digestRows[:start+n]

	return a.digestRows[start : start+n : start+n]
}

func (a *proofArena) allocSalts(n, maxCap int) []byte {
	if n == 0 {
		return nil
	}
	if cap(a.salts)-len(a.salts) < n {
		newCap := max(n, min(max(cap(a.salts)*2, 1024), max(n, maxCap)))
		a.salts = make([]byte, 0, newCap)
	}
	start := len(a.salts)
	a.salts = a.salts[:start+n]

	return a.salts[start : start+n : start+n]
}

func (a *proofArena) allocSaltRows(n int) [][]byte {
	if n == 0 {
		return nil
	}
	if cap(a.saltRows)-len(a.saltRows) < n {
		a.saltRows = make([][]byte, 0, max(n, max(cap(a.saltRows)*2, 256)))
	}
	start := len(a.saltRows)
	a.saltRows = a.saltRows[:start+n]

	return a.saltRows[start : start+n : start+n]
}

func (a *proofArena) allocQueries(n int) []whir.Query {
	if n == 0 {
		return nil
	}
	if cap(a.queries)-len(a.queries) < n {
		a.queries = make([]whir.Query, 0, max(n, max(cap(a.queries)*2, 256)))
	}
	start := len(a.queries)
	a.queries = a.queries[:start+n]

	return a.queries[start : start+n : start+n]
}

// ProofDecoder decodes serialized Proofs reusing internal backing slices across
// calls. A ProofDecoder is not safe for concurrent use, and the returned *Proof
// shares memory with the decoder until the next Decode call.
type ProofDecoder struct {
	proof   Proof
	piop    piop.Proof
	opening whir.Proof
	wCommit [len(whir.Digest{})]byte
	arena   proofArena
}

const (
	// BN254 scalar field modulus r in little-endian 64-bit limbs.
	frMod0 = 0x43e1f593f0000001
	frMod1 = 0x2833e84879b97091
	frMod2 = 0xb85045b68181585d
	frMod3 = 0x30644e72e131a029
)

// setBytesCanonicalStd parses a 32-byte big-endian canonical BN254 scalar into
// dst in standard (non-Montgomery) form, skipping the toMont multiplication.
// Returns false if the value is >= modulus.
func setBytesCanonicalStd(dst *fr.Element, b []byte) bool {
	e3 := binary.BigEndian.Uint64(b[0:8])
	e2 := binary.BigEndian.Uint64(b[8:16])
	e1 := binary.BigEndian.Uint64(b[16:24])
	e0 := binary.BigEndian.Uint64(b[24:32])
	if e3 >= frMod3 {
		if e3 > frMod3 || e2 > frMod2 || (e2 == frMod2 && (e1 > frMod1 || (e1 == frMod1 && e0 >= frMod0))) {
			return false
		}
	}
	dst[0], dst[1], dst[2], dst[3] = e0, e1, e2, e3

	return true
}

type reader struct {
	r         io.Reader
	src       []byte // non-nil when decoding directly from a byte slice
	pos       int
	n         int64
	err       error
	buf       [fr.Bytes]byte
	arena     *proofArena
	stdLeaves bool // decode query leaves in standard (non-Montgomery) form
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = errors.Errorf(format, args...)
	}
}

func (r *reader) bytes(b []byte) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		if len(r.src)-r.pos < len(b) {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		copy(b, r.src[r.pos:r.pos+len(b)])
		r.pos += len(b)
		r.n += int64(len(b))

		return
	}
	k, err := io.ReadFull(r.r, b)
	r.n += int64(k)
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		r.err = err
	}
}

// u32 reads an integer and fails if it exceeds max.
func (r *reader) u32(max int) int {
	if r.err != nil {
		return 0
	}
	var v uint32
	if r.src != nil {
		if len(r.src)-r.pos < 4 {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return 0
		}
		v = binary.BigEndian.Uint32(r.src[r.pos : r.pos+4])
		r.pos += 4
		r.n += 4
	} else {
		r.bytes(r.buf[:4])
		if r.err != nil {
			return 0
		}
		v = binary.BigEndian.Uint32(r.buf[:4])
	}
	if uint64(v) > uint64(max) { //nolint:gosec // non-negative and bounded by the circuit size
		r.fail("length %d exceeds the bound %d", v, max)

		return 0
	}

	return int(v)
}

func (r *reader) elem(e *fr.Element) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		if len(r.src)-r.pos < fr.Bytes {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		b := r.src[r.pos : r.pos+fr.Bytes]
		r.pos += fr.Bytes
		r.n += fr.Bytes
		if err := e.SetBytesCanonical(b); err != nil {
			r.fail("non-canonical field element")
		}

		return
	}
	r.bytes(r.buf[:])
	if r.err != nil {
		return
	}
	if err := e.SetBytesCanonical(r.buf[:]); err != nil {
		r.fail("non-canonical field element")
	}
}

// elemsIntoStd decodes len(dst) canonical field elements in standard
// (non-Montgomery) form directly from r.src.
func (r *reader) elemsIntoStd(dst []fr.Element) {
	if r.err != nil {
		return
	}
	need := len(dst) * fr.Bytes
	if len(r.src)-r.pos < need {
		r.n += int64(len(r.src) - r.pos)
		r.pos = len(r.src)
		r.err = io.ErrUnexpectedEOF

		return
	}
	b := r.src[r.pos : r.pos+need]
	for i := range dst {
		if !setBytesCanonicalStd(&dst[i], b[i*fr.Bytes:(i+1)*fr.Bytes]) {
			r.pos += (i + 1) * fr.Bytes
			r.n += int64((i + 1) * fr.Bytes)
			r.fail("non-canonical field element")

			return
		}
	}
	r.pos += need
	r.n += int64(need)
}

// elemsInto decodes n field elements directly into dst (which must have len >= n).
func (r *reader) elemsInto(dst []fr.Element) {
	if r.err != nil {
		return
	}
	if r.src != nil {
		need := len(dst) * fr.Bytes
		if len(r.src)-r.pos < need {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return
		}
		b := r.src[r.pos : r.pos+need]
		for i := range dst {
			if err := dst[i].SetBytesCanonical(b[i*fr.Bytes : (i+1)*fr.Bytes]); err != nil {
				r.pos += (i + 1) * fr.Bytes
				r.n += int64((i + 1) * fr.Bytes)
				r.fail("non-canonical field element")

				return
			}
		}
		r.pos += need
		r.n += int64(need)

		return
	}
	for i := range dst {
		r.elem(&dst[i])
		if r.err != nil {
			return
		}
	}
}

// elemsN reads n field elements, growing the slice in bounded steps.
func (r *reader) elemsN(n int) []fr.Element {
	if r.err != nil {
		return nil
	}
	if r.src != nil {
		need := n * fr.Bytes
		if len(r.src)-r.pos < need {
			r.n += int64(len(r.src) - r.pos)
			r.pos = len(r.src)
			r.err = io.ErrUnexpectedEOF

			return nil
		}
		var out []fr.Element
		if r.arena != nil {
			out = r.arena.allocElems(n, (len(r.src)-r.pos)/fr.Bytes)
		} else {
			out = make([]fr.Element, n)
		}
		r.elemsInto(out)
		if r.err != nil {
			return nil
		}

		return out
	}
	out := make([]fr.Element, 0, min(n, readChunk))
	for len(out) < n && r.err == nil {
		var e fr.Element
		r.elem(&e)
		out = append(out, e)
	}
	if r.err != nil {
		return nil
	}

	return out
}

func (r *reader) elems(max int) []fr.Element { return r.elemsN(r.u32(max)) }

func (r *reader) rounds() [][]fr.Element {
	n := r.u32(maxRounds)
	if r.err != nil || n == 0 {
		return nil
	}
	var out [][]fr.Element
	if r.arena != nil {
		out = r.arena.allocElemSlices(n)[:0]
	} else {
		out = make([][]fr.Element, 0, n)
	}
	for i := 0; i < n && r.err == nil; i++ {
		out = append(out, r.elems(maxDegree))
	}

	return out
}

func (r *reader) header(magic [4]byte) {
	r.bytes(r.buf[:5])
	if r.err == nil && ([4]byte(r.buf[:4]) != magic || r.buf[4] != version) {
		r.fail("wrong magic or version")
	}
}

// ---------------------------------------------------------------------------
// VerifyingKey

func (vk *VerifyingKey) write(w *writer) {
	w.u32(vk.NumVars)
	w.u32(vk.NbPublic)
	w.u32(int(vk.Regime))
	w.bytes(vk.Circuit[:])
	w.bytes(vk.Root[:])
}

func (vk *VerifyingKey) read(r *reader) {
	vk.NumVars = r.u32(MaxLogSize)
	vk.NbPublic = r.u32(1 << MaxLogSize)
	vk.Regime = Regime(r.u32(int(Johnson)))
	r.bytes(vk.Circuit[:])
	r.bytes(vk.Root[:])
	if r.err == nil && vk.NbPublic > 1<<vk.NumVars {
		r.fail("more public inputs than rows")
	}
	vk.Digest = vk.digest() // derived, never read from the stream
}

// WriteTo writes the binary encoding of the verifying key.
func (vk *VerifyingKey) WriteTo(out io.Writer) (int64, error) {
	w := &writer{w: out}
	w.bytes(append(magicVK[:], version))
	vk.write(w)
	w.flush()

	return w.n, w.err
}

// ReadFrom decodes a verifying key, overwriting *vk on success.
func (vk *VerifyingKey) ReadFrom(in io.Reader) (int64, error) {
	r := &reader{r: in}
	var v VerifyingKey
	r.header(magicVK)
	v.read(r)
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	*vk = v

	return r.n, nil
}

// ---------------------------------------------------------------------------
// ProvingKey

// WriteTo writes the binary encoding of the proving key: the verifying key
// and the preprocessed tables. The commitment is not stored.
func (pk *ProvingKey) WriteTo(out io.Writer) (int64, error) {
	w := &writer{w: out}
	w.bytes(append(magicPK[:], version))
	pk.Vk.write(w)
	idx := pk.index
	w.u32(idx.Used)
	for _, t := range []polynomial.MultiLin{idx.QL, idx.QR, idx.QM, idx.QO, idx.QC, idx.Sigma} {
		for i := range t {
			w.elem(&t[i])
		}
	}
	w.flush()

	return w.n, w.err
}

// ReadFrom decodes a proving key, overwriting *pk on success. The tables are
// checked against the circuit hash of the embedded verifying key, and the
// commitment is recomputed and checked against its root.
func (pk *ProvingKey) ReadFrom(in io.Reader) (int64, error) {
	r := &reader{r: in}
	vk := &VerifyingKey{}
	r.header(magicPK)
	vk.read(r)
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	n := 1 << vk.NumVars
	idx := &piop.Index{NumVars: vk.NumVars, NbPublic: vk.NbPublic}
	idx.Used = r.u32(n)
	if r.err == nil && (idx.Used < vk.NbPublic || n-idx.Used < piop.MinRandomRows) {
		r.fail("row counts are inconsistent")
	}
	for _, t := range []*polynomial.MultiLin{&idx.QL, &idx.QR, &idx.QM, &idx.QO, &idx.QC} {
		*t = r.elemsN(n)
	}
	idx.Sigma = r.elemsN(4 * n)
	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, r.err)
	}
	if idx.ComputeDigest() != vk.Circuit {
		return r.n, errors.Errorf("%w: tables do not match the circuit hash", ErrInvalidKey)
	}
	p := &ProvingKey{Vk: vk, index: idx}
	if err := p.commit(); err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if p.committed.Root != vk.Root {
		return r.n, errors.Errorf("%w: tables do not match the commitment", ErrInvalidKey)
	}
	idx.Digest = vk.Digest
	*pk = *p

	return r.n, nil
}

// ---------------------------------------------------------------------------
// Proof

func writeQueries(w *writer, qs []whir.Query) {
	w.u32(len(qs))
	for _, q := range qs {
		w.u32(len(q.Leaves))
		for t := range q.Leaves {
			if q.StdLeaves {
				w.elemsStd(q.Leaves[t])
			} else {
				w.elems(q.Leaves[t])
			}
			w.u32(len(q.Paths[t]))
			for i := range q.Paths[t] {
				w.bytes(q.Paths[t][i][:])
			}
			w.u32(len(q.Salts[t]))
			w.bytes(q.Salts[t])
		}
	}
}

func readQueries(r *reader) []whir.Query {
	n := r.u32(maxQueries)
	if r.err != nil || n == 0 {
		return nil
	}
	initCap := min(n, 64)
	if r.src != nil {
		initCap = min(n, (len(r.src)-r.pos)/4)
	}
	var qs []whir.Query
	if r.arena != nil && initCap == n {
		qs = r.arena.allocQueries(n)[:0]
	} else {
		qs = make([]whir.Query, 0, initCap)
	}
	arena := r.arena
	if arena == nil {
		arena = &proofArena{}
	}
	for i := 0; i < n && r.err == nil; i++ {
		trees := r.u32(maxTrees)
		if r.err != nil {
			break
		}
		q := whir.Query{
			Leaves: arena.allocElemSlices(trees),
			Paths:  arena.allocDigestRows(trees),
			Salts:  arena.allocSaltRows(trees),
		}
		if r.arena != nil && r.src != nil {
			q.StdLeaves = r.stdLeaves
		}
		for t := 0; t < trees && r.err == nil; t++ {
			leafLen := r.u32(maxLeaf)
			if r.err != nil {
				break
			}
			if r.src != nil && len(r.src)-r.pos < leafLen*fr.Bytes {
				r.n += int64(len(r.src) - r.pos)
				r.pos = len(r.src)
				r.err = io.ErrUnexpectedEOF

				break
			}
			maxElems := leafLen
			if r.src != nil {
				maxElems = (len(r.src) - r.pos) / fr.Bytes
			}
			leaf := arena.allocElems(leafLen, maxElems)
			if q.StdLeaves {
				r.elemsIntoStd(leaf)
			} else {
				r.elemsInto(leaf)
			}
			q.Leaves[t] = leaf

			depth := r.u32(maxPath)
			if r.err != nil {
				break
			}
			const digestBytes = len(whir.Digest{})
			if r.src != nil && len(r.src)-r.pos < depth*digestBytes {
				r.n += int64(len(r.src) - r.pos)
				r.pos = len(r.src)
				r.err = io.ErrUnexpectedEOF

				break
			}
			maxDigests := depth
			if r.src != nil {
				maxDigests = (len(r.src) - r.pos) / digestBytes
			}
			path := arena.allocDigests(depth, maxDigests)
			if r.src != nil {
				need := depth * digestBytes
				src := r.src[r.pos : r.pos+need]
				for j := range path {
					copy(path[j][:], src[j*digestBytes:(j+1)*digestBytes])
				}
				r.pos += need
				r.n += int64(need)
			} else {
				for j := range path {
					r.bytes(path[j][:])
				}
			}
			q.Paths[t] = path

			saltLen := r.u32(whir.SaltSize)
			if saltLen > 0 && r.err == nil {
				if r.src != nil && len(r.src)-r.pos < saltLen {
					r.n += int64(len(r.src) - r.pos)
					r.pos = len(r.src)
					r.err = io.ErrUnexpectedEOF

					break
				}
				maxSalts := saltLen
				if r.src != nil {
					maxSalts = len(r.src) - r.pos
				}
				salt := arena.allocSalts(saltLen, maxSalts)
				r.bytes(salt)
				q.Salts[t] = salt
			} else {
				q.Salts[t] = nil
			}
		}
		qs = append(qs, q)
	}

	return qs
}

// WriteTo writes the binary encoding of the proof.
func (proof *Proof) WriteTo(out io.Writer) (int64, error) {
	if proof.PIOP == nil || proof.Opening == nil || len(proof.PIOP.WCommit) != len(whir.Digest{}) {
		return 0, ErrInvalidProof
	}
	for _, o := range proof.Opening.Rounds {
		for _, q := range o.Queries {
			if len(q.Leaves) != len(q.Paths) || len(q.Leaves) != len(q.Salts) {
				return 0, ErrInvalidProof
			}
		}
	}
	for _, q := range proof.Opening.FinalQueries {
		if len(q.Leaves) != len(q.Paths) || len(q.Leaves) != len(q.Salts) {
			return 0, ErrInvalidProof
		}
	}
	w := &writer{w: out}
	w.bytes(append(magicProof[:], version))

	p := proof.PIOP
	w.bytes(p.WCommit)
	w.elem(&p.WOOD)
	w.rounds(p.Gate)
	for i := range p.GateEvals {
		w.elem(&p.GateEvals[i])
	}
	w.elem(&p.Roots[0])
	w.elem(&p.Roots[1])
	w.u32(len(p.Layers))
	for _, l := range p.Layers {
		w.rounds(l.Rounds)
		for i := range l.Vals {
			w.elem(&l.Vals[i])
		}
	}
	w.elem(&p.WAt)
	w.elem(&p.SigmaAt)
	w.elems(p.Lin.Quotient)
	w.elem(&p.Lin.V)

	w.u32(len(proof.Values))
	for _, row := range proof.Values {
		w.elems(row)
	}

	o := proof.Opening
	w.bytes(o.MaskRoot[:])
	w.elems(o.MaskValues)
	w.elems(o.MaskOOD)
	w.rounds(o.Initial)
	w.u32(len(o.Rounds))
	for _, rp := range o.Rounds {
		w.bytes(rp.Root[:])
		w.elem(&rp.OOD)
		writeQueries(w, rp.Queries)
		w.rounds(rp.Sumcheck)
	}
	w.elems(o.Final)
	writeQueries(w, o.FinalQueries)
	w.flush()

	return w.n, w.err
}

// Decode decodes a proof from raw into memory owned by the decoder.
func (d *ProofDecoder) Decode(raw []byte) (*Proof, int64, error) {
	return d.decode(raw, false)
}

// DecodeForVerify decodes a proof from raw for immediate verification by
// Verify, skipping Montgomery conversion on WHIR query leaves (while still
// enforcing canonicality). The returned *Proof shares backing memory with d
// until the next Decode/DecodeForVerify/Reset call.
func (d *ProofDecoder) DecodeForVerify(raw []byte) (*Proof, int64, error) {
	return d.decode(raw, true)
}

func (d *ProofDecoder) decode(raw []byte, stdLeaves bool) (*Proof, int64, error) {
	if raw == nil {
		raw = []byte{}
	}
	d.arena.reset()
	d.piop.Layers = d.piop.Layers[:0]
	d.piop.WCommit = d.wCommit[:]
	d.proof.Values = d.proof.Values[:0]
	d.opening.Rounds = d.opening.Rounds[:0]
	d.proof.PIOP = &d.piop
	d.proof.Opening = &d.opening

	r := &reader{src: raw, arena: &d.arena, stdLeaves: stdLeaves}
	n, err := d.proof.readInto(r, &d.piop, &d.opening)
	if err != nil {
		return nil, n, err
	}

	return &d.proof, n, nil
}

// ReadFrom decodes a proof, overwriting *proof on success.
func (proof *Proof) ReadFrom(in io.Reader) (int64, error) {
	p := &piop.Proof{WCommit: make([]byte, len(whir.Digest{}))}
	o := &whir.Proof{}
	var res Proof
	n, err := res.readInto(&reader{r: in}, p, o)
	if err != nil {
		return n, err
	}
	*proof = res

	return n, nil
}

// ReadFromBytes decodes a proof directly from a byte slice, overwriting *proof
// on success and returning the number of bytes consumed.
func (proof *Proof) ReadFromBytes(raw []byte) (int64, error) {
	if raw == nil {
		raw = []byte{}
	}
	p := &piop.Proof{WCommit: make([]byte, len(whir.Digest{}))}
	o := &whir.Proof{}
	var res Proof
	n, err := res.readInto(&reader{src: raw}, p, o)
	if err != nil {
		return n, err
	}
	*proof = res

	return n, nil
}

func (proof *Proof) readInto(r *reader, p *piop.Proof, o *whir.Proof) (int64, error) {
	r.header(magicProof)

	r.bytes(p.WCommit)
	r.elem(&p.WOOD)
	p.Gate = r.rounds()
	for i := range p.GateEvals {
		r.elem(&p.GateEvals[i])
	}
	r.elem(&p.Roots[0])
	r.elem(&p.Roots[1])
	layers := r.u32(maxRounds)
	if r.err == nil {
		if cap(p.Layers) < layers {
			p.Layers = make([]piop.Layer, layers)
		} else {
			p.Layers = p.Layers[:layers]
		}
		for i := 0; i < layers && r.err == nil; i++ {
			l := &p.Layers[i]
			l.Rounds = r.rounds()
			for j := range l.Vals {
				r.elem(&l.Vals[j])
			}
		}
	}
	r.elem(&p.WAt)
	r.elem(&p.SigmaAt)
	p.Lin.Quotient = r.elems(2 * maxRounds)
	r.elem(&p.Lin.V)

	proof.PIOP = p
	proof.Opening = o
	rows := r.u32(maxPolys)
	proof.Values = proof.Values[:0]
	for i := 0; i < rows && r.err == nil; i++ {
		proof.Values = append(proof.Values, r.elems(maxPoints))
	}

	r.bytes(o.MaskRoot[:])
	o.MaskValues = r.elems(maxPoints + 1)
	o.MaskOOD = r.elems(maxPolys)
	o.Initial = r.rounds()
	iters := r.u32(maxIter)
	if r.err == nil {
		if cap(o.Rounds) < iters {
			o.Rounds = make([]whir.RoundProof, iters)
		} else {
			o.Rounds = o.Rounds[:iters]
		}
		for i := 0; i < iters && r.err == nil; i++ {
			rp := &o.Rounds[i]
			r.bytes(rp.Root[:])
			r.elem(&rp.OOD)
			rp.Queries = readQueries(r)
			rp.Sumcheck = r.rounds()
		}
	}
	o.Final = r.elems(maxFinal)
	o.FinalQueries = readQueries(r)

	if r.err != nil {
		return r.n, errors.Errorf("%w: %v", ErrInvalidProof, r.err)
	}

	return r.n, nil
}
