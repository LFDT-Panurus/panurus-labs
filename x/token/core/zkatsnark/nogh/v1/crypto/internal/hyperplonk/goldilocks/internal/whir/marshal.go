/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/sha256"
	"encoding/binary"

	fr "github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
)

const (
	maxMarshalForms   = 64
	maxMarshalTrees   = 16
	maxMarshalQueries = 1024
	maxMarshalCopath  = 16384
	maxMarshalLeafLen = 1024
	maxMarshalFinal   = 1 << MaxFinalVars
)

// ErrMalformedProof is returned when a serialized WHIR proof fails structural
// or canonical decoding.
var ErrMalformedProof = errors.New("goldilocks/whir: malformed proof encoding")

// MarshalProof encodes p into a canonical binary byte slice.
func MarshalProof(p *Proof) ([]byte, error) {
	if p == nil {
		return nil, ErrMalformedProof
	}
	var out []byte
	out = append(out, p.MaskRoot[:]...)
	out = appendE4Slice(out, p.MaskValues)
	out = appendSCRounds(out, p.Round0SC)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.Rounds))) //nolint:gosec // bounded
	for i := range p.Rounds {
		r := &p.Rounds[i]
		out = append(out, r.Root[:]...)
		ob := r.OOD.Bytes()
		out = append(out, ob[:]...)
		out = appendSCRounds(out, r.Sumcheck)
		if r.BaseOpen != nil {
			out = append(out, 1)
			out = appendBaseOpening(out, r.BaseOpen)
		} else {
			out = append(out, 0)
			out = appendE4Opening(out, r.E4Open)
		}
	}
	out = appendE4Slice(out, p.Final)
	if p.FinalBase != nil {
		out = append(out, 1)
		out = appendBaseOpening(out, p.FinalBase)
	} else {
		out = append(out, 0)
		out = appendE4Opening(out, p.FinalE4)
	}

	return out, nil
}

// UnmarshalProof decodes a canonical binary WHIR proof with strict bounds and
// canonical < p checks on every Goldilocks base/extension limb.
func UnmarshalProof(data []byte) (*Proof, error) {
	r := &proofReader{src: data}
	p := &Proof{}
	var err error
	if p.MaskRoot, err = r.digest(); err != nil {
		return nil, err
	}
	if p.MaskValues, err = r.e4Slice(maxMarshalForms); err != nil {
		return nil, err
	}
	if p.Round0SC, err = r.scRounds(16); err != nil {
		return nil, err
	}
	nRounds, err := r.u32Bounded(16)
	if err != nil {
		return nil, err
	}
	p.Rounds = make([]RoundProof, nRounds)
	for i := range nRounds {
		rp := &p.Rounds[i]
		if rp.Root, err = r.digest(); err != nil {
			return nil, err
		}
		if rp.OOD, err = r.e4Elem(); err != nil {
			return nil, err
		}
		if rp.Sumcheck, err = r.scRounds(16); err != nil {
			return nil, err
		}
		isBase, err := r.byte()
		if err != nil {
			return nil, err
		}
		switch isBase {
		case 1:
			if rp.BaseOpen, err = r.baseOpening(); err != nil {
				return nil, err
			}
		case 0:
			if rp.E4Open, err = r.e4Opening(); err != nil {
				return nil, err
			}
		default:
			return nil, ErrMalformedProof
		}
	}
	if p.Final, err = r.e4Slice(maxMarshalFinal); err != nil {
		return nil, err
	}
	isBase, err := r.byte()
	if err != nil {
		return nil, err
	}
	switch isBase {
	case 1:
		if p.FinalBase, err = r.baseOpening(); err != nil {
			return nil, err
		}
	case 0:
		if p.FinalE4, err = r.e4Opening(); err != nil {
			return nil, err
		}
	default:
		return nil, ErrMalformedProof
	}
	if r.pos != len(r.src) {
		return nil, errors.Wrapf(ErrMalformedProof, "trailing %d bytes", len(r.src)-r.pos)
	}

	return p, nil
}

func appendE4Slice(dst []byte, s []e4.E4) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // bounded
	for i := range s {
		b := s[i].Bytes()
		dst = append(dst, b[:]...)
	}

	return dst
}

func appendBaseSlice(dst []byte, s []fr.Element) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // bounded
	for i := range s {
		b := s[i].Bytes()
		dst = append(dst, b[:]...)
	}

	return dst
}

func appendDigests(dst []byte, s []Digest) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // bounded
	for i := range s {
		dst = append(dst, s[i][:]...)
	}

	return dst
}

func appendSCRounds(dst []byte, s []SumcheckRound) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) //nolint:gosec // bounded
	for i := range s {
		b1 := s[i].S1.Bytes()
		b2 := s[i].S2.Bytes()
		dst = append(dst, b1[:]...)
		dst = append(dst, b2[:]...)
	}

	return dst
}

func appendBaseOpening(dst []byte, bo *BaseOpening) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(bo.BaseLeaves))) //nolint:gosec // bounded
	for ti := range bo.BaseLeaves {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(bo.BaseLeaves[ti]))) //nolint:gosec // bounded
		for qi := range bo.BaseLeaves[ti] {
			dst = appendBaseSlice(dst, bo.BaseLeaves[ti][qi])
			dst = binary.BigEndian.AppendUint32(dst, uint32(len(bo.BaseSalts[ti][qi]))) //nolint:gosec // bounded
			dst = append(dst, bo.BaseSalts[ti][qi]...)
		}
		dst = appendDigests(dst, bo.BaseOctopus[ti])
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(bo.MaskLeaves))) //nolint:gosec // bounded
	for qi := range bo.MaskLeaves {
		dst = appendE4Slice(dst, bo.MaskLeaves[qi])
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(bo.MaskSalts[qi]))) //nolint:gosec // bounded
		dst = append(dst, bo.MaskSalts[qi]...)
	}
	dst = appendDigests(dst, bo.MaskOctopus)

	return dst
}

func appendE4Opening(dst []byte, eo *E4Opening) []byte {
	if eo == nil {
		dst = binary.BigEndian.AppendUint32(dst, 0)

		return binary.BigEndian.AppendUint32(dst, 0)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(eo.Leaves))) //nolint:gosec // bounded
	for qi := range eo.Leaves {
		dst = appendE4Slice(dst, eo.Leaves[qi])
	}
	dst = appendDigests(dst, eo.Octopus)

	return dst
}

type proofReader struct {
	src []byte
	pos int
}

func (r *proofReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.src)-r.pos {
		return nil, ErrMalformedProof
	}
	b := r.src[r.pos : r.pos+n]
	r.pos += n

	return b, nil
}

func (r *proofReader) byte() (byte, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}

	return b[0], nil
}

func (r *proofReader) u32Bounded(maxVal int) (int, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(b)
	if uint64(v) > uint64(maxVal) { //nolint:gosec // maxVal >= 0
		return 0, ErrMalformedProof
	}

	return int(v), nil
}

func (r *proofReader) digest() (Digest, error) {
	b, err := r.take(sha256.Size)
	if err != nil {
		return Digest{}, err
	}
	var d Digest
	copy(d[:], b)

	return d, nil
}

func (r *proofReader) digests(maxLen int) ([]Digest, error) {
	n, err := r.u32Bounded(maxLen)
	if err != nil {
		return nil, err
	}
	if n > (len(r.src)-r.pos)/sha256.Size {
		return nil, ErrMalformedProof
	}
	out := make([]Digest, n)
	for i := range n {
		if out[i], err = r.digest(); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (r *proofReader) e4Elem() (e4.E4, error) {
	b, err := r.take(e4.Bytes)
	if err != nil {
		return e4.E4{}, err
	}
	var x e4.E4
	if err := x.SetBytesCanonical(b); err != nil {
		return e4.E4{}, ErrMalformedProof
	}

	return x, nil
}

func (r *proofReader) e4Slice(maxLen int) ([]e4.E4, error) {
	n, err := r.u32Bounded(maxLen)
	if err != nil {
		return nil, err
	}
	if n > (len(r.src)-r.pos)/e4.Bytes {
		return nil, ErrMalformedProof
	}
	out := make([]e4.E4, n)
	for i := range n {
		if out[i], err = r.e4Elem(); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (r *proofReader) baseSliceFrom(arena *[]fr.Element, maxLen int) ([]fr.Element, error) {
	n, err := r.u32Bounded(maxLen)
	if err != nil {
		return nil, err
	}
	if n > (len(r.src)-r.pos)/fr.Bytes {
		return nil, ErrMalformedProof
	}
	var out []fr.Element
	if len(*arena) >= n {
		out = (*arena)[:n:n]
		*arena = (*arena)[n:]
	} else {
		out = make([]fr.Element, n)
	}
	for i := range n {
		b, err := r.take(fr.Bytes)
		if err != nil {
			return nil, err
		}
		if err := out[i].SetBytesCanonical(b); err != nil {
			return nil, ErrMalformedProof
		}
	}

	return out, nil
}

func (r *proofReader) e4SliceFrom(arena *[]e4.E4, maxLen int) ([]e4.E4, error) {
	n, err := r.u32Bounded(maxLen)
	if err != nil {
		return nil, err
	}
	if n > (len(r.src)-r.pos)/e4.Bytes {
		return nil, ErrMalformedProof
	}
	var out []e4.E4
	if len(*arena) >= n {
		out = (*arena)[:n:n]
		*arena = (*arena)[n:]
	} else {
		out = make([]e4.E4, n)
	}
	for i := range n {
		if out[i], err = r.e4Elem(); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (r *proofReader) scRounds(maxLen int) ([]SumcheckRound, error) {
	n, err := r.u32Bounded(maxLen)
	if err != nil {
		return nil, err
	}
	if n > (len(r.src)-r.pos)/(2*e4.Bytes) {
		return nil, ErrMalformedProof
	}
	out := make([]SumcheckRound, n)
	for i := range n {
		if out[i].S1, err = r.e4Elem(); err != nil {
			return nil, err
		}
		if out[i].S2, err = r.e4Elem(); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (r *proofReader) baseOpening() (*BaseOpening, error) {
	nTrees, err := r.u32Bounded(maxMarshalTrees)
	if err != nil {
		return nil, err
	}
	bo := &BaseOpening{
		BaseLeaves:  make([][][]fr.Element, nTrees),
		BaseSalts:   make([][][]byte, nTrees),
		BaseOctopus: make([][]Digest, nTrees),
	}
	for ti := range nTrees {
		nQ, err := r.u32Bounded(maxMarshalQueries)
		if err != nil {
			return nil, err
		}
		bo.BaseLeaves[ti] = make([][]fr.Element, nQ)
		bo.BaseSalts[ti] = make([][]byte, nQ)
		var baseArena []fr.Element
		if nQ > 0 && len(r.src)-r.pos >= 4 {
			firstLen := int(binary.BigEndian.Uint32(r.src[r.pos : r.pos+4]))
			if firstLen > 0 && firstLen <= maxMarshalLeafLen && firstLen <= (len(r.src)-r.pos)/fr.Bytes {
				capElems := min(nQ*firstLen, (len(r.src)-r.pos)/fr.Bytes)
				baseArena = make([]fr.Element, capElems)
			}
		}
		for qi := range nQ {
			if bo.BaseLeaves[ti][qi], err = r.baseSliceFrom(&baseArena, maxMarshalLeafLen); err != nil {
				return nil, err
			}
			sLen, err := r.u32Bounded(SaltSize)
			if err != nil {
				return nil, err
			}
			if sLen != 0 && sLen != SaltSize {
				return nil, ErrMalformedProof
			}
			if sLen > 0 {
				sb, err := r.take(sLen)
				if err != nil {
					return nil, err
				}
				bo.BaseSalts[ti][qi] = append([]byte(nil), sb...)
			}
		}
		if bo.BaseOctopus[ti], err = r.digests(maxMarshalCopath); err != nil {
			return nil, err
		}
	}
	nMaskQ, err := r.u32Bounded(maxMarshalQueries)
	if err != nil {
		return nil, err
	}
	bo.MaskLeaves = make([][]e4.E4, nMaskQ)
	bo.MaskSalts = make([][]byte, nMaskQ)
	var maskArena []e4.E4
	if nMaskQ > 0 && len(r.src)-r.pos >= 4 {
		firstLen := int(binary.BigEndian.Uint32(r.src[r.pos : r.pos+4]))
		if firstLen > 0 && firstLen <= maxMarshalLeafLen && firstLen <= (len(r.src)-r.pos)/e4.Bytes {
			capElems := min(nMaskQ*firstLen, (len(r.src)-r.pos)/e4.Bytes)
			maskArena = make([]e4.E4, capElems)
		}
	}
	for qi := range nMaskQ {
		if bo.MaskLeaves[qi], err = r.e4SliceFrom(&maskArena, maxMarshalLeafLen); err != nil {
			return nil, err
		}
		sLen, err := r.u32Bounded(SaltSize)
		if err != nil {
			return nil, err
		}
		if sLen != SaltSize {
			return nil, ErrMalformedProof
		}
		sb, err := r.take(sLen)
		if err != nil {
			return nil, err
		}
		bo.MaskSalts[qi] = append([]byte(nil), sb...)
	}
	if bo.MaskOctopus, err = r.digests(maxMarshalCopath); err != nil {
		return nil, err
	}

	return bo, nil
}

func (r *proofReader) e4Opening() (*E4Opening, error) {
	nQ, err := r.u32Bounded(maxMarshalQueries)
	if err != nil {
		return nil, err
	}
	eo := &E4Opening{
		Leaves: make([][]e4.E4, nQ),
	}
	var e4Arena []e4.E4
	if nQ > 0 && len(r.src)-r.pos >= 4 {
		firstLen := int(binary.BigEndian.Uint32(r.src[r.pos : r.pos+4]))
		if firstLen > 0 && firstLen <= maxMarshalLeafLen && firstLen <= (len(r.src)-r.pos)/e4.Bytes {
			capElems := min(nQ*firstLen, (len(r.src)-r.pos)/e4.Bytes)
			e4Arena = make([]e4.E4, capElems)
		}
	}
	for qi := range nQ {
		if eo.Leaves[qi], err = r.e4SliceFrom(&e4Arena, maxMarshalLeafLen); err != nil {
			return nil, err
		}
	}
	if eo.Octopus, err = r.digests(maxMarshalCopath); err != nil {
		return nil, err
	}

	return eo, nil
}
