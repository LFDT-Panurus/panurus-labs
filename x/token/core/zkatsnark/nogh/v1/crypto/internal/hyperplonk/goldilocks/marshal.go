/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package goldilocks

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/e4"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/piop"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/goldilocks/internal/whir"
)

var (
	vkMagic    = [4]byte{'g', 'l', 'v', 'k'}
	proofMagic = [4]byte{'g', 'l', 'p', 'f'}
)

const (
	wireVersionV1 uint32 = 1
	maxWireForms         = 64
	maxWireLayers        = piop.MaxLogSize + 2
)

// MarshalVK encodes vk into a canonical binary byte slice.
func MarshalVK(vk *VerifyingKey) ([]byte, error) {
	if vk == nil || vk.Digest != vk.computeDigest() {
		return nil, ErrInvalidKey
	}
	out := make([]byte, 0, 4+4+7*4+1+2*sha256.Size)
	out = append(out, vkMagic[:]...)
	out = binary.BigEndian.AppendUint32(out, wireVersionV1)
	out = binary.BigEndian.AppendUint32(out, uint32(vk.NumVars))         //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.NbPublic))        //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.LookupQueryVars)) //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.LookupTableVars)) //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.Regime))          //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.LogInvRate))      //nolint:gosec // bounded
	out = binary.BigEndian.AppendUint32(out, uint32(vk.MaxFinalVars))    //nolint:gosec // bounded
	if vk.PairedGate {
		out = append(out, 1)
	} else {
		out = append(out, 0)
	}
	out = append(out, vk.Circuit[:]...)
	out = append(out, vk.Root[:]...)

	return out, nil
}

// UnmarshalVK decodes a canonical binary VerifyingKey with strict bounds checks.
func UnmarshalVK(data []byte) (*VerifyingKey, error) {
	const wantLen = 4 + 4 + 7*4 + 1 + 2*sha256.Size
	if len(data) != wantLen {
		return nil, ErrInvalidKey
	}
	if [4]byte(data[0:4]) != vkMagic {
		return nil, ErrInvalidKey
	}
	if binary.BigEndian.Uint32(data[4:8]) != wireVersionV1 {
		return nil, ErrInvalidKey
	}
	numVars := int(binary.BigEndian.Uint32(data[8:12]))
	nbPub := int(binary.BigEndian.Uint32(data[12:16]))
	kQ := int(binary.BigEndian.Uint32(data[16:20]))
	kT := int(binary.BigEndian.Uint32(data[20:24]))
	regime := Regime(binary.BigEndian.Uint32(data[24:28]))
	logRate := int(binary.BigEndian.Uint32(data[28:32]))
	maxFinal := int(binary.BigEndian.Uint32(data[32:36]))
	if data[36] > 1 {
		return nil, ErrInvalidKey
	}
	pairedGate := data[36] == 1
	if numVars <= 0 || numVars > piop.MaxLogSize || nbPub < 0 || nbPub > (1<<numVars) ||
		kQ < 0 || kQ > numVars || kT < 0 || kT >= numVars || (kQ == 0) != (kT == 0) ||
		regime < UniqueDecoding || regime > Capacity ||
		logRate < MinLogInvRate || logRate > MaxLogInvRate ||
		maxFinal <= 0 || maxFinal > whir.MaxFinalVars {
		return nil, ErrInvalidKey
	}
	vk := &VerifyingKey{
		NumVars:         numVars,
		NbPublic:        nbPub,
		LookupQueryVars: kQ,
		LookupTableVars: kT,
		PairedGate:      pairedGate,
		Regime:          regime,
		LogInvRate:      logRate,
		MaxFinalVars:    maxFinal,
	}
	copy(vk.Circuit[:], data[37:37+sha256.Size])
	copy(vk.Root[:], data[37+sha256.Size:37+2*sha256.Size])
	vk.Digest = vk.computeDigest()
	if err := vk.validate(); err != nil {
		return nil, ErrInvalidKey
	}
	if _, err := vk.params(); err != nil {
		return nil, ErrInvalidKey
	}

	return vk, nil
}

// MarshalProof encodes p into a canonical binary byte slice.
func MarshalProof(p *Proof) ([]byte, error) {
	if p == nil || p.PIOP == nil || p.Opening == nil {
		return nil, ErrInvalidProof
	}
	whirRaw, err := whir.MarshalProof(p.Opening)
	if err != nil {
		return nil, err
	}
	var out []byte
	out = append(out, proofMagic[:]...)
	out = binary.BigEndian.AppendUint32(out, wireVersionV1)

	// PIOP
	out = append(out, p.PIOP.WCommit[:]...)
	wb := p.PIOP.WOOD.Bytes()
	out = append(out, wb[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.PIOP.Gate))) //nolint:gosec // bounded
	for i := range p.PIOP.Gate {
		for j := range 3 {
			b := p.PIOP.Gate[i][j].Bytes()
			out = append(out, b[:]...)
		}
	}
	for i := range p.PIOP.GateEvals {
		b := p.PIOP.GateEvals[i].Bytes()
		out = append(out, b[:]...)
	}
	if p.PIOP.GatePairedEvals != nil {
		out = append(out, 1)
		for i := range p.PIOP.GatePairedEvals {
			b := p.PIOP.GatePairedEvals[i].Bytes()
			out = append(out, b[:]...)
		}
	} else {
		out = append(out, 0)
	}
	r1b := p.PIOP.Root1.Bytes()
	r2b := p.PIOP.Root2.Bytes()
	out = append(out, r1b[:]...)
	out = append(out, r2b[:]...)

	out = binary.BigEndian.AppendUint32(out, uint32(len(p.PIOP.Layers))) //nolint:gosec // bounded
	for i := range p.PIOP.Layers {
		lp := &p.PIOP.Layers[i]
		out = binary.BigEndian.AppendUint32(out, uint32(len(lp.Rounds))) //nolint:gosec // bounded
		for j := range lp.Rounds {
			b0 := lp.Rounds[j][0].Bytes()
			b1 := lp.Rounds[j][1].Bytes()
			out = append(out, b0[:]...)
			out = append(out, b1[:]...)
		}
		for _, v := range [4]e4.E4{lp.L1, lp.R1, lp.L2, lp.R2} {
			vb := v.Bytes()
			out = append(out, vb[:]...)
		}
	}
	web := p.PIOP.WEval.Bytes()
	seb := p.PIOP.SigmaEval.Bytes()
	out = append(out, web[:]...)
	out = append(out, seb[:]...)
	if p.PIOP.Lookup != nil {
		out = append(out, 1)
		out = appendLookupProof(out, p.PIOP.Lookup)
	} else {
		out = append(out, 0)
	}

	out = binary.BigEndian.AppendUint32(out, uint32(len(p.PIOP.Lin))) //nolint:gosec // bounded
	for i := range p.PIOP.Lin {
		b := p.PIOP.Lin[i].Bytes()
		out = append(out, b[:]...)
	}

	// Values [nbPolys][nbForms]
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.Values))) //nolint:gosec // bounded
	for _, row := range p.Values {
		out = binary.BigEndian.AppendUint32(out, uint32(len(row))) //nolint:gosec // bounded
		for i := range row {
			b := row[i].Bytes()
			out = append(out, b[:]...)
		}
	}

	// WHIR opening
	out = binary.BigEndian.AppendUint32(out, uint32(len(whirRaw))) //nolint:gosec // bounded
	out = append(out, whirRaw...)

	return out, nil
}

// UnmarshalProof decodes a canonical binary Proof with strict bounds and
// canonical < p checks on every Goldilocks limb.
func UnmarshalProof(data []byte) (*Proof, error) {
	rd := &binReader{src: data}
	magic, err := rd.take(4)
	if err != nil || [4]byte(magic) != proofMagic {
		return nil, ErrInvalidProof
	}
	ver, err := rd.u32()
	if err != nil || ver != wireVersionV1 {
		return nil, ErrInvalidProof
	}

	pp := &piop.Proof{}
	wc, err := rd.take(sha256.Size)
	if err != nil {
		return nil, err
	}
	copy(pp.WCommit[:], wc)
	if pp.WOOD, err = rd.e4(); err != nil {
		return nil, err
	}

	nGate, err := rd.u32Bounded(piop.MaxLogSize)
	if err != nil {
		return nil, err
	}
	pp.Gate = make([][3]e4.E4, nGate)
	for i := range nGate {
		for j := range 3 {
			if pp.Gate[i][j], err = rd.e4(); err != nil {
				return nil, err
			}
		}
	}
	for i := range pp.GateEvals {
		if pp.GateEvals[i], err = rd.e4(); err != nil {
			return nil, err
		}
	}
	hasPaired, err := rd.take(1)
	if err != nil {
		return nil, err
	}
	switch hasPaired[0] {
	case 0:
	case 1:
		var pe [8]e4.E4
		for i := range pe {
			if pe[i], err = rd.e4(); err != nil {
				return nil, err
			}
		}
		pp.GatePairedEvals = &pe
	default:
		return nil, ErrInvalidProof
	}
	if pp.Root1, err = rd.e4(); err != nil {
		return nil, err
	}
	if pp.Root2, err = rd.e4(); err != nil {
		return nil, err
	}

	nLayers, err := rd.u32Bounded(maxWireLayers)
	if err != nil {
		return nil, err
	}
	pp.Layers = make([]piop.LayerProof, nLayers)
	for i := range nLayers {
		nR, err := rd.u32Bounded(maxWireLayers)
		if err != nil {
			return nil, err
		}
		lp := &pp.Layers[i]
		lp.Rounds = make([][2]e4.E4, nR)
		for j := range nR {
			if lp.Rounds[j][0], err = rd.e4(); err != nil {
				return nil, err
			}
			if lp.Rounds[j][1], err = rd.e4(); err != nil {
				return nil, err
			}
		}
		if lp.L1, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.R1, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.L2, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.R2, err = rd.e4(); err != nil {
			return nil, err
		}
	}
	if pp.WEval, err = rd.e4(); err != nil {
		return nil, err
	}
	if pp.SigmaEval, err = rd.e4(); err != nil {
		return nil, err
	}
	hasLookup, err := rd.take(1)
	if err != nil {
		return nil, err
	}
	switch hasLookup[0] {
	case 0:
	case 1:
		pp.Lookup, err = readLookupProof(rd)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrInvalidProof
	}

	nLin, err := rd.u32Bounded(16*maxWireLayers + 32)
	if err != nil {
		return nil, err
	}
	pp.Lin = make([]e4.E4, nLin)
	for i := range nLin {
		if pp.Lin[i], err = rd.e4(); err != nil {
			return nil, err
		}
	}

	nPolys, err := rd.u32Bounded(16)
	if err != nil {
		return nil, err
	}
	values := make([][]e4.E4, nPolys)
	for p := range nPolys {
		nForms, err := rd.u32Bounded(maxWireForms)
		if err != nil {
			return nil, err
		}
		row := make([]e4.E4, nForms)
		for k := range nForms {
			if row[k], err = rd.e4(); err != nil {
				return nil, err
			}
		}
		values[p] = row
	}

	whirLen, err := rd.u32()
	if err != nil || int(whirLen) > len(rd.src)-rd.pos {
		return nil, ErrInvalidProof
	}
	whirRaw, err := rd.take(int(whirLen))
	if err != nil {
		return nil, err
	}
	if rd.pos != len(rd.src) {
		return nil, errors.Wrapf(ErrInvalidProof, "trailing %d bytes", len(rd.src)-rd.pos)
	}
	opening, err := whir.UnmarshalProof(whirRaw)
	if err != nil {
		return nil, err
	}

	return &Proof{
		PIOP:    pp,
		Values:  values,
		Opening: opening,
	}, nil
}

type binReader struct {
	src []byte
	pos int
}

func (r *binReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.src)-r.pos {
		return nil, ErrInvalidProof
	}
	b := r.src[r.pos : r.pos+n]
	r.pos += n

	return b, nil
}

func (r *binReader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}

	return binary.BigEndian.Uint32(b), nil
}

func (r *binReader) u32Bounded(maxVal int) (int, error) {
	v, err := r.u32()
	if err != nil || uint64(v) > uint64(maxVal) { //nolint:gosec // maxVal >= 0
		return 0, ErrInvalidProof
	}

	return int(v), nil
}

func (r *binReader) e4() (e4.E4, error) {
	b, err := r.take(e4.Bytes)
	if err != nil {
		return e4.E4{}, err
	}
	var x e4.E4
	if err := x.SetBytesCanonical(b); err != nil {
		return e4.E4{}, ErrInvalidProof
	}

	return x, nil
}

func appendLookupLayers(dst []byte, layers []piop.LookupLayer) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(layers))) //nolint:gosec // bounded
	for _, lp := range layers {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(lp.Rounds))) //nolint:gosec // bounded
		for _, r := range lp.Rounds {
			b0 := r[0].Bytes()
			b1 := r[1].Bytes()
			dst = append(dst, b0[:]...)
			dst = append(dst, b1[:]...)
		}
		for _, v := range [4]e4.E4{lp.PL, lp.QL, lp.PR, lp.QR} {
			vb := v.Bytes()
			dst = append(dst, vb[:]...)
		}
	}

	return dst
}

func appendLookupProof(dst []byte, lp *piop.LookupProof) []byte {
	for _, v := range [4]e4.E4{lp.PQRoot, lp.QQRoot, lp.PTRoot, lp.QTRoot} {
		vb := v.Bytes()
		dst = append(dst, vb[:]...)
	}
	dst = appendLookupLayers(dst, lp.QueryLayers)
	dst = appendLookupLayers(dst, lp.TableLayers)
	for _, v := range lp.QueryEvals {
		vb := v.Bytes()
		dst = append(dst, vb[:]...)
	}
	for _, v := range lp.TableEvals {
		vb := v.Bytes()
		dst = append(dst, vb[:]...)
	}

	return dst
}

func readLookupLayers(rd *binReader) ([]piop.LookupLayer, error) {
	nLayers, err := rd.u32Bounded(maxWireLayers)
	if err != nil {
		return nil, err
	}
	layers := make([]piop.LookupLayer, nLayers)
	for i := range nLayers {
		nR, err := rd.u32Bounded(maxWireLayers)
		if err != nil {
			return nil, err
		}
		lp := &layers[i]
		lp.Rounds = make([][2]e4.E4, nR)
		for j := range nR {
			if lp.Rounds[j][0], err = rd.e4(); err != nil {
				return nil, err
			}
			if lp.Rounds[j][1], err = rd.e4(); err != nil {
				return nil, err
			}
		}
		if lp.PL, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.QL, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.PR, err = rd.e4(); err != nil {
			return nil, err
		}
		if lp.QR, err = rd.e4(); err != nil {
			return nil, err
		}
	}

	return layers, nil
}

func readLookupProof(rd *binReader) (*piop.LookupProof, error) {
	lp := &piop.LookupProof{}
	var err error
	if lp.PQRoot, err = rd.e4(); err != nil {
		return nil, err
	}
	if lp.QQRoot, err = rd.e4(); err != nil {
		return nil, err
	}
	if lp.PTRoot, err = rd.e4(); err != nil {
		return nil, err
	}
	if lp.QTRoot, err = rd.e4(); err != nil {
		return nil, err
	}
	if lp.QueryLayers, err = readLookupLayers(rd); err != nil {
		return nil, err
	}
	if lp.TableLayers, err = readLookupLayers(rd); err != nil {
		return nil, err
	}
	for i := range lp.QueryEvals {
		if lp.QueryEvals[i], err = rd.e4(); err != nil {
			return nil, err
		}
	}
	for i := range lp.TableEvals {
		if lp.TableEvals[i], err = rd.e4(); err != nil {
			return nil, err
		}
	}

	return lp, nil
}
