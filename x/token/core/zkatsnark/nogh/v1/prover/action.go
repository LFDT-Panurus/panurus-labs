/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/schema"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/prepared"
)

// ActionProver generates proofs for the unified variable-arity ActionCircuit
// via the ProofSystemBackend. Safe for concurrent use from multiple goroutines.
type ActionProver struct {
	prepared *prepared.Prover
}

// NewActionProver creates a new ActionProver over already-prepared public parameters.
func NewActionProver(p *prepared.Prover) *ActionProver {
	return &ActionProver{prepared: p}
}

// Prove generates a proof for the given ActionCircuit or PedersenActionCircuit
// assignment. The circuit and proving key for (snarkIn, migIn, out) are
// compiled/indexed on demand and cached in prepared.Prover.
func (p *ActionProver) Prove(assignment frontend.Circuit) ([]byte, error) {
	if p == nil || p.prepared == nil {
		return nil, errors.New("action prover: prepared prover is nil")
	}
	var snarkIn, migIn, out int
	var actionCircuit *circuit.ActionCircuit
	switch a := assignment.(type) {
	case *circuit.ActionCircuit:
		if a == nil {
			return nil, errors.New("action prover: nil ActionCircuit assignment")
		}
		snarkIn, migIn, out = len(a.CommitmentsIn), len(a.MigValueHashIn), len(a.CommitmentsOut)
		actionCircuit = a
	case *circuit.PedersenActionCircuit:
		if a == nil {
			return nil, errors.New("action prover: nil PedersenActionCircuit assignment")
		}
		snarkIn, migIn, out = len(a.CommitmentsInX), len(a.MigValueCommitInX), len(a.CommitmentsOutX)
	default:
		return nil, errors.Errorf("action prover: unsupported assignment type %T", assignment)
	}
	cs, pk, err := p.prepared.ActionCircuitAndKey(snarkIn, migIn, out)
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: preparing circuit/key failed")
	}

	var w witness.Witness
	if actionCircuit != nil && p.prepared.PP().Curve == ecc.BN254 {
		if dw, ok := buildBN254ActionWitness(actionCircuit); ok {
			defer clear(dw.vec)
			w = dw
		}
	}
	if w == nil {
		w, err = frontend.NewWitness(assignment, p.prepared.PP().Curve.ScalarField())
		if err != nil {
			return nil, errors.Wrapf(err, "action prover: witness construction failed")
		}
	}

	proof, err := p.prepared.Backend().Prove(cs, pk, w)
	if err != nil {
		return nil, errors.Wrapf(err, "action prover: proof generation failed")
	}

	return proof, nil
}

// NewBN254PublicWitness wraps a BN254 public fr.Vector in a zero-reflection
// witness.Witness, avoiding frontend.NewWitness's reflection/schema walk on
// the verifier hot path.
func NewBN254PublicWitness(vec fr.Vector) witness.Witness {
	return &bn254VectorWitness{vec: vec, nbPublic: len(vec)}
}

// bn254VectorWitness is a zero-reflection witness.Witness backed directly by
// a BN254 fr.Vector, bypassing frontend.NewWitness's reflect/schema walk.
type bn254VectorWitness struct {
	vec      fr.Vector
	nbPublic int
}

func (w *bn254VectorWitness) Vector() any { return w.vec }

func (w *bn254VectorWitness) Public() (witness.Witness, error) {
	pub := make(fr.Vector, w.nbPublic)
	copy(pub, w.vec[:w.nbPublic])

	return &bn254VectorWitness{vec: pub, nbPublic: w.nbPublic}, nil
}

func (w *bn254VectorWitness) toGnarkWitness() (witness.Witness, error) {
	gw, err := witness.New(ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}
	ch := make(chan any, len(w.vec))
	for i := range w.vec {
		ch <- w.vec[i]
	}
	close(ch)
	if err := gw.Fill(w.nbPublic, len(w.vec)-w.nbPublic, ch); err != nil {
		return nil, err
	}

	return gw, nil
}

func (w *bn254VectorWitness) WriteTo(out io.Writer) (int64, error) {
	gw, err := w.toGnarkWitness()
	if err != nil {
		return 0, err
	}

	return gw.WriteTo(out)
}

func (w *bn254VectorWitness) ReadFrom(in io.Reader) (int64, error) {
	return 0, errors.New("bn254VectorWitness: ReadFrom unsupported")
}

func (w *bn254VectorWitness) MarshalBinary() ([]byte, error) {
	gw, err := w.toGnarkWitness()
	if err != nil {
		return nil, err
	}

	return gw.MarshalBinary()
}

func (w *bn254VectorWitness) UnmarshalBinary([]byte) error {
	return errors.New("bn254VectorWitness: UnmarshalBinary unsupported")
}

func (w *bn254VectorWitness) ToJSON(s *schema.Schema) ([]byte, error) {
	gw, err := w.toGnarkWitness()
	if err != nil {
		return nil, err
	}

	return gw.ToJSON(s)
}

func (w *bn254VectorWitness) FromJSON(*schema.Schema, []byte) error {
	return errors.New("bn254VectorWitness: FromJSON unsupported")
}

func (w *bn254VectorWitness) Fill(int, int, <-chan any) error {
	return errors.New("bn254VectorWitness: Fill unsupported")
}

func setFrFromVar(dst *fr.Element, v frontend.Variable) bool {
	switch x := v.(type) {
	case *big.Int:
		if x == nil {
			return false
		}
		dst.SetBigInt(x)
	case big.Int:
		dst.SetBigInt(&x)
	case fr.Element:
		*dst = x
	case *fr.Element:
		if x == nil {
			return false
		}
		*dst = *x
	case uint64:
		dst.SetUint64(x)
	case int:
		dst.SetInt64(int64(x))
	case int64:
		dst.SetInt64(x)
	case uint:
		dst.SetUint64(uint64(x))
	case uint32:
		dst.SetUint64(uint64(x))
	case int32:
		dst.SetInt64(int64(x))
	case []byte:
		dst.SetBytes(x)
	default:
		return false
	}

	return true
}

// buildBN254ActionWitness builds the BN254 fr.Vector for ActionCircuit in the
// exact field traversal order used by gnark's schema.Walk (public fields first,
// then secret fields), without reflection.
func buildBN254ActionWitness(a *circuit.ActionCircuit) (*bn254VectorWitness, bool) {
	nbPub := len(a.CommitmentsIn) + len(a.MigValueHashIn) + len(a.CommitmentsOut) + 4
	nbSec := len(a.InValues) + len(a.InRandomness) + len(a.MigValues) + len(a.MigSalts) + len(a.OutValues) + len(a.OutRandomness) + 2
	vec := make(fr.Vector, nbPub+nbSec)
	idx := 0
	putSlice := func(xs []frontend.Variable) bool {
		for _, v := range xs {
			if !setFrFromVar(&vec[idx], v) {
				return false
			}
			idx++
		}

		return true
	}
	putOne := func(v frontend.Variable) bool {
		if !setFrFromVar(&vec[idx], v) {
			return false
		}
		idx++

		return true
	}

	// Public fields in struct declaration order:
	if !putSlice(a.CommitmentsIn) ||
		!putSlice(a.MigValueHashIn) ||
		!putSlice(a.CommitmentsOut) ||
		!putOne(a.TypeCommitment) ||
		!putOne(a.PublicValueDelta) ||
		!putOne(a.ActionHashHi) ||
		!putOne(a.ActionHashLo) {
		clear(vec)

		return nil, false
	}

	// Secret fields in struct declaration order:
	if !putSlice(a.InValues) ||
		!putSlice(a.InRandomness) ||
		!putSlice(a.MigValues) ||
		!putSlice(a.MigSalts) ||
		!putSlice(a.OutValues) ||
		!putSlice(a.OutRandomness) ||
		!putOne(a.TokenType) ||
		!putOne(a.TypeRandomness) {
		clear(vec)

		return nil, false
	}

	return &bn254VectorWitness{vec: vec, nbPublic: nbPub}, true
}
