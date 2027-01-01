/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package backend_test

import (
	"bytes"
	"math/big"
	"strconv"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	bn254cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/backend"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	hp "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/bn254"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

// hyperPlonkFixture holds a hyperplonk backend with keys set up for trivialCircuit.
type hyperPlonkFixture struct {
	b                backend.ProofSystemBackend
	cs               constraint.ConstraintSystem
	pkBytes, vkBytes []byte
	pk               *backend.ProvingKey
	vk               *backend.VerifyingKey
}

func newHyperPlonkFixture(tb testing.TB) *hyperPlonkFixture {
	tb.Helper()

	b, err := backend.NewProofSystemBackend("hyperplonk", ecc.BN254)
	require.NoError(tb, err)
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(tb, err)
	pkBytes, vkBytes, err := b.Setup(cs)
	require.NoError(tb, err)
	pk, err := b.NewProvingKey(pkBytes)
	require.NoError(tb, err)
	vk, err := b.NewVerifyingKey(vkBytes)
	require.NoError(tb, err)

	return &hyperPlonkFixture{b: b, cs: cs, pkBytes: pkBytes, vkBytes: vkBytes, pk: pk, vk: vk}
}

func TestNewProofSystemBackend_HyperPlonk(t *testing.T) {
	b, err := backend.NewProofSystemBackend("hyperplonk", ecc.BN254)
	require.NoError(t, err)
	require.NotNil(t, b)
}

func TestNewProofSystemBackend_HyperPlonk_RejectsOtherCurves(t *testing.T) {
	_, err := backend.NewProofSystemBackend("hyperplonk", ecc.BLS12_381)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "supports only curve")
}

func TestHyperPlonk_SetupProveVerify(t *testing.T) {
	f := newHyperPlonkFixture(t)

	w, err := frontend.NewWitness(&trivialCircuit{X: 42, Y: 42}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := f.b.Prove(f.cs, f.pk, w)
	require.NoError(t, err)
	require.NotEmpty(t, proof)

	pubW, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, f.b.Verify(f.vk, proof, pubW), "valid hyperplonk proof must verify")

	// the proof is bound to the public input
	wrong, err := frontend.NewWitness(&trivialCircuit{X: 1, Y: 43}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	wrongPub, err := wrong.Public()
	require.NoError(t, err)
	require.Error(t, f.b.Verify(f.vk, proof, wrongPub))
}

// TestHyperPlonk_SetupIsDeterministic: hyperplonk is transparent, so the same
// circuit must yield byte-identical keys on every setup.
func TestHyperPlonk_SetupIsDeterministic(t *testing.T) {
	f := newHyperPlonkFixture(t)

	pkBytes, vkBytes, err := f.b.Setup(f.cs)
	require.NoError(t, err)
	assert.Equal(t, f.pkBytes, pkBytes)
	assert.Equal(t, f.vkBytes, vkBytes)
}

func TestHyperPlonk_Prove_InvalidWitness(t *testing.T) {
	f := newHyperPlonkFixture(t)

	w, err := frontend.NewWitness(&trivialCircuit{X: 1, Y: 2}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	_, err = f.b.Prove(f.cs, f.pk, w)
	require.Error(t, err, "unsatisfied witness must not yield a proof")
}

func TestHyperPlonk_Verify_TamperedAndTruncatedProof(t *testing.T) {
	f := newHyperPlonkFixture(t)

	w, err := frontend.NewWitness(&trivialCircuit{X: 7, Y: 7}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := f.b.Prove(f.cs, f.pk, w)
	require.NoError(t, err)
	pubW, err := w.Public()
	require.NoError(t, err)

	// one byte in every step, at most about 2000 positions: a hyperplonk
	// verification takes milliseconds, so every 61st byte of a proof of
	// several hundred KiB would take minutes
	step := max(61, len(proof)/2000)
	for i := 0; i < len(proof); i += step {
		bad := append([]byte(nil), proof...)
		bad[i] ^= 0x01
		require.Error(t, f.b.Verify(f.vk, bad, pubW), "tampered byte %d accepted", i)
	}
	require.Error(t, f.b.Verify(f.vk, proof[:len(proof)/2], pubW))
	require.Error(t, f.b.Verify(f.vk, nil, pubW))
	require.Error(t, f.b.Verify(f.vk, []byte("garbage"), pubW))
}

// TestHyperPlonk_Verify_RejectsForeignPublicWitness checks that a public witness
// over a field other than bn254's is rejected with an error, not a panic, and
// before the proof is even decoded.
func TestHyperPlonk_Verify_RejectsForeignPublicWitness(t *testing.T) {
	fx := newHyperPlonkFixture(t)
	w, err := frontend.NewWitness(&trivialCircuit{X: 3, Y: 3}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := fx.b.Prove(fx.cs, fx.pk, w)
	require.NoError(t, err)

	foreign, err := frontend.NewWitness(&trivialCircuit{X: 3, Y: 3}, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
	require.NoError(t, err)
	err = fx.b.Verify(fx.vk, proof, foreign)
	require.ErrorIs(t, err, witness.ErrInvalidWitness)

	require.Error(t, fx.b.Verify(fx.vk, proof, nil))
}

// TestHyperPlonk_Verify_RejectsFullWitness checks that a full witness (public
// and secret values) passed as the public witness is rejected.
func TestHyperPlonk_Verify_RejectsFullWitness(t *testing.T) {
	fx := newHyperPlonkFixture(t)
	w, err := frontend.NewWitness(&trivialCircuit{X: 3, Y: 3}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := fx.b.Prove(fx.cs, fx.pk, w)
	require.NoError(t, err)

	err = fx.b.Verify(fx.vk, proof, w)
	require.ErrorContains(t, err, "wrong number of public inputs")
}

func TestHyperPlonk_Keys_CorruptBytes(t *testing.T) {
	f := newHyperPlonkFixture(t)

	_, err := f.b.NewVerifyingKey([]byte("garbage-vk"))
	require.Error(t, err)
	_, err = f.b.NewProvingKey([]byte("garbage-pk"))
	require.Error(t, err)

	bad := append([]byte(nil), f.pkBytes...)
	bad[len(bad)-1] ^= 0x01
	_, err = f.b.NewProvingKey(bad)
	require.Error(t, err, "a tampered proving key must not match its verifying key")
}

// TestHyperPlonk_RejectsForeignKeysAndConstraintSystems: mismatches must be
// errors, never gnark panics.
func TestHyperPlonk_RejectsForeignKeysAndConstraintSystems(t *testing.T) {
	f := newHyperPlonkFixture(t)

	w, err := frontend.NewWitness(&trivialCircuit{X: 42, Y: 42}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	pubW, err := w.Public()
	require.NoError(t, err)

	// a plonk key handed to the hyperplonk backend
	p, err := backend.NewProofSystemBackend("plonk", ecc.BN254)
	require.NoError(t, err)
	plonkPKBytes, plonkVKBytes, err := p.Setup(f.cs)
	require.NoError(t, err)
	plonkPK, err := p.NewProvingKey(plonkPKBytes)
	require.NoError(t, err)
	plonkVK, err := p.NewVerifyingKey(plonkVKBytes)
	require.NoError(t, err)

	_, err = f.b.Prove(f.cs, plonkPK, w)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plonk")
	require.Error(t, f.b.Verify(plonkVK, []byte("x"), pubW))

	// a hyperplonk key handed to the plonk backend
	_, err = p.Prove(f.cs, f.pk, w)
	require.Error(t, err)
	require.Error(t, p.Verify(f.vk, []byte("x"), pubW))

	// a plonkfri key handed to the hyperplonk backend, and the converse:
	// both systems are transparent and bn254-only, so only the key type
	// tells them apart
	fri, err := backend.NewProofSystemBackend("plonkfri", ecc.BN254)
	require.NoError(t, err)
	friPKBytes, friVKBytes, err := fri.Setup(f.cs)
	require.NoError(t, err)
	friPK, err := fri.NewProvingKey(friPKBytes)
	require.NoError(t, err)
	friVK, err := fri.NewVerifyingKey(friVKBytes)
	require.NoError(t, err)

	_, err = f.b.Prove(f.cs, friPK, w)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plonkfri")
	require.Error(t, f.b.Verify(friVK, []byte("x"), pubW))
	_, err = fri.Prove(f.cs, f.pk, w)
	require.Error(t, err)
	require.Error(t, fri.Verify(f.vk, []byte("x"), pubW))

	// nil keys
	_, err = f.b.Prove(f.cs, nil, w)
	require.Error(t, err)
	require.Error(t, f.b.Verify(nil, []byte("x"), pubW))

	// an R1CS (groth16-shaped) constraint system
	r1csCS, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &trivialCircuit{})
	require.NoError(t, err)
	_, _, err = f.b.Setup(r1csCS)
	require.Error(t, err)
	_, err = f.b.Prove(r1csCS, f.pk, w)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SparseR1CS")
}

func TestHyperPlonkJohnson_SetupProveVerifyAndCrossRegimeRejected(t *testing.T) {
	jb, err := backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BN254)
	require.NoError(t, err)
	_, err = backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BLS12_381)
	require.Error(t, err)

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(t, err)
	pkBytes, vkBytes, err := jb.Setup(cs)
	require.NoError(t, err)
	pk, err := jb.NewProvingKey(pkBytes)
	require.NoError(t, err)
	vk, err := jb.NewVerifyingKey(vkBytes)
	require.NoError(t, err)

	w, err := frontend.NewWitness(&trivialCircuit{X: 42, Y: 42}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := jb.Prove(cs, pk, w)
	require.NoError(t, err)
	pubW, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, jb.Verify(vk, proof, pubW))

	// Cross-regime rejection: unique-decoding backend must reject Johnson keys
	// both at deserialization and when passed pre-decoded.
	ud := newHyperPlonkFixture(t)
	_, err = ud.b.NewProvingKey(pkBytes)
	require.Error(t, err)
	_, err = ud.b.NewVerifyingKey(vkBytes)
	require.Error(t, err)
	_, err = jb.NewProvingKey(ud.pkBytes)
	require.Error(t, err)
	_, err = jb.NewVerifyingKey(ud.vkBytes)
	require.Error(t, err)
	_, err = ud.b.Prove(cs, pk, w)
	require.Error(t, err)
	require.Error(t, ud.b.Verify(vk, proof, pubW))

	// Trailing bytes must be rejected with ErrTrailingBytes.
	withTrailing := append(append([]byte(nil), proof...), 0x00)
	err = jb.Verify(vk, withTrailing, pubW)
	require.ErrorIs(t, err, backend.ErrTrailingBytes)

	// Concurrent Verify exercises the pooled ProofDecoder under -race.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			for range 4 {
				if err := jb.Verify(vk, proof, pubW); err != nil {
					errs <- err

					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

func TestHyperPlonkCapacity_SetupProveVerifyAndCrossRegimeRejected(t *testing.T) {
	cb, err := backend.NewProofSystemBackend("hyperplonk-capacity", ecc.BN254)
	require.NoError(t, err)
	_, err = backend.NewProofSystemBackend("hyperplonk-capacity", ecc.BLS12_381)
	require.Error(t, err)

	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(t, err)
	pkBytes, vkBytes, err := cb.Setup(cs)
	require.NoError(t, err)
	pk, err := cb.NewProvingKey(pkBytes)
	require.NoError(t, err)
	vk, err := cb.NewVerifyingKey(vkBytes)
	require.NoError(t, err)

	w, err := frontend.NewWitness(&trivialCircuit{X: 42, Y: 42}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof, err := cb.Prove(cs, pk, w)
	require.NoError(t, err)
	pubW, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, cb.Verify(vk, proof, pubW))

	// Cross-regime rejection: UniqueDecoding and Johnson backends must reject
	// Capacity keys both at deserialization and when passed pre-decoded.
	ud := newHyperPlonkFixture(t)
	jb, err := backend.NewProofSystemBackend("hyperplonk-johnson", ecc.BN254)
	require.NoError(t, err)
	for _, other := range []backend.ProofSystemBackend{ud.b, jb} {
		_, err = other.NewProvingKey(pkBytes)
		require.Error(t, err)
		_, err = other.NewVerifyingKey(vkBytes)
		require.Error(t, err)
		_, err = other.Prove(cs, pk, w)
		require.Error(t, err)
		require.Error(t, other.Verify(vk, proof, pubW))
	}
	_, err = cb.NewProvingKey(ud.pkBytes)
	require.Error(t, err)
	_, err = cb.NewVerifyingKey(ud.vkBytes)
	require.Error(t, err)

	// Trailing bytes must be rejected with ErrTrailingBytes.
	withTrailing := append(append([]byte(nil), proof...), 0x00)
	err = cb.Verify(vk, withTrailing, pubW)
	require.ErrorIs(t, err, backend.ErrTrailingBytes)
}

func TestHyperPlonk_CrossRateKeysRejectedInProveAndVerify(t *testing.T) {
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &trivialCircuit{})
	require.NoError(t, err)

	bRate1, err := backend.NewProofSystemBackendWithOptions("hyperplonk", ecc.BN254, backend.BackendOptions{WHIRLogInvRate: 1})
	require.NoError(t, err)
	bRate3, err := backend.NewProofSystemBackendWithOptions("hyperplonk", ecc.BN254, backend.BackendOptions{WHIRLogInvRate: 3})
	require.NoError(t, err)

	pkBytes1, vkBytes1, err := bRate1.Setup(cs)
	require.NoError(t, err)
	pk1, err := bRate1.NewProvingKey(pkBytes1)
	require.NoError(t, err)
	vk1, err := bRate1.NewVerifyingKey(vkBytes1)
	require.NoError(t, err)

	w, err := frontend.NewWitness(&trivialCircuit{X: 7, Y: 7}, ecc.BN254.ScalarField())
	require.NoError(t, err)
	proof1, err := bRate1.Prove(cs, pk1, w)
	require.NoError(t, err)
	pubW, err := w.Public()
	require.NoError(t, err)
	require.NoError(t, bRate1.Verify(vk1, proof1, pubW))

	// Pre-decoded rate-1 keys must be rejected by a rate-3 backend in both Prove and Verify.
	_, err = bRate3.Prove(cs, pk1, w)
	require.Error(t, err)
	require.Contains(t, err.Error(), "logInvRate")

	err = bRate3.Verify(vk1, proof1, pubW)
	require.Error(t, err)
	require.Contains(t, err.Error(), "logInvRate")
}

// FuzzHyperPlonkVerifyNoPanic fuzzes the hyperplonk key and proof decoders, which
// parse attacker-controlled bytes (public parameters and proofs on the wire).
// Beyond no-panic, it enforces a soundness oracle against the trusted fx.vk:
// no proofRaw may verify for both pubW (Y=3) and badPubW (Y=4), and the seed
// proof must verify for pubW and fail for badPubW.
func FuzzHyperPlonkVerifyNoPanic(f *testing.F) {
	fx := newHyperPlonkFixture(f)
	w, err := frontend.NewWitness(&trivialCircuit{X: 3, Y: 3}, ecc.BN254.ScalarField())
	require.NoError(f, err)
	proof, err := fx.b.Prove(fx.cs, fx.pk, w)
	require.NoError(f, err)
	pubW, err := w.Public()
	require.NoError(f, err)

	badW, err := frontend.NewWitness(&trivialCircuit{X: 4, Y: 4}, ecc.BN254.ScalarField())
	require.NoError(f, err)
	badPubW, err := badW.Public()
	require.NoError(f, err)

	f.Add(fx.vkBytes, proof)
	f.Add([]byte{}, []byte{})
	f.Add(fx.vkBytes[:len(fx.vkBytes)/2], proof[:len(proof)/2])
	f.Add([]byte("garbage"), []byte("garbage"))

	f.Fuzz(func(t *testing.T, vkRaw, proofRaw []byte) {
		if vk, err := fx.b.NewVerifyingKey(vkRaw); err == nil {
			require.NotNil(t, vk)
			_ = fx.b.Verify(vk, proofRaw, pubW)
		}
		errPub := fx.b.Verify(fx.vk, proofRaw, pubW)
		if bytes.Equal(proofRaw, proof) {
			require.NoError(t, errPub)
			require.Error(t, fx.b.Verify(fx.vk, proofRaw, badPubW))
		} else if errPub == nil {
			require.Error(t, fx.b.Verify(fx.vk, proofRaw, badPubW),
				"soundness violation: single proof verified for two distinct public witnesses")
		}
		if pk, err := fx.b.NewProvingKey(vkRaw); err == nil {
			require.NotNil(t, pk)
		}
	})
}

func TestHyperPlonk_FullSHA256ActionCircuit_PairedGateMu16(t *testing.T) {
	suite, err := snarkhash.For(ecc.BN254, params.CommitmentSHA256)
	require.NoError(t, err)

	for _, maxBits := range []int{32, 64} {
		t.Run("maxBits="+strconv.Itoa(maxBits), func(t *testing.T) {
			col := nativelookup.NewCollector()
			c := circuit.NewActionCircuit(2, 0, 2, maxBits, params.CommitmentSHA256)
			c.NativeLookup = col

			ccs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, c)
			require.NoError(t, err)
			spec, err := col.Spec()
			require.NoError(t, err)

			spr, ok := ccs.(*bn254cs.SparseR1CS)
			require.True(t, ok)

			pk, vk, err := hp.SetupWithOptions(spr, spec, hp.SetupOptions{
				Regime:     hp.Johnson,
				LogInvRate: 2,
			})
			require.NoError(t, err)

			t.Logf("full sha256 ActionCircuit(2,0,2,%d): mu=%d PairedGate=%v k_T=%d k_Q=%d nbSCS=%d nbLookups=%d",
				maxBits, vk.NumVars, vk.PairedGate, vk.LookupTableVars, vk.LookupQueryVars, ccs.GetNbConstraints(), len(spec.Queries))

			require.Equal(t, 16, vk.NumVars, "full sha256 2x2 ActionCircuit must pack into mu = 16")
			require.True(t, vk.PairedGate, "full sha256 2x2 ActionCircuit must enable PairedGate")
			require.Equal(t, 13, vk.LookupTableVars, "full sha256 must have k_T = 13")
			require.Equal(t, 15, vk.LookupQueryVars, "full sha256 must have k_Q = 15")

			rIn0, err := suite.RandomFieldElement()
			require.NoError(t, err)
			rIn1, err := suite.RandomFieldElement()
			require.NoError(t, err)
			rOut0, err := suite.RandomFieldElement()
			require.NoError(t, err)
			rOut1, err := suite.RandomFieldElement()
			require.NoError(t, err)
			rTyp, err := suite.RandomFieldElement()
			require.NoError(t, err)

			cmIn0, err := suite.NoteCommitment(100, "USD", rIn0)
			require.NoError(t, err)
			cmIn1, err := suite.NoteCommitment(50, "USD", rIn1)
			require.NoError(t, err)
			cmOut0, err := suite.NoteCommitment(70, "USD", rOut0)
			require.NoError(t, err)
			cmOut1, err := suite.NoteCommitment(80, "USD", rOut1)
			require.NoError(t, err)
			cmTyp, err := suite.TypeCommitment("USD", rTyp)
			require.NoError(t, err)

			assignment := &circuit.ActionCircuit{
				CommitmentsIn:    []frontend.Variable{new(big.Int).SetBytes(cmIn0), new(big.Int).SetBytes(cmIn1)},
				CommitmentsOut:   []frontend.Variable{new(big.Int).SetBytes(cmOut0), new(big.Int).SetBytes(cmOut1)},
				TypeCommitment:   new(big.Int).SetBytes(cmTyp),
				PublicValueDelta: 0,
				ActionHashHi:     1,
				ActionHashLo:     2,
				InValues:         []frontend.Variable{100, 50},
				InRandomness:     []frontend.Variable{new(big.Int).SetBytes(rIn0), new(big.Int).SetBytes(rIn1)},
				OutValues:        []frontend.Variable{70, 80},
				OutRandomness:    []frontend.Variable{new(big.Int).SetBytes(rOut0), new(big.Int).SetBytes(rOut1)},
				TokenType:        new(big.Int).SetBytes(poseidon2.TokenTypeBytes("USD")),
				TypeRandomness:   new(big.Int).SetBytes(rTyp),
				MaxBits:          maxBits,
				CommitmentScheme: params.CommitmentSHA256,
			}
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			require.NoError(t, err)
			pubW, err := w.Public()
			require.NoError(t, err)

			proof, err := hp.Prove(spr, pk, w)
			require.NoError(t, err)
			require.NoError(t, hp.Verify(proof, vk, pubW.Vector().(fr.Vector)))

			// Tampered public witness must be rejected.
			badAssignment := *assignment
			badAssignment.ActionHashLo = 3
			badW, err := frontend.NewWitness(&badAssignment, ecc.BN254.ScalarField())
			require.NoError(t, err)
			badPubW, err := badW.Public()
			require.NoError(t, err)
			require.Error(t, hp.Verify(proof, vk, badPubW.Vector().(fr.Vector)))
		})
	}
}
