/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package pp_test

import (
	"bytes"
	"math"
	"strconv"
	"testing"

	mathlib "github.com/IBM/mathlib"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/proto"
	"github.com/stretchr/testify/require"

	snarkpp "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/pp"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/pp"
	pp3 "github.com/LFDT-Panurus/panurus/token/core/common/encoding/pp"
	"github.com/LFDT-Panurus/panurus/token/driver"
	pp2 "github.com/LFDT-Panurus/panurus/token/driver/protos-go/v1/pp"
)

// defaultValidPP returns a valid, fully-initialised PublicParams that passes
// Validate() without running a real trusted setup (no circuit keys required).
func defaultValidPP() *pp.PublicParams {
	return pp.DefaultPublicParams()
}

func TestPublicParams_TokenDriverName(t *testing.T) {
	p := defaultValidPP()
	require.Equal(t, driver.TokenDriverName("zkatsnark"), p.TokenDriverName())
}

func TestPublicParams_TokenDriverVersion(t *testing.T) {
	p := defaultValidPP()
	require.Equal(t, driver.TokenDriverVersion(1), p.TokenDriverVersion())
}

func TestPublicParams_TokenDataHiding_AlwaysTrue(t *testing.T) {
	p := defaultValidPP()
	require.True(t, p.TokenDataHiding(), "zkatsnark always hides token data by construction")
}

func TestPublicParams_GraphHiding_ReflectsField(t *testing.T) {
	p := defaultValidPP()
	p.GraphHidingEnabled = false
	require.False(t, p.GraphHiding())

	p.GraphHidingEnabled = true
	require.True(t, p.GraphHiding())
}

func TestPublicParams_MaxTokenValue_MaxBits32(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = 32
	require.Equal(t, uint64((1<<32)-1), p.MaxTokenValue())
}

func TestPublicParams_MaxTokenValue_MaxBits1(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = 1
	require.Equal(t, uint64(1), p.MaxTokenValue())
}

func TestPublicParams_MaxTokenValue_MaxBits64_FallsBackToMax(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = 64 // degenerate: falls back to ^uint64(0)
	require.Equal(t, ^uint64(0), p.MaxTokenValue())
}

func TestPublicParams_MaxTokenValue_MaxBitsZero_FallsBackToMax(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = 0
	require.Equal(t, ^uint64(0), p.MaxTokenValue())
}

func TestPublicParams_MaxTokenValue_NegativeMaxBits_FallsBackToMax(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = -1
	require.Equal(t, ^uint64(0), p.MaxTokenValue())
}

func TestPublicParams_CertificationDriver(t *testing.T) {
	p := defaultValidPP()
	p.CertifierID = "some-certifier"
	require.Equal(t, "some-certifier", p.CertificationDriver())
}

func TestPublicParams_Auditors(t *testing.T) {
	p := defaultValidPP()
	p.AuditorIdentities = []driver.Identity{[]byte("auditor1"), []byte("auditor2")}
	require.Len(t, p.Auditors(), 2)
}

func TestPublicParams_Issuers(t *testing.T) {
	p := defaultValidPP()
	p.IssuerIdentities = []driver.Identity{[]byte("issuer1")}
	require.Len(t, p.Issuers(), 1)
}

func TestPublicParams_Precision(t *testing.T) {
	p := defaultValidPP()
	p.PrecisionValue = 8
	require.Equal(t, uint64(8), p.Precision())
}

func TestPublicParams_Extras(t *testing.T) {
	p := defaultValidPP()
	require.Nil(t, p.Extras()) // DefaultPublicParams does not set extras
}

// ── Mutation helpers ──────────────────────────────────────────────────────────

func TestPublicParams_AddIssuer(t *testing.T) {
	p := defaultValidPP()
	initial := len(p.Issuers())
	p.AddIssuer([]byte("new-issuer"))
	require.Len(t, p.Issuers(), initial+1)
	require.Equal(t, driver.Identity([]byte("new-issuer")), p.Issuers()[initial])
}

func TestPublicParams_AddAuditor(t *testing.T) {
	p := defaultValidPP()
	p.AddAuditor([]byte("new-auditor"))
	require.Len(t, p.Auditors(), 1)
	require.Equal(t, driver.Identity([]byte("new-auditor")), p.Auditors()[0])
}

func TestPublicParams_SetIssuers(t *testing.T) {
	p := defaultValidPP()
	p.AddIssuer([]byte("old"))
	newList := []driver.Identity{[]byte("a"), []byte("b")}
	p.SetIssuers(newList)
	require.Equal(t, newList, p.Issuers())
}

func TestPublicParams_SetAuditors(t *testing.T) {
	p := defaultValidPP()
	p.AddAuditor([]byte("old"))
	newList := []driver.Identity{[]byte("x")}
	require.NoError(t, p.SetAuditors(newList))
	require.Equal(t, newList, p.Auditors())
}

func TestPublicParams_String_NonEmpty(t *testing.T) {
	s := defaultValidPP().String()
	require.NotEmpty(t, s)
	require.Contains(t, s, "zkatsnark")
}

func TestPublicParams_Validate_DefaultParams_OK(t *testing.T) {
	require.NoError(t, defaultValidPP().Validate())
}

func TestPublicParams_Validate_EmptyLabel(t *testing.T) {
	p := defaultValidPP()
	p.Label = ""
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_ZeroSchemeVersion(t *testing.T) {
	p := defaultValidPP()
	p.SchemeVersion = 0
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_BadProofSystem(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "badvalue"
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_PlonkAndPlonkFRIAccepted_Groth16Rejected(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "groth16"
	require.Error(t, p.Validate())
	p.ProofSystem = "plonk"
	require.NoError(t, p.Validate())
	p.ProofSystem = "plonkfri"
	p.Curve = ecc.BN254
	require.NoError(t, p.Validate())
}

func TestPublicParams_Validate_MaxBitsBounds(t *testing.T) {
	for _, bits := range []int{1, 32, 64} {
		p := defaultValidPP()
		p.MaxBits = bits
		require.NoError(t, p.Validate(), "MaxBits %d", bits)
	}
	// 65 and above would break the uint64 value domain; ~243 would let value
	// sums wrap the Edwards subgroup order and inflate the supply.
	for _, bits := range []int{65, 128, 243, 254} {
		p := defaultValidPP()
		p.MaxBits = bits
		require.Error(t, p.Validate(), "MaxBits %d", bits)
	}
}

func TestPublicParams_Validate_PlonkFRI(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "plonkfri"
	p.Curve = ecc.BN254
	require.NoError(t, p.Validate())

	// plonkfri exists only for bn254 (crypto/internal/plonkfri/bn254)
	p.Curve = ecc.BLS12_381
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_HyperPlonk(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "hyperplonk"
	p.Curve = ecc.BN254
	require.NoError(t, p.Validate())

	// hyperplonk exists only for bn254 (crypto/internal/hyperplonk/bn254)
	p.Curve = ecc.BLS12_381
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_HyperPlonkJohnson(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "hyperplonk-johnson"
	p.Curve = ecc.BN254
	require.NoError(t, p.Validate())

	// hyperplonk-johnson exists only for bn254 (crypto/internal/hyperplonk/bn254)
	p.Curve = ecc.BLS12_381
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_HyperPlonkCapacity(t *testing.T) {
	p := defaultValidPP()
	p.ProofSystem = "hyperplonk-capacity"
	p.Curve = ecc.BN254
	require.NoError(t, p.Validate())

	// hyperplonk-capacity exists only for bn254 (crypto/internal/hyperplonk/bn254)
	p.Curve = ecc.BLS12_381
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_UnsupportedCurve(t *testing.T) {
	p := defaultValidPP()
	p.Curve = ecc.BN254              // BN254 is actually accepted, so use something else
	require.NoError(t, p.Validate()) // BN254 is valid per code

	p.Curve = ecc.BLS12_377 // not in the allowed set
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_ZeroMaxBits(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = 0
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_NegativeMaxBits(t *testing.T) {
	p := defaultValidPP()
	p.MaxBits = -5
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_EmptyIdemixKeys(t *testing.T) {
	p := defaultValidPP()
	p.IdemixIssuerPublicKeys = nil
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_NilIdemixKeyInSlice(t *testing.T) {
	p := defaultValidPP()
	p.IdemixIssuerPublicKeys = []*pp.IdemixIssuerPublicKey{nil}
	require.Error(t, p.Validate())
}

func TestPublicParams_Validate_EmptyIdemixPublicKey(t *testing.T) {
	p := defaultValidPP()
	p.IdemixIssuerPublicKeys = []*pp.IdemixIssuerPublicKey{
		{PublicKey: nil, Curve: mathlib.BN254},
	}
	require.Error(t, p.Validate())
}

// ── Serialize / Deserialize round-trip ────────────────────────────────────────

func TestPublicParams_SerializeDeserialize_RoundTrip(t *testing.T) {
	orig := defaultValidPP()

	raw, err := orig.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, raw)

	got, err := pp.DeserializePublicParams(raw)
	require.NoError(t, err)

	// Spot-check key fields rather than require.Equal on the whole struct
	// (circuit keys are empty in DefaultPublicParams, so the comparison is safe).
	require.Equal(t, orig.Label, got.Label)
	require.Equal(t, orig.SchemeVersion, got.SchemeVersion)
	require.Equal(t, orig.ProofSystem, got.ProofSystem)
	require.Equal(t, orig.MaxBits, got.MaxBits)
	require.Equal(t, orig.PrecisionValue, got.PrecisionValue)
}

func TestPublicParams_DeserializePublicParams_GarbageBytes_Error(t *testing.T) {
	_, err := pp.DeserializePublicParams([]byte("this is not valid protobuf"))
	require.Error(t, err)
}

func TestPublicParams_DeserializePublicParams_EmptyBytes_Error(t *testing.T) {
	_, err := pp.DeserializePublicParams([]byte{})
	require.Error(t, err)
}

func TestPublicParams_DeserializePublicParams_RejectsTruncatedCurvesAndWrongIdentifier(t *testing.T) {
	orig := defaultValidPP()
	raw, err := orig.Serialize()
	require.NoError(t, err)

	container, err := pp3.Unmarshal(raw)
	require.NoError(t, err)

	t.Run("curve_uint64_truncation", func(t *testing.T) {
		pb := &snarkpp.PublicParameters{}
		require.NoError(t, proto.Unmarshal(container.Raw, pb))
		pb.Curve = uint64(ecc.BLS12_381) + (1 << 16)
		b, err := proto.Marshal(pb)
		require.NoError(t, err)
		wrapped, err := pp3.Marshal(&pp2.PublicParameters{Identifier: container.Identifier, Raw: b})
		require.NoError(t, err)
		_, err = pp.DeserializePublicParams(wrapped)
		require.Error(t, err)
	})

	t.Run("idemix_curve_out_of_range", func(t *testing.T) {
		pb := &snarkpp.PublicParameters{}
		require.NoError(t, proto.Unmarshal(container.Raw, pb))
		pb.IdemixIssuerPublicKeys[0].CurveId = math.MaxUint64
		b, err := proto.Marshal(pb)
		require.NoError(t, err)
		wrapped, err := pp3.Marshal(&pp2.PublicParameters{Identifier: container.Identifier, Raw: b})
		require.NoError(t, err)
		_, err = pp.DeserializePublicParams(wrapped)
		require.Error(t, err)
	})

	t.Run("wrong_container_identifier", func(t *testing.T) {
		wrapped, err := pp3.Marshal(&pp2.PublicParameters{Identifier: "zkatdlog.v1", Raw: container.Raw})
		require.NoError(t, err)
		_, err = pp.DeserializePublicParams(wrapped)
		require.Error(t, err)
	})
}

// ── Hash ──────────────────────────────────────────────────────────────────────

func TestPublicParams_Hash_Deterministic(t *testing.T) {
	p := defaultValidPP()
	h1, err := p.Hash()
	require.NoError(t, err)
	h2, err := p.Hash()
	require.NoError(t, err)
	require.Equal(t, h1, h2, "Hash must be deterministic for identical params")
}

func TestPublicParams_Hash_ChangesWithMutation(t *testing.T) {
	p1 := defaultValidPP()
	p2 := defaultValidPP()
	p2.Label = "zkatsnark-mutated"

	h1, err := p1.Hash()
	require.NoError(t, err)
	h2, err := p2.Hash()
	require.NoError(t, err)

	require.False(t, bytes.Equal(h1[:], h2[:]), "Hash must differ after mutating Label")
}

func TestPublicParams_CommitmentScheme_ValidateAndRoundTrip(t *testing.T) {
	for _, hf := range []string{"poseidon2", "mimc", "sha256", "sha3", "keccak256", "pedersen"} {
		t.Run(hf, func(t *testing.T) {
			p := defaultValidPP()
			p.CommitmentScheme = hf
			require.NoError(t, p.Validate())

			raw, err := p.Serialize()
			require.NoError(t, err)

			// Verify wire backward compatibility: default poseidon2 is omitted on the wire.
			container, err := pp3.Unmarshal(raw)
			require.NoError(t, err)
			pb := &snarkpp.PublicParameters{}
			require.NoError(t, proto.Unmarshal(container.Raw, pb))
			if hf == "poseidon2" {
				require.Empty(t, pb.CommitmentScheme)
			} else {
				require.Equal(t, hf, pb.CommitmentScheme)
			}

			got, err := pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			require.Equal(t, hf, got.CommitmentScheme)
			require.Contains(t, got.String(), "commitmentScheme="+hf)
		})
	}

	for _, bad := range []string{"", "md5", "POSEIDON2", "blake2b"} {
		t.Run("invalid_"+bad, func(t *testing.T) {
			p := defaultValidPP()
			p.CommitmentScheme = bad
			require.Error(t, p.Validate())
		})
	}
}

func TestPublicParams_UseLookups_ValidateAndRoundTrip(t *testing.T) {
	// Default UseLookups=false is omitted on the wire (byte-for-byte compatible).
	t.Run("default_false_omitted_on_wire", func(t *testing.T) {
		p := defaultValidPP()
		require.False(t, p.UseLookups)
		require.NoError(t, p.Validate())
		require.Contains(t, p.String(), "useLookups=false")

		raw, err := p.Serialize()
		require.NoError(t, err)

		container, err := pp3.Unmarshal(raw)
		require.NoError(t, err)
		pb := &snarkpp.PublicParameters{}
		require.NoError(t, proto.Unmarshal(container.Raw, pb))
		require.False(t, pb.UseLookups)

		// Field 19 varint tag is (19 << 3) | 0 = 0x98, 0x01; when false it is omitted.
		pTrue := defaultValidPP()
		pTrue.UseLookups = true
		rawTrue, err := pTrue.Serialize()
		require.NoError(t, err)
		require.Greater(t, len(rawTrue), len(raw), "UseLookups=true must encode on the wire while false is omitted")

		got, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.False(t, got.UseLookups)
	})

	// Supported proof systems accept UseLookups=true and round-trip cleanly.
	for _, tc := range []struct {
		name        string
		proofSystem string
		curve       ecc.ID
	}{
		{name: "plonk_bls12_381", proofSystem: "plonk", curve: ecc.BLS12_381},
		{name: "plonk_bn254", proofSystem: "plonk", curve: ecc.BN254},
		{name: "hyperplonk_bn254", proofSystem: "hyperplonk", curve: ecc.BN254},
		{name: "hyperplonk_johnson_bn254", proofSystem: "hyperplonk-johnson", curve: ecc.BN254},
		{name: "hyperplonk_capacity_bn254", proofSystem: "hyperplonk-capacity", curve: ecc.BN254},
	} {
		t.Run("supported_"+tc.name, func(t *testing.T) {
			p := defaultValidPP()
			p.ProofSystem = tc.proofSystem
			p.Curve = tc.curve
			p.CommitmentScheme = "sha256"
			p.UseLookups = true
			require.NoError(t, p.Validate())
			require.Contains(t, p.String(), "useLookups=true")

			raw, err := p.Serialize()
			require.NoError(t, err)

			container, err := pp3.Unmarshal(raw)
			require.NoError(t, err)
			pb := &snarkpp.PublicParameters{}
			require.NoError(t, proto.Unmarshal(container.Raw, pb))
			require.True(t, pb.UseLookups)

			got, err := pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			require.True(t, got.UseLookups)
			require.Equal(t, tc.proofSystem, got.ProofSystem)
		})
	}

	// plonkfri does not support api.Commit / BSB22 lookup tables and must reject UseLookups=true.
	t.Run("rejected_plonkfri", func(t *testing.T) {
		p := defaultValidPP()
		p.ProofSystem = "plonkfri"
		p.Curve = ecc.BN254
		p.UseLookups = true
		err := p.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "UseLookups")

		// Deserializing a plonkfri payload with UseLookups=true must also fail validation.
		raw, err := p.Serialize()
		require.NoError(t, err)
		_, err = pp.DeserializePublicParams(raw)
		require.Error(t, err)
	})
}

func TestPublicParams_NativeLookups_ValidateAndRoundTrip(t *testing.T) {
	// Default NativeLookups=false is omitted on the wire (byte-for-byte compatible).
	t.Run("default_false_omitted_on_wire", func(t *testing.T) {
		p := defaultValidPP()
		p.ProofSystem = "hyperplonk"
		p.Curve = ecc.BN254
		require.False(t, p.NativeLookups)
		require.NoError(t, p.Validate())
		require.Contains(t, p.String(), "nativeLookups=false")

		raw, err := p.Serialize()
		require.NoError(t, err)

		container, err := pp3.Unmarshal(raw)
		require.NoError(t, err)
		pb := &snarkpp.PublicParameters{}
		require.NoError(t, proto.Unmarshal(container.Raw, pb))
		require.False(t, pb.NativeLookups)

		// Field 20 varint tag is (20 << 3) | 0 = 0xa0, 0x01; when false it is omitted.
		pTrue := defaultValidPP()
		pTrue.ProofSystem = "hyperplonk"
		pTrue.Curve = ecc.BN254
		pTrue.NativeLookups = true
		rawTrue, err := pTrue.Serialize()
		require.NoError(t, err)
		require.Greater(t, len(rawTrue), len(raw), "NativeLookups=true must encode on the wire while false is omitted")

		got, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.False(t, got.NativeLookups)
	})

	// Supported proof systems accept NativeLookups=true and round-trip cleanly.
	for _, tc := range []struct {
		name        string
		proofSystem string
	}{
		{name: "hyperplonk_bn254", proofSystem: "hyperplonk"},
		{name: "hyperplonk_johnson_bn254", proofSystem: "hyperplonk-johnson"},
		{name: "hyperplonk_capacity_bn254", proofSystem: "hyperplonk-capacity"},
	} {
		t.Run("supported_"+tc.name, func(t *testing.T) {
			p := defaultValidPP()
			p.ProofSystem = tc.proofSystem
			p.Curve = ecc.BN254
			p.CommitmentScheme = "sha256"
			p.NativeLookups = true
			require.NoError(t, p.Validate())
			require.Contains(t, p.String(), "nativeLookups=true")

			raw, err := p.Serialize()
			require.NoError(t, err)

			container, err := pp3.Unmarshal(raw)
			require.NoError(t, err)
			pb := &snarkpp.PublicParameters{}
			require.NoError(t, proto.Unmarshal(container.Raw, pb))
			require.True(t, pb.NativeLookups)

			got, err := pp.DeserializePublicParams(raw)
			require.NoError(t, err)
			require.True(t, got.NativeLookups)
			require.Equal(t, tc.proofSystem, got.ProofSystem)
		})
	}

	// plonk and plonkfri do not support native LogUp-GKR lookups and must reject NativeLookups=true.
	for _, tc := range []struct {
		name        string
		proofSystem string
		curve       ecc.ID
	}{
		{name: "plonk_bls12_381", proofSystem: "plonk", curve: ecc.BLS12_381},
		{name: "plonk_bn254", proofSystem: "plonk", curve: ecc.BN254},
		{name: "plonkfri_bn254", proofSystem: "plonkfri", curve: ecc.BN254},
	} {
		t.Run("rejected_"+tc.name, func(t *testing.T) {
			p := defaultValidPP()
			p.ProofSystem = tc.proofSystem
			p.Curve = tc.curve
			p.NativeLookups = true
			err := p.Validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), "NativeLookups")

			// Deserializing a payload with NativeLookups=true for an unsupported proof system must also fail validation.
			raw, err := p.Serialize()
			require.NoError(t, err)
			_, err = pp.DeserializePublicParams(raw)
			require.Error(t, err)
		})
	}

	// NativeLookups and UseLookups are mutually exclusive.
	for _, ps := range []string{"hyperplonk", "hyperplonk-johnson", "hyperplonk-capacity"} {
		t.Run("rejected_mutually_exclusive_"+ps, func(t *testing.T) {
			p := defaultValidPP()
			p.ProofSystem = ps
			p.Curve = ecc.BN254
			p.UseLookups = true
			p.NativeLookups = true
			err := p.Validate()
			require.Error(t, err)
			require.Contains(t, err.Error(), "mutually exclusive")

			raw, err := p.Serialize()
			require.NoError(t, err)
			_, err = pp.DeserializePublicParams(raw)
			require.Error(t, err)
		})
	}
}

func TestPublicParams_WHIRLogInvRate_ValidateAndRoundTrip(t *testing.T) {
	// Default WHIRLogInvRate=0 is omitted on the wire.
	t.Run("default_zero_omitted_on_wire", func(t *testing.T) {
		p := defaultValidPP()
		p.ProofSystem = "hyperplonk-johnson"
		p.Curve = ecc.BN254
		require.Zero(t, p.WHIRLogInvRate)
		require.NoError(t, p.Validate())

		raw, err := p.Serialize()
		require.NoError(t, err)

		p1 := *p
		p1.WHIRLogInvRate = 1
		raw1, err := p1.Serialize()
		require.NoError(t, err)
		require.Greater(t, len(raw1), len(raw), "non-zero WHIRLogInvRate must encode on the wire while 0 is omitted")

		got, err := pp.DeserializePublicParams(raw)
		require.NoError(t, err)
		require.Zero(t, got.WHIRLogInvRate)
	})

	// Supported proof systems accept WHIRLogInvRate in {1, 2, 3}.
	for _, ps := range []string{"hyperplonk", "hyperplonk-johnson", "hyperplonk-capacity"} {
		for _, rate := range []int{1, 2, 3} {
			t.Run("supported_"+ps+"_rate_"+strconv.Itoa(rate), func(t *testing.T) {
				p := defaultValidPP()
				p.ProofSystem = ps
				p.Curve = ecc.BN254
				p.WHIRLogInvRate = rate
				require.NoError(t, p.Validate())

				raw, err := p.Serialize()
				require.NoError(t, err)
				got, err := pp.DeserializePublicParams(raw)
				require.NoError(t, err)
				wantRate := rate
				if rate == 3 {
					// Default rate 3 canonicalizes to 0 on the wire so 0 and 3
					// produce identical serializations and PublicParams.Hash().
					wantRate = 0
					p0 := *p
					p0.WHIRLogInvRate = 0
					raw0, err := p0.Serialize()
					require.NoError(t, err)
					require.Equal(t, raw0, raw)
				}
				require.Equal(t, wantRate, got.WHIRLogInvRate)
			})
		}
		for _, bad := range []int{-1, 4, 10} {
			t.Run("out_of_range_"+ps+"_rate_"+strconv.Itoa(bad), func(t *testing.T) {
				p := defaultValidPP()
				p.ProofSystem = ps
				p.Curve = ecc.BN254
				p.WHIRLogInvRate = bad
				err := p.Validate()
				require.Error(t, err)
				require.Contains(t, err.Error(), "WHIRLogInvRate")
			})
		}
	}

	// plonk and plonkfri must reject non-zero WHIRLogInvRate.
	for _, tc := range []struct {
		name        string
		proofSystem string
		curve       ecc.ID
	}{
		{name: "plonk_bls12_381", proofSystem: "plonk", curve: ecc.BLS12_381},
		{name: "plonk_bn254", proofSystem: "plonk", curve: ecc.BN254},
		{name: "plonkfri_bn254", proofSystem: "plonkfri", curve: ecc.BN254},
	} {
		t.Run("rejected_"+tc.name, func(t *testing.T) {
			for _, rate := range []int{1, 2, 3} {
				p := defaultValidPP()
				p.ProofSystem = tc.proofSystem
				p.Curve = tc.curve
				p.WHIRLogInvRate = rate
				err := p.Validate()
				require.Error(t, err)
				require.Contains(t, err.Error(), "WHIRLogInvRate")

				raw, err := p.Serialize()
				require.NoError(t, err)
				_, err = pp.DeserializePublicParams(raw)
				require.Error(t, err)
			}
		})
	}

	// Non-canonical wire encoding with WhirLogInvRate explicitly set to default 3
	// must be rejected on deserialize so there is a single canonical encoding.
	t.Run("reject_non_canonical_wire_rate_3", func(t *testing.T) {
		p := defaultValidPP()
		p.ProofSystem = "hyperplonk"
		p.Curve = ecc.BN254
		p.WHIRLogInvRate = 3
		raw, err := p.Serialize()
		require.NoError(t, err)

		container, err := pp3.Unmarshal(raw)
		require.NoError(t, err)
		pb := &snarkpp.PublicParameters{}
		require.NoError(t, proto.Unmarshal(container.Raw, pb))
		pb.WhirLogInvRate = 3
		container.Raw, err = proto.Marshal(pb)
		require.NoError(t, err)
		nonCanonRaw, err := pp3.Marshal(container)
		require.NoError(t, err)

		_, err = pp.DeserializePublicParams(nonCanonRaw)
		require.Error(t, err)
		require.Contains(t, err.Error(), "non-canonical")
	})
}
