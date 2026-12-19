/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package gadgets_test

import (
	"math"
	"math/big"
	"math/bits"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/circuit/gadgets/nativelookup"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/poseidon2"
)

type multiHashNativeLookupCircuit struct {
	Value          frontend.Variable
	TokenType      frontend.Variable
	Randomness     frontend.Variable
	Salt           frontend.Variable
	TypeRandomness frontend.Variable

	ExpectedNC frontend.Variable `gnark:",public"`
	ExpectedVH frontend.Variable `gnark:",public"`
	ExpectedTC frontend.Variable `gnark:",public"`

	HashOpts gadgets.HashOptions
}

func (c *multiHashNativeLookupCircuit) Define(api frontend.API) error {
	nc, err := gadgets.NoteCommitmentWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.Value, c.TokenType, c.Randomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(nc, c.ExpectedNC)

	vh, err := gadgets.ValueHashWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.Value, c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ExpectedVH)

	tc, err := gadgets.TypeCommitmentWithOptions(api, params.CommitmentSHA256, c.HashOpts, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.ExpectedTC)

	return nil
}

// assertAllLookupWiresReferenced verifies the critical soundness invariant that
// every Query.KeyVID and Query.ValVID in spec appears in at least one SCS
// constraint row (or is a public input wire) so that the solver populates
// solution.L/R/O and the permutation argument ties every lookup wire to the
// circuit.
func assertAllLookupWiresReferenced(t *testing.T, ccs constraint.ConstraintSystem, spec *nativelookup.Spec) {
	t.Helper()

	type sparseR1CSProvider interface {
		GetSparseR1CIterator() constraint.SparseR1CIterator
	}
	sp, ok := ccs.(sparseR1CSProvider)
	require.True(t, ok, "expected SCS constraint system implementing GetSparseR1CIterator")

	referenced := make(map[int]bool, ccs.GetNbPublicVariables()+ccs.GetNbConstraints()*3)
	for i := range ccs.GetNbPublicVariables() {
		referenced[i] = true
	}

	it := sp.GetSparseR1CIterator()
	for c := it.Next(); c != nil; c = it.Next() {
		if c.QL != 0 || c.QM != 0 {
			referenced[int(c.XA)] = true
		}
		if c.QR != 0 || c.QM != 0 {
			referenced[int(c.XB)] = true
		}
		if c.QO != 0 {
			referenced[int(c.XC)] = true
		}
	}

	unreferencedKeys := 0
	unreferencedVals := 0
	for i, q := range spec.Queries {
		if !referenced[q.KeyVID] {
			unreferencedKeys++
			if unreferencedKeys <= 5 {
				t.Errorf("query[%d] (table %d): KeyVID %d not referenced in any SCS constraint", i, q.TableID, q.KeyVID)
			}
		}
		if !referenced[q.ValVID] {
			unreferencedVals++
			if unreferencedVals <= 5 {
				t.Errorf("query[%d] (table %d): ValVID %d not referenced in any SCS constraint", i, q.TableID, q.ValVID)
			}
		}
	}
	require.Zero(t, unreferencedKeys, "all lookup KeyVIDs must appear in at least one SCS constraint")
	require.Zero(t, unreferencedVals, "all lookup ValVIDs must appear in at least one SCS constraint")
}

func TestHashGadgets_SHA256NativeLookupEquivalence(t *testing.T) {
	t.Parallel()

	curves := []ecc.ID{ecc.BN254, ecc.BLS12_381}
	for _, curve := range curves {
		t.Run(curve.String(), func(t *testing.T) {
			t.Parallel()

			suite, err := snarkhash.For(curve, params.CommitmentSHA256)
			require.NoError(t, err)

			col := nativelookup.NewCollector()
			cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, &multiHashNativeLookupCircuit{
				HashOpts: gadgets.HashOptions{NativeLookup: col},
			})
			require.NoError(t, err)
			require.Empty(t, cs.GetCommitments().CommitmentIndexes(),
				"native lookup SHA-256 must not emit api.Commit commitments")

			spec, err := col.Spec()
			require.NoError(t, err)
			require.NotEmpty(t, spec.Tables)
			require.NotEmpty(t, spec.Queries)

			assertAllLookupWiresReferenced(t, cs, spec)

			hintOpt := solver.OverrideHint(
				solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
				nativelookup.MakeSolverHint(spec),
			)

			zeroBytes := make([]byte, 32)
			oneBytes := make([]byte, 32)
			oneBytes[31] = 1
			randBytes1, err := suite.RandomFieldElement()
			require.NoError(t, err)
			randBytes2, err := suite.RandomFieldElement()
			require.NoError(t, err)
			randBytes3, err := suite.RandomFieldElement()
			require.NoError(t, err)

			type testCase struct {
				name           string
				val            uint64
				tokenType      string
				randomness     []byte
				salt           []byte
				typeRandomness []byte
			}
			cases := []testCase{
				{
					name:           "zeros",
					val:            0,
					tokenType:      "",
					randomness:     zeroBytes,
					salt:           zeroBytes,
					typeRandomness: zeroBytes,
				},
				{
					name:           "ones",
					val:            1,
					tokenType:      "A",
					randomness:     oneBytes,
					salt:           oneBytes,
					typeRandomness: oneBytes,
				},
				{
					name:           "max_uint64",
					val:            math.MaxUint64,
					tokenType:      "USD",
					randomness:     randBytes1,
					salt:           randBytes2,
					typeRandomness: randBytes3,
				},
				{
					name:           "random",
					val:            123456789,
					tokenType:      "EUR",
					randomness:     randBytes2,
					salt:           randBytes3,
					typeRandomness: randBytes1,
				},
			}

			for _, tc := range cases {
				ncBytes, err := suite.NoteCommitment(tc.val, tc.tokenType, tc.randomness)
				require.NoError(t, err)
				vhBytes, err := suite.ValueHashUint64(tc.val, tc.salt)
				require.NoError(t, err)
				tcBytes, err := suite.TypeCommitment(tc.tokenType, tc.typeRandomness)
				require.NoError(t, err)

				assignment := &multiHashNativeLookupCircuit{
					Value:          tc.val,
					TokenType:      new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tc.tokenType)),
					Randomness:     new(big.Int).SetBytes(tc.randomness),
					Salt:           new(big.Int).SetBytes(tc.salt),
					TypeRandomness: new(big.Int).SetBytes(tc.typeRandomness),
					ExpectedNC:     new(big.Int).SetBytes(ncBytes),
					ExpectedVH:     new(big.Int).SetBytes(vhBytes),
					ExpectedTC:     new(big.Int).SetBytes(tcBytes),
				}
				w, err := frontend.NewWitness(assignment, curve.ScalarField())
				require.NoError(t, err)

				_, err = cs.Solve(w, hintOpt)
				require.NoError(t, err, "case %s failed Solve", tc.name)

				// Tampered commitment must fail solving.
				bad := *assignment
				bad.ExpectedNC = new(big.Int).Add(new(big.Int).SetBytes(ncBytes), big.NewInt(1))
				badW, err := frontend.NewWitness(&bad, curve.ScalarField())
				require.NoError(t, err)
				_, err = cs.Solve(badW, hintOpt)
				require.Error(t, err, "case %s tampered witness must fail", tc.name)
			}
		})
	}
}

func TestHashGadgets_MutuallyExclusiveLookupOptions(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	_, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &singleTypeCommitCircuit{
		HashOpts: gadgets.HashOptions{
			UseLookups:   true,
			NativeLookup: col,
		},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mutually exclusive")
}

func TestHashGadgets_SHA256NativeLookupRowBudget(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &tenBlockSHA256Circuit{
		HashOpts: gadgets.HashOptions{NativeLookup: col},
	})
	require.NoError(t, err)
	require.Empty(t, cs.GetCommitments().CommitmentIndexes())

	spec, err := col.Spec()
	require.NoError(t, err)

	assertAllLookupWiresReferenced(t, cs, spec)

	nbPublic := cs.GetNbPublicVariables()
	nbSCS := cs.GetNbConstraints()
	nbLookups := len(spec.Queries)
	totalRows := nbPublic + nbSCS + nbLookups
	totalTableEntries := spec.TotalTableEntries()

	mu := bits.Len(uint(totalRows - 1))
	kT := bits.Len(uint(totalTableEntries - 1))

	t.Logf("10-block SHA-256 Native LogUp-GKR (BN254 SCS):")
	t.Logf("  nbPublic          = %d", nbPublic)
	t.Logf("  nbSCSConstraints  = %d", nbSCS)
	t.Logf("  nbLookups         = %d", nbLookups)
	t.Logf("  TotalRows         = %d (mu = %d, 2^mu = %d, headroom = %d)", totalRows, mu, 1<<uint(mu), (1<<uint(mu))-totalRows)
	t.Logf("  Tables            = %d, TotalTableEntries = %d (k_T = %d, 2^k_T = %d)", len(spec.Tables), totalTableEntries, kT, 1<<uint(kT))
	for _, tbl := range spec.Tables {
		t.Logf("    table[%d] %-24s entries=%d", tbl.ID, tbl.Name, len(tbl.Entries))
	}

	require.Less(t, totalRows, 1<<17, "10-block SHA-256 must fit in mu = 17 (2^17 = 131,072 rows)")
	require.LessOrEqual(t, totalTableEntries, 1<<15, "total table entries must fit in k_T <= 15 (2^15 = 32,768)")
}

type compactMultiHashCircuit struct {
	Value          frontend.Variable
	TokenType      frontend.Variable
	Randomness     frontend.Variable
	Salt           frontend.Variable
	TypeRandomness frontend.Variable

	ExpectedNC frontend.Variable `gnark:",public"`
	ExpectedVH frontend.Variable `gnark:",public"`
	ExpectedTC frontend.Variable `gnark:",public"`

	HashOpts gadgets.HashOptions
}

func (c *compactMultiHashCircuit) Define(api frontend.API) error {
	nc, err := gadgets.NoteCommitmentWithOptions(api, params.CommitmentSHA256Compact, c.HashOpts, c.Value, c.TokenType, c.Randomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(nc, c.ExpectedNC)

	vh, err := gadgets.ValueHashWithOptions(api, params.CommitmentSHA256Compact, c.HashOpts, c.Value, c.Salt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(vh, c.ExpectedVH)

	tc, err := gadgets.TypeCommitmentWithOptions(api, params.CommitmentSHA256Compact, c.HashOpts, c.TokenType, c.TypeRandomness)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.ExpectedTC)

	return nil
}

type fiveBlockCompactSHA256Circuit struct {
	InVal  [2]frontend.Variable
	InRnd  [2]frontend.Variable
	OutVal [2]frontend.Variable
	OutRnd [2]frontend.Variable
	Tok    frontend.Variable
	TypRnd frontend.Variable

	CmIn  [2]frontend.Variable `gnark:",public"`
	CmOut [2]frontend.Variable `gnark:",public"`
	CmTyp frontend.Variable    `gnark:",public"`

	HashOpts gadgets.HashOptions
}

func (c *fiveBlockCompactSHA256Circuit) Define(api frontend.API) error {
	opts := c.HashOpts
	opts.ValueBits = 32
	for i := range 2 {
		cm, err := gadgets.NoteCommitmentWithOptions(api, params.CommitmentSHA256Compact, opts, c.InVal[i], c.Tok, c.InRnd[i])
		if err != nil {
			return err
		}
		api.AssertIsEqual(cm, c.CmIn[i])
	}
	for j := range 2 {
		cm, err := gadgets.NoteCommitmentWithOptions(api, params.CommitmentSHA256Compact, opts, c.OutVal[j], c.Tok, c.OutRnd[j])
		if err != nil {
			return err
		}
		api.AssertIsEqual(cm, c.CmOut[j])
		api.AssertIsDifferent(c.OutVal[j], 0)
	}
	tc, err := gadgets.TypeCommitmentWithOptions(api, params.CommitmentSHA256Compact, opts, c.Tok, c.TypRnd)
	if err != nil {
		return err
	}
	api.AssertIsEqual(tc, c.CmTyp)

	return nil
}

func TestHashGadgets_SHA256CompactEquivalence(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name         string
		useLookups   bool
		nativeLookup bool
	}{
		{name: "plain"},
		{name: "bsb22_lookup", useLookups: true},
		{name: "native_lookup", nativeLookup: true},
	}

	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		for _, mode := range modes {
			t.Run(curve.String()+"/"+mode.name, func(t *testing.T) {
				t.Parallel()

				suite, err := snarkhash.For(curve, params.CommitmentSHA256Compact)
				require.NoError(t, err)

				var opts gadgets.HashOptions
				var col *nativelookup.Collector
				opts.UseLookups = mode.useLookups
				if mode.nativeLookup {
					col = nativelookup.NewCollector()
					opts.NativeLookup = col
				}

				cs, err := frontend.Compile(curve.ScalarField(), scs.NewBuilder, &compactMultiHashCircuit{
					HashOpts: opts,
				})
				require.NoError(t, err)

				var solveOpts []solver.Option
				if col != nil {
					require.Empty(t, cs.GetCommitments().CommitmentIndexes())
					spec, err := col.Spec()
					require.NoError(t, err)
					assertAllLookupWiresReferenced(t, cs, spec)
					solveOpts = append(solveOpts, solver.OverrideHint(
						solver.GetHintID(nativelookup.NativeLookupHintPlaceholder),
						nativelookup.MakeSolverHint(spec),
					))
				}

				zeroBytes := make([]byte, 32)
				oneBytes := make([]byte, 32)
				oneBytes[31] = 1
				randBytes1, err := suite.RandomFieldElement()
				require.NoError(t, err)
				randBytes2, err := suite.RandomFieldElement()
				require.NoError(t, err)
				randBytes3, err := suite.RandomFieldElement()
				require.NoError(t, err)

				cases := []struct {
					name           string
					val            uint64
					tokenType      string
					randomness     []byte
					salt           []byte
					typeRandomness []byte
				}{
					{"zeros", 0, "", zeroBytes, zeroBytes, zeroBytes},
					{"ones", 1, "A", oneBytes, oneBytes, oneBytes},
					{"max_uint64", math.MaxUint64, "USD", randBytes1, randBytes2, randBytes3},
					{"random", 123456789, "EUR", randBytes2, randBytes3, randBytes1},
				}

				for _, tc := range cases {
					ncBytes, err := suite.NoteCommitment(tc.val, tc.tokenType, tc.randomness)
					require.NoError(t, err)
					vhBytes, err := suite.ValueHashUint64(tc.val, tc.salt)
					require.NoError(t, err)
					tcBytes, err := suite.TypeCommitment(tc.tokenType, tc.typeRandomness)
					require.NoError(t, err)

					assignment := &compactMultiHashCircuit{
						Value:          tc.val,
						TokenType:      new(big.Int).SetBytes(poseidon2.TokenTypeBytes(tc.tokenType)),
						Randomness:     new(big.Int).SetBytes(tc.randomness),
						Salt:           new(big.Int).SetBytes(tc.salt),
						TypeRandomness: new(big.Int).SetBytes(tc.typeRandomness),
						ExpectedNC:     new(big.Int).SetBytes(ncBytes),
						ExpectedVH:     new(big.Int).SetBytes(vhBytes),
						ExpectedTC:     new(big.Int).SetBytes(tcBytes),
					}
					w, err := frontend.NewWitness(assignment, curve.ScalarField())
					require.NoError(t, err)
					_, err = cs.Solve(w, solveOpts...)
					require.NoError(t, err, "case %s failed Solve", tc.name)
				}
			})
		}
	}
}

func TestHashGadgets_SHA256CompactNativeLookupRowBudget(t *testing.T) {
	t.Parallel()

	col := nativelookup.NewCollector()
	cs, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &fiveBlockCompactSHA256Circuit{
		HashOpts: gadgets.HashOptions{NativeLookup: col},
	})
	require.NoError(t, err)
	require.Empty(t, cs.GetCommitments().CommitmentIndexes())

	spec, err := col.Spec()
	require.NoError(t, err)

	assertAllLookupWiresReferenced(t, cs, spec)

	nbPublic := cs.GetNbPublicVariables()
	nbSCS := cs.GetNbConstraints()
	nbLookups := len(spec.Queries)
	totalRows := nbPublic + nbSCS + nbLookups
	totalTableEntries := spec.TotalTableEntries()

	mu := bits.Len(uint(totalRows - 1))
	kT := bits.Len(uint(totalTableEntries - 1))

	t.Logf("5-block SHA-256 Compact Native LogUp-GKR (BN254 SCS):")
	t.Logf("  nbPublic          = %d", nbPublic)
	t.Logf("  nbSCSConstraints  = %d", nbSCS)
	t.Logf("  nbLookups         = %d", nbLookups)
	t.Logf("  TotalRows         = %d (mu = %d, 2^mu = %d, headroom = %d)", totalRows, mu, 1<<uint(mu), (1<<uint(mu))-totalRows)
	t.Logf("  Tables            = %d, TotalTableEntries = %d (k_T = %d, 2^k_T = %d)", len(spec.Tables), totalTableEntries, kT, 1<<uint(kT))
	for _, tbl := range spec.Tables {
		t.Logf("    table[%d] %-24s entries=%d", tbl.ID, tbl.Name, len(tbl.Entries))
	}

	require.LessOrEqual(t, totalRows, (1<<16)-3, "5-block compact SHA-256 must fit in mu = 16 with >= 3 random rows")
	require.LessOrEqual(t, totalTableEntries, 1<<14, "total table entries must fit in k_T <= 14 (2^14 = 16,384)")
}
