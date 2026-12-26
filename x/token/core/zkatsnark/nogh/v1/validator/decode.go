/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/edwards"
	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/params"
	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

// decodedSpend is the canonical decoding of one SpendDescription's public bytes.
// For a regular SNARK spend, Commitment (and CommitmentY for Pedersen) is set
// and ValueHash is nil. For a ZKAT-DLOG migration spend, ValueHash (and
// ValueHashY for Pedersen) is set and CommitmentBytes holds the 96-byte
// Pedersen X||Y read from the ledger token.
type decodedSpend struct {
	Commitment      *big.Int
	CommitmentY     *big.Int
	ValueHash       *big.Int
	ValueHashY      *big.Int
	ValueHashBytes  []byte
	CommitmentBytes []byte
}

// decodedOutput is the OutputDescription equivalent.
type decodedOutput struct {
	Commitment      *big.Int
	CommitmentY     *big.Int
	CommitmentBytes []byte
	RecipientBytes  []byte
}

func resolveScheme(scheme []string) string {
	if len(scheme) > 0 && scheme[0] != "" {
		return scheme[0]
	}

	return params.DefaultCommitmentScheme
}

// decodeScalar decodes b as a canonical element of the scalar field of curve:
// exactly the field's byte width, big-endian, strictly below the modulus.
func decodeScalar(curve ecc.ID, b []byte) (*big.Int, error) {
	if curve == ecc.UNKNOWN {
		if _, err := snarkhash.UnmarshalGoldilocks4Canonical(b); err != nil {
			return nil, errors.Wrapf(ErrInvalidEncoding, "%s", err)
		}

		return new(big.Int).SetBytes(b), nil
	}
	mod := curve.ScalarField()
	if want := (mod.BitLen() + 7) / 8; len(b) != want {
		return nil, errors.Wrapf(ErrInvalidEncoding, "expected %d bytes, got %d", want, len(b))
	}
	v := new(big.Int).SetBytes(b)
	if v.Cmp(mod) >= 0 {
		return nil, errors.Wrapf(ErrInvalidEncoding, "value not canonical for curve %s", curve)
	}

	return v, nil
}

// decodeRandomness validates a wire-format randomness/opening scalar according
// to (curve, scheme). For Goldilocks SHA-256 schemes ("sha256", "sha256-compact"),
// randomness is an arbitrary 32-byte value (matching GoldilocksBytes32FromBytes);
// for all other schemes it is a canonical scalar field element.
func decodeRandomness(curve ecc.ID, scheme string, b []byte) error {
	if curve == ecc.UNKNOWN && (scheme == params.CommitmentSHA256 || scheme == params.CommitmentSHA256Compact) {
		if len(b) != 32 {
			return errors.Wrapf(ErrInvalidEncoding, "expected 32-byte SHA-256 randomness, got %d", len(b))
		}

		return nil
	}
	_, err := decodeScalar(curve, b)

	return err
}

// decodeCommitment decodes a wire commitment according to scheme: a 32-byte
// canonical scalar for hash schemes, or a 64-byte on-curve twisted Edwards
// point X || Y for "pedersen".
func decodeCommitment(curve ecc.ID, scheme string, b []byte) (*big.Int, *big.Int, error) {
	if curve == ecc.UNKNOWN && (scheme == params.CommitmentSHA256 || scheme == params.CommitmentSHA256Compact) {
		if len(b) != 32 {
			return nil, nil, errors.Wrapf(ErrInvalidEncoding, "expected 32-byte SHA-256 commitment, got %d", len(b))
		}

		return new(big.Int).SetBytes(b), nil, nil
	}
	if params.IsPedersen(scheme) {
		es, err := edwards.ForCurve(curve)
		if err != nil {
			return nil, nil, errors.Wrapf(ErrInvalidEncoding, "%s", err)
		}
		x, y, err := es.CheckPointBytes(b)
		if err != nil {
			return nil, nil, errors.Wrapf(ErrInvalidEncoding, "%s", err)
		}

		return x, y, nil
	}
	v, err := decodeScalar(curve, b)
	if err != nil {
		return nil, nil, err
	}

	return v, nil, nil
}

func decodeSpendDescription(i int, d snarktoken.SpendDescription, curve ecc.ID, scheme ...string) (decodedSpend, error) {
	out := decodedSpend{
		CommitmentBytes: d.CommitmentIn,
	}
	x, y, err := decodeCommitment(curve, resolveScheme(scheme), d.CommitmentIn)
	if err != nil {
		return decodedSpend{}, errors.Wrapf(err, "input %d: validator: input CommitmentIn not canonical", i)
	}
	out.Commitment = x
	out.CommitmentY = y

	return out, nil
}

func decodeOutputDescription(j int, d snarktoken.OutputDescription, curve ecc.ID, scheme ...string) (decodedOutput, error) {
	out := decodedOutput{
		CommitmentBytes: d.CommitmentOut,
		RecipientBytes:  d.Recipient,
	}
	x, y, err := decodeCommitment(curve, resolveScheme(scheme), d.CommitmentOut)
	if err != nil {
		return decodedOutput{}, errors.Wrapf(err, "output %d: validator: output CommitmentOut not canonical", j)
	}
	out.Commitment = x
	out.CommitmentY = y

	return out, nil
}

func decodeAllSpends(inputs []snarktoken.SpendDescription, curve ecc.ID, scheme ...string) ([]decodedSpend, error) {
	out := make([]decodedSpend, len(inputs))
	for i, d := range inputs {
		ds, err := decodeSpendDescription(i, d, curve, scheme...)
		if err != nil {
			return nil, err
		}
		out[i] = ds
	}

	return out, nil
}

func decodeAllOutputs(outputs []snarktoken.OutputDescription, curve ecc.ID, scheme ...string) ([]decodedOutput, error) {
	out := make([]decodedOutput, len(outputs))
	for j, d := range outputs {
		do, err := decodeOutputDescription(j, d, curve, scheme...)
		if err != nil {
			return nil, err
		}
		out[j] = do
	}

	return out, nil
}
