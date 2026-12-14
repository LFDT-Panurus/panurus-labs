/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package validator

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	snarktoken "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/token"
)

// decodedSpend is the canonical decoding of one SpendDescription's public bytes.
// For a regular SNARK spend, Commitment is set and ValueHash is nil.
// For a ZKAT-DLOG migration spend, ValueHash is set and CommitmentBytes holds
// the 96-byte Pedersen X||Y read from the ledger token.
type decodedSpend struct {
	Commitment      *big.Int
	ValueHash       *big.Int
	ValueHashBytes  []byte
	CommitmentBytes []byte
}

// decodedOutput is the OutputDescription equivalent.
type decodedOutput struct {
	Commitment      *big.Int
	CommitmentBytes []byte
	RecipientBytes  []byte
}

// decodeScalar decodes b as a canonical element of the scalar field of curve:
// exactly the field's byte width, big-endian, strictly below the modulus.
func decodeScalar(curve ecc.ID, b []byte) (*big.Int, error) {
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

func decodeFields(curve ecc.ID, fields ...namedField) error {
	for _, f := range fields {
		v, err := decodeScalar(curve, f.raw)
		if err != nil {
			return errors.Wrapf(err, "validator: %s not canonical", f.name)
		}
		*f.dst = v
	}

	return nil
}

type namedField struct {
	name string
	raw  []byte
	dst  **big.Int
}

func decodeSpendDescription(i int, d snarktoken.SpendDescription, curve ecc.ID) (decodedSpend, error) {
	out := decodedSpend{
		CommitmentBytes: d.CommitmentIn,
	}
	if err := decodeFields(curve,
		namedField{"input CommitmentIn", d.CommitmentIn, &out.Commitment},
	); err != nil {
		return decodedSpend{}, errors.Wrapf(err, "input %d", i)
	}

	return out, nil
}

func decodeOutputDescription(j int, d snarktoken.OutputDescription, curve ecc.ID) (decodedOutput, error) {
	out := decodedOutput{
		CommitmentBytes: d.CommitmentOut,
		RecipientBytes:  d.Recipient,
	}
	if err := decodeFields(curve,
		namedField{"output CommitmentOut", d.CommitmentOut, &out.Commitment},
	); err != nil {
		return decodedOutput{}, errors.Wrapf(err, "output %d", j)
	}

	return out, nil
}

func decodeAllSpends(inputs []snarktoken.SpendDescription, curve ecc.ID) ([]decodedSpend, error) {
	out := make([]decodedSpend, len(inputs))
	for i, d := range inputs {
		ds, err := decodeSpendDescription(i, d, curve)
		if err != nil {
			return nil, err
		}
		out[i] = ds
	}

	return out, nil
}

func decodeAllOutputs(outputs []snarktoken.OutputDescription, curve ecc.ID) ([]decodedOutput, error) {
	out := make([]decodedOutput, len(outputs))
	for j, d := range outputs {
		do, err := decodeOutputDescription(j, d, curve)
		if err != nil {
			return nil, err
		}
		out[j] = do
	}

	return out, nil
}
