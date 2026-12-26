/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package prover

import (
	"crypto/rand"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	snarkhash "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/hash"
)

// curveCtx carries what witness construction needs to stay independent of the
// concrete curve and hash function: the byte-oriented commitment suite and the
// modulus of the circuit's native scalar field.
type curveCtx struct {
	id           ecc.ID
	hashFunction string
	suite        snarkhash.Suite
	modulus      *big.Int
}

func newCurveCtx(id ecc.ID, hashFunc string) (*curveCtx, error) {
	suite, err := snarkhash.For(id, hashFunc)
	if err != nil {
		return nil, errors.Wrapf(err, "prover: unsupported curve %s or hash function %q", id, hashFunc)
	}
	var mod *big.Int
	if id != ecc.UNKNOWN {
		mod = id.ScalarField()
	}

	return &curveCtx{id: id, hashFunction: hashFunc, suite: suite, modulus: mod}, nil
}

// fromBytes reduces arbitrary-length big-endian bytes into the scalar field.
func (c *curveCtx) fromBytes(b []byte) (*big.Int, error) {
	if len(b) == 0 {
		return nil, errors.New("prover: empty bytes for field element")
	}

	return new(big.Int).Mod(new(big.Int).SetBytes(b), c.modulus), nil
}

// canonical decodes b as a canonical (fully reduced) field element.
func (c *curveCtx) canonical(b []byte) (*big.Int, error) {
	v := new(big.Int).SetBytes(b)
	if len(b) != (c.modulus.BitLen()+7)/8 || v.Cmp(c.modulus) >= 0 {
		return nil, errors.Errorf("prover: non-canonical field element (%d bytes)", len(b))
	}

	return v, nil
}

// randomFieldElement returns a uniform field element in canonical 32-byte encoding.
func (c *curveCtx) randomFieldElement() ([]byte, error) {
	if c.id == ecc.UNKNOWN {
		return c.suite.RandomFieldElement()
	}
	v, err := rand.Int(rand.Reader, c.modulus)
	if err != nil {
		return nil, errors.Wrapf(err, "prover: field element generation failed")
	}

	return v.FillBytes(make([]byte, (c.modulus.BitLen()+7)/8)), nil
}
