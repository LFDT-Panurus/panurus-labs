/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package token

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	snarkactions "github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/protos-go/v1/actions"
)

// BalanceProof carries the single monolithic ActionCircuit SNARK proof for an
// action, proving note openings, range checks, type homogeneity, value
// conservation, and action-hash binding.
type BalanceProof struct {
	Proof []byte // ZK proof for ActionCircuit
}

// Validate performs a structural self-check on a BalanceProof.
func (b *BalanceProof) Validate() error {
	if b == nil {
		return errors.New("BalanceProof must not be nil")
	}
	if len(b.Proof) == 0 {
		return errors.New("BalanceProof.Proof must not be empty")
	}

	return nil
}

func (b *BalanceProof) toProto() *snarkactions.BalanceProof {
	if b == nil {
		return nil
	}

	return &snarkactions.BalanceProof{
		BalanceProof: b.Proof,
	}
}

func balanceProofFromProto(pb *snarkactions.BalanceProof) *BalanceProof {
	if pb == nil {
		return nil
	}

	return &BalanceProof{
		Proof: pb.BalanceProof,
	}
}
