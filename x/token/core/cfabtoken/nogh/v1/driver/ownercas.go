/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"encoding/pem"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/token/services/identity/x509/crypto"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/errors"
)

const (
	// OwnerRootsKey is the key of the public parameters extra data that holds the x509 owner root CAs.
	// The value is a concatenation of PEM CERTIFICATE blocks.
	OwnerRootsKey = "x509_owner_roots"
	// OwnerIntermediatesKey is the key of the public parameters extra data that holds the
	// x509 owner intermediate CAs. The value is a concatenation of PEM CERTIFICATE blocks.
	OwnerIntermediatesKey = "x509_owner_intermediates"

	maxOwnerCAPEMLength = 1 << 20
)

// SetOwnerCAs stores the x509 owner CAs, one PEM certificate per entry, in the extra data of pp.
// All nodes read the owner CAs from the public parameters, so that validation is deterministic.
func SetOwnerCAs(pp *setup.PublicParams, roots, intermediates [][]byte) error {
	if pp == nil {
		return errors.New("nil public parameters")
	}
	if len(roots) == 0 {
		return errors.New("no x509 owner roots")
	}
	if _, err := crypto.NewOwnerCAs(roots, intermediates, nil); err != nil {
		return errors.Wrap(err, "invalid x509 owner CAs")
	}
	if pp.ExtraData == nil {
		pp.ExtraData = map[string][]byte{}
	}
	pp.ExtraData[OwnerRootsKey] = concat(roots)
	if len(intermediates) != 0 {
		pp.ExtraData[OwnerIntermediatesKey] = concat(intermediates)
	} else {
		delete(pp.ExtraData, OwnerIntermediatesKey)
	}

	return nil
}

// OwnerCAsFromPP returns the x509 owner CAs of pp. It fails if pp carries none.
func OwnerCAsFromPP(pp *setup.PublicParams) (*crypto.OwnerCAs, error) {
	if pp == nil {
		return nil, errors.New("nil public parameters")
	}
	roots, err := splitPEM(pp.ExtraData[OwnerRootsKey])
	if err != nil {
		return nil, errors.Wrap(err, "invalid x509 owner roots")
	}
	intermediates, err := splitPEM(pp.ExtraData[OwnerIntermediatesKey])
	if err != nil {
		return nil, errors.Wrap(err, "invalid x509 owner intermediates")
	}
	cas, err := crypto.NewOwnerCAs(roots, intermediates, nil)
	if err != nil {
		return nil, errors.Wrap(err, "invalid x509 owner CAs")
	}
	if cas == nil {
		return nil, errors.New("public parameters carry no x509 owner roots")
	}

	return cas, nil
}

func concat(items [][]byte) []byte {
	var out []byte
	for _, it := range items {
		if len(it) == 0 {
			continue
		}
		out = append(out, it...)
		if it[len(it)-1] != '\n' {
			out = append(out, '\n')
		}
	}

	return out
}

// splitPEM splits raw into PEM blocks, one entry per block. It rejects trailing bytes.
// Bytes before a block stay in its chunk; the strict certificate parser rejects them.
func splitPEM(raw []byte) ([][]byte, error) {
	if len(raw) > maxOwnerCAPEMLength {
		return nil, errors.Errorf("too long [%d]", len(raw))
	}
	var out [][]byte
	rest := raw
	for len(rest) != 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("invalid PEM data")
		}
		out = append(out, rest[:len(rest)-len(next)])
		rest = next
	}

	return out, nil
}
