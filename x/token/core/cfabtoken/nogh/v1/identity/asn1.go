/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package identity

import (
	"encoding/asn1"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

func marshalDER(v any) ([]byte, error) {
	raw, err := asn1.Marshal(v)
	if err != nil {
		return nil, errors.Wrap(err, "failed to marshal")
	}

	return raw, nil
}
