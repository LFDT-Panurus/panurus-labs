/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package v1

import (
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

// splitUpgradeTotal splits total into values in [1, maxToken] that sum to total,
// failing if more than maxOutputs values are required.
func splitUpgradeTotal(total, maxToken uint64, maxOutputs int) ([]uint64, error) {
	if total == 0 || maxToken == 0 {
		return nil, errors.New("total and maxToken must be positive")
	}
	full := total / maxToken
	rem := total % maxToken
	count := full
	if rem > 0 {
		count++
	}
	if maxOutputs <= 0 || count > uint64(maxOutputs) {
		return nil, errors.Errorf("upgrade total [%d] requires [%d] outputs, exceeding limit [%d]", total, count, maxOutputs)
	}
	res := make([]uint64, 0, int(count)) // #nosec G115 -- count <= maxOutputs (int)
	for range full {
		res = append(res, maxToken)
	}
	if rem > 0 {
		res = append(res, rem)
	}

	return res, nil
}
