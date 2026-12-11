/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cfabtokenv1

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testdataDir = filepath.Join("..", "..", "..", "testdata")
	issuerDir   = filepath.Join(testdataDir, "issuers", "msp")
	auditorDir  = filepath.Join(testdataDir, "auditors", "msp")
)

func writeCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "owner-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	return path
}

// TestGen checks the generated public parameters, and that the owner roots are required.
func TestGen(t *testing.T) {
	ca := writeCA(t)

	t.Run("success", func(t *testing.T) {
		out := t.TempDir()
		raw, err := Gen(&GeneratorArgs{
			OutputDir:  out,
			Issuers:    []string{issuerDir},
			Auditors:   []string{auditorDir},
			OwnerRoots: []string{ca},
			Precision:  16,
		})
		require.NoError(t, err)
		fileRaw, err := os.ReadFile(filepath.Join(out, "cfabtokenv1_pp.json"))
		require.NoError(t, err)
		assert.Equal(t, raw, fileRaw)

		pp, err := setup.NewPublicParamsFromBytes(raw, setup.DriverName, setup.ProtocolV1)
		require.NoError(t, err)
		assert.Equal(t, uint64(16), pp.Precision())
		assert.Len(t, pp.Issuers(), 1)
		assert.Len(t, pp.Auditors(), 1)
		_, err = cdriver.OwnerCAsFromPP(pp)
		require.NoError(t, err)
	})

	t.Run("with legacy dlog pp", func(t *testing.T) {
		out := t.TempDir()
		dlogPPPath := filepath.Join(testdataDir, "zkatdlognoghv1_pp.json")
		raw, err := Gen(&GeneratorArgs{
			OutputDir:        out,
			Issuers:          []string{issuerDir},
			Auditors:         []string{auditorDir},
			OwnerRoots:       []string{ca},
			Precision:        64,
			LegacyDLogPPPath: dlogPPPath,
		})
		require.NoError(t, err)
		pp, err := setup.NewPublicParamsFromBytes(raw, setup.DriverName, setup.ProtocolV1)
		require.NoError(t, err)
		legacy, err := pp.LegacyDLog()
		require.NoError(t, err)
		assert.NotNil(t, legacy.PP)
		assert.NotEmpty(t, legacy.Hash)
	})

	t.Run("no owner roots", func(t *testing.T) {
		_, err := Gen(&GeneratorArgs{OutputDir: t.TempDir(), Issuers: []string{issuerDir}, Precision: 16})
		require.Error(t, err)
	})

	t.Run("nil args", func(t *testing.T) {
		_, err := Gen(nil)
		require.Error(t, err)
	})
}
