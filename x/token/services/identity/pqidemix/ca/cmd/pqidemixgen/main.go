/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// pqidemixgen generates issuer keys and signer configurations for the pqidemix
// (post-quantum anonymous credential) identity service.
//
//	pqidemixgen ca-keygen    -out DIR [-force]
//	pqidemixgen signerconfig -ca DIR -out DIR -eid EID -ou OU [-role ROLE] [-rh RH] [-alg mldsa65|mldsa44] [-force]
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ca"
)

func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func parseAlg(name string) (uint8, error) {
	switch name {
	case "mldsa65":
		return ca.AlgMLDSA65, nil
	case "mldsa44":
		return ca.AlgMLDSA44, nil
	default:
		return 0, errors.Errorf("unsupported ephemeral algorithm %q (expected mldsa65 or mldsa44)", name)
	}
}

func checkNoOverwrite(force bool, paths ...string) error {
	if force {
		return nil
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return errors.Errorf("refusing to overwrite existing file [%s] without -force", p)
		} else if !os.IsNotExist(err) {
			return errors.Wrapf(err, "failed to stat [%s]", p)
		}
	}

	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: pqidemixgen ca-keygen|signerconfig [flags]")
	}
	switch args[0] {
	case "ca-keygen":
		fs := flag.NewFlagSet("ca-keygen", flag.ContinueOnError)
		out := fs.String("out", "", "output directory")
		force := fs.Bool("force", false, "overwrite existing issuer keys")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errors.Errorf("unexpected positional arguments: %v", fs.Args())
		}
		if *out == "" {
			return errors.New("-out is required")
		}
		if err := checkNoOverwrite(*force,
			filepath.Join(*out, ca.ExtraPathElement, ca.ConfigFileIssuerPublicKey),
			filepath.Join(*out, ca.ExtraPathElement, ca.ConfigFileIssuerSecretKey),
		); err != nil {
			return err
		}
		sk, pk, err := ca.NewIssuerKey()
		if err != nil {
			return err
		}
		defer wipe(sk)

		return ca.WriteIssuerKeys(*out, sk, pk)
	case "signerconfig":
		fs := flag.NewFlagSet("signerconfig", flag.ContinueOnError)
		caDir := fs.String("ca", "", "issuer directory (from ca-keygen)")
		out := fs.String("out", "", "output directory")
		eid := fs.String("eid", "", "enrollment id")
		ou := fs.String("ou", "", "organizational unit")
		role := fs.String("role", "member", "role")
		rh := fs.String("rh", "", "revocation handle (random if empty)")
		alg := fs.String("alg", "mldsa65", "ephemeral signature algorithm (mldsa65 or mldsa44)")
		force := fs.Bool("force", false, "overwrite existing signer configuration")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return errors.Errorf("unexpected positional arguments: %v", fs.Args())
		}
		if *caDir == "" || *out == "" || *eid == "" || *ou == "" {
			return errors.New("-ca, -out, -eid and -ou are required")
		}
		algID, err := parseAlg(*alg)
		if err != nil {
			return err
		}
		if err := checkNoOverwrite(*force,
			filepath.Join(*out, ca.ConfigDirUser, ca.ConfigFileSignerFull),
			filepath.Join(*out, ca.ConfigDirUser, ca.ConfigFileSigner),
		); err != nil {
			return err
		}
		if *rh == "" {
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			*rh = hex.EncodeToString(b)
		}
		sk, pk, err := ca.ReadIssuerKeys(*caDir)
		if err != nil {
			return err
		}
		defer wipe(sk)
		signer, err := ca.IssueSignerConfigWithAlg(sk, pk, ca.Profile128, algID, *ou, *role, *eid, *rh)
		if err != nil {
			return err
		}
		defer wipe(signer.Sk)
		// the public key is needed to load the wallet, copy it next to the signer
		if err := ca.WriteIssuerKeys(*out, nil, pk); err != nil {
			return err
		}
		// SignerConfigFull has the secrets; SignerConfig is the verify-only (remote) version
		if err := ca.WriteSignerConfig(*out, signer, true); err != nil {
			return err
		}
		remote := *signer
		remote.Sk = nil

		return ca.WriteSignerConfig(*out, &remote, false)
	default:
		return errors.Errorf("unknown command %q", args[0])
	}
}
