/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cfabtokenv1 implements the tokengen command that generates the public parameters of the
// cfabtoken (cfabtoken.v1) token driver.
package cfabtokenv1

import (
	"fmt"
	"os"
	"path/filepath"

	cdriver "github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/driver"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/cfabtoken/nogh/v1/setup"
	"github.com/LFDT-Panurus/panurus/cmd/tokengen/cobra/pp/common"
	"github.com/LFDT-Panurus/panurus/token/core"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
	"github.com/spf13/cobra"
)

// DriverName is the name of the cfabtoken driver.
const DriverName = "cfabtoken"

// DefaultPrecision is the quantity precision used when none is specified.
const DefaultPrecision = 64

// DriverIdentifier is the identifier of the cfabtoken v1 driver (cfabtoken.v1).
var DriverIdentifier = string(core.DriverIdentifier(DriverName, 1))

// GeneratorArgs defines the arguments of the cfabtoken public parameters generator.
type GeneratorArgs struct {
	// OutputDir is the directory to output the generated file.
	OutputDir string
	// Issuers is the list of issuer MSP directories containing the issuer certificate.
	Issuers []string
	// Auditors is the list of auditor MSP directories containing the auditor certificate.
	Auditors []string
	// OwnerRoots lists the PEM files of the x509 owner root CAs. At least one is required:
	// the driver rejects public parameters without owner roots.
	OwnerRoots []string
	// OwnerIntermediates lists the PEM files of the x509 owner intermediate CAs.
	OwnerIntermediates []string
	// Precision is the token quantity precision, at most 64.
	Precision uint64
	// Version overrides the version number put in the public parameters. Zero means 1.
	Version uint32
	// Extras lists extra data entries in key=path format.
	Extras []string
	// LegacyDLogPPPath is an optional path to serialized ZKAT-DLOG (zkatdlognogh.v1) public parameters
	// to embed so that cfabtoken can spend or upgrade comm tokens from that generation.
	LegacyDLogPPPath string
}

// Cmd returns the Cobra command that generates cfabtoken public parameters.
func Cmd() *cobra.Command {
	genArgs := &GeneratorArgs{}
	c := &cobra.Command{
		Use:   DriverIdentifier,
		Short: "Gen cfabtoken public parameters.",
		Long:  `Generates cfabtoken (committed fabtoken) public parameters.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errors.New("trailing args detected")
			}
			cmd.SilenceUsage = true
			if _, err := Gen(genArgs); err != nil {
				return errors.Wrap(err, "failed to generate public parameters")
			}

			return nil
		},
	}
	flags := c.Flags()
	flags.StringVarP(&genArgs.OutputDir, "output", "o", ".", "output folder")
	flags.StringSliceVarP(&genArgs.Auditors, "auditors", "a", nil, "list of auditor MSP directories containing the auditor certificate")
	flags.StringSliceVarP(&genArgs.Issuers, "issuers", "s", nil, "list of issuer MSP directories containing the issuer certificate")
	flags.StringSliceVarP(&genArgs.OwnerRoots, "owner-roots", "r", nil, "list of PEM files of the x509 owner root CAs (at least one)")
	flags.StringSliceVarP(&genArgs.OwnerIntermediates, "owner-intermediates", "i", nil, "list of PEM files of the x509 owner intermediate CAs")
	flags.Uint64VarP(&genArgs.Precision, "precision", "p", DefaultPrecision, "token quantity precision (at most 64)")
	flags.Uint32VarP(&genArgs.Version, "version", "v", 0, "overrides the version number put in the public params")
	flags.StringArrayVarP(&genArgs.Extras, "extra", "x", []string{}, "extra data in key=path format, where path is a file whose content is stored under key")
	flags.StringVar(&genArgs.LegacyDLogPPPath, "legacy-dlog-pp", "", "optional path to serialized ZKAT-DLOG public parameters for comm token compatibility")

	return c
}

// Gen generates the public parameters, writes them to cfabtokenv<version>_pp.json in the output
// directory, and returns the serialized public parameters.
func Gen(args *GeneratorArgs) ([]byte, error) {
	if args == nil {
		return nil, errors.New("nil generator arguments")
	}
	ver := setup.ProtocolV1
	if args.Version != 0 {
		ver = driver.TokenDriverVersion(args.Version)
	}
	pp, err := setup.WithVersion(args.Precision, ver)
	if err != nil {
		return nil, errors.Wrap(err, "failed setting up public parameters")
	}
	if len(args.Auditors) > 1 {
		return nil, errors.Errorf("cfabtoken supports at most one auditor, got [%d]", len(args.Auditors))
	}
	if err := common.SetupIssuersAndAuditors(pp, args.Auditors, args.Issuers); err != nil {
		return nil, err
	}
	extras, err := common.LoadExtras(args.Extras)
	if err != nil {
		return nil, errors.Wrap(err, "failed loading extras")
	}
	pp.ExtraData = extras

	roots, err := common.LoadCertificates(args.OwnerRoots)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to load owner roots")
	}
	intermediates, err := common.LoadCertificates(args.OwnerIntermediates)
	if err != nil {
		return nil, errors.WithMessage(err, "failed to load owner intermediates")
	}
	if err := cdriver.SetOwnerCAs(pp, roots, intermediates); err != nil {
		return nil, err
	}
	if args.LegacyDLogPPPath != "" {
		legacyRaw, err := os.ReadFile(args.LegacyDLogPPPath)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to read legacy ZKAT-DLOG public parameters from [%s]", args.LegacyDLogPPPath)
		}
		pp.LegacyDLogPublicParams = legacyRaw
	}

	if err := pp.Validate(); err != nil {
		return nil, errors.Wrap(err, "failed to validate public parameters")
	}
	if len(pp.Issuers()) == 0 {
		fmt.Println("WARNING: no issuers specified. The public parameters allow anyone to create tokens.")
	}
	raw, err := pp.Serialize()
	if err != nil {
		return nil, errors.Wrap(err, "failed serializing public parameters")
	}
	path := filepath.Join(args.OutputDir, fmt.Sprintf("cfabtokenv%d_pp.json", ver))
	if err := os.WriteFile(path, raw, 0644); err != nil {
		return nil, errors.Wrap(err, "failed writing public parameters to file")
	}

	return raw, nil
}
