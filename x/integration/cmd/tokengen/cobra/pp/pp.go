/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package pp builds the labs tokengen pp command tree. It extends the Panurus
// gen and update commands with zkatsnark.v1 and cfabtoken.v1 and replaces pp print.
package pp

import (
	"github.com/LFDT-Panurus/panurus-labs/x/integration/cmd/tokengen/cobra/pp/cfabtokenv1"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/cmd/tokengen/cobra/pp/printpp"
	"github.com/LFDT-Panurus/panurus-labs/x/integration/cmd/tokengen/cobra/pp/zkatsnarkv1"
	panuruspp "github.com/LFDT-Panurus/panurus/cmd/tokengen/cobra/pp"
	"github.com/spf13/cobra"
)

// GenCmd returns the Panurus gen command extended with zkatsnark.v1 and cfabtoken.v1.
func GenCmd() *cobra.Command {
	cmd := panuruspp.GenCmd()
	cmd.AddCommand(zkatsnarkv1.Cmd())
	cmd.AddCommand(cfabtokenv1.Cmd())

	return cmd
}

// UpdateCmd returns the Panurus update command extended with zkatsnark.v1.
func UpdateCmd() *cobra.Command {
	cmd := panuruspp.UpdateCmd()
	cmd.AddCommand(zkatsnarkv1.UpdateCmd())

	return cmd
}

// UtilsCmd returns the pp utilities command with the labs print.
func UtilsCmd() *cobra.Command {
	return utilsCobraCommand
}

var utilsCobraCommand = func() *cobra.Command {
	c := &cobra.Command{
		Use:   "pp",
		Short: "Public parameters utils.",
		Long:  `Public parameters utility commands`,
	}
	c.AddCommand(printpp.Cmd())

	return c
}()
