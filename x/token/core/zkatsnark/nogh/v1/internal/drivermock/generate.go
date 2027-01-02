/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package drivermock holds counterfeiter fakes for github.com/LFDT-Panurus/panurus/token/driver
// interfaces used by zkatsnark unit tests.
package drivermock

//go:generate counterfeiter -o configuration.go -fake-name Configuration github.com/LFDT-Panurus/panurus/token/driver.Configuration
//go:generate counterfeiter -o deserializer.go -fake-name Deserializer github.com/LFDT-Panurus/panurus/token/driver.Deserializer
//go:generate counterfeiter -o iw.go -fake-name IssuerWallet github.com/LFDT-Panurus/panurus/token/driver.IssuerWallet
//go:generate counterfeiter -o ledger.go -fake-name Ledger github.com/LFDT-Panurus/panurus/token/driver.Ledger
//go:generate counterfeiter -o pp.go -fake-name PublicParameters github.com/LFDT-Panurus/panurus/token/driver.PublicParameters
//go:generate counterfeiter -o qe.go -fake-name QueryEngine github.com/LFDT-Panurus/panurus/token/driver.QueryEngine
//go:generate counterfeiter -o signature_provider.go -fake-name SignatureProvider github.com/LFDT-Panurus/panurus/token/driver.SignatureProvider
//go:generate counterfeiter -o ts.go -fake-name TokensService github.com/LFDT-Panurus/panurus/token/driver.TokensService
//go:generate counterfeiter -o vault.go -fake-name Vault github.com/LFDT-Panurus/panurus/token/driver.Vault
//go:generate counterfeiter -o verifier.go -fake-name Verifier github.com/LFDT-Panurus/panurus/token/driver.Verifier
//go:generate counterfeiter -o ws.go -fake-name WalletService github.com/LFDT-Panurus/panurus/token/driver.WalletService
