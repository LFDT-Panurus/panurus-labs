/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Package cissuer wraps the C/lazer Falcon-512 blind issuance routines used by
// the offline pqidemix CA (issuer key generation, user attribute masking,
// blind credential issuance, and user state export).
//
// It compiles anoncreds.c via cgo and links lazer.h and liblazer.a installed
// into <repo>/.pqidemix-lazer by `make pqidemix-ca-install`.
//
//nolint:nlreturn // cgo rewrites calls into C into code with a return statement on the same line
package cissuer

/*
#cgo CFLAGS: -g -Wall -Wextra -I${SRCDIR}/../../../../../../../.pqidemix-lazer/include
#cgo LDFLAGS: -L${SRCDIR}/../../../../../../../.pqidemix-lazer/lib -llazer -lhexl -lmpfr -lgmp -lm -lstdc++
#cgo darwin CFLAGS: -I/opt/homebrew/include
#cgo darwin LDFLAGS: -L/opt/homebrew/lib

#include <stdlib.h>
#include "anoncreds.h"
*/
import "C"
import (
	"runtime"
	"sync"
	"unsafe"

	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// NAttrs is the number of credential attributes.
	NAttrs = 5
	// AttrLen is the byte-length of an attribute.
	AttrLen = 32
	// PubKeyLen is the byte-length of a Falcon-512 issuer public key.
	PubKeyLen = 897
	// SecKeyLen is the byte-length of a Falcon-512 issuer secret key.
	SecKeyLen = 1281
)

var (
	// ErrInvalid is returned when an input is malformed or a proof does not verify.
	ErrInvalid = errors.New("cissuer: invalid input")
	// ErrCleared is returned by methods of an object that has been cleared.
	ErrCleared = errors.Wrap(ErrInvalid, "object was cleared")
)

func init() {
	C.lazer_init()
}

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}

	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

func idxptr(idx []uint32) (*C.uint, C.uint) {
	if len(idx) == 0 {
		return nil, 0
	}

	return (*C.uint)(unsafe.Pointer(&idx[0])), C.uint(len(idx))
}

func wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func checkAttrs(attrs [][]byte) ([]byte, error) {
	if len(attrs) != NAttrs {
		return nil, errors.Wrapf(ErrInvalid, "expected %d attributes", NAttrs)
	}
	flat := make([]byte, 0, NAttrs*AttrLen)
	for _, a := range attrs {
		if len(a) != AttrLen {
			wipe(flat[:cap(flat)])

			return nil, errors.Wrapf(ErrInvalid, "attribute length != %d", AttrLen)
		}
		flat = append(flat, a...)
	}

	return flat, nil
}

// IssuerKeygen generates a Falcon-512 keypair (ipk, isk) for the issuer.
func IssuerKeygen() (ipk, isk []byte) {
	ipk = make([]byte, PubKeyLen)
	isk = make([]byte, SecKeyLen)
	C.cbdc_issuer_keygen(ptr(isk), ptr(ipk))

	return ipk, isk
}

// AttrsOK reports whether attrs (NAttrs attributes of AttrLen bytes each)
// satisfy the norm bound required by the issuance proof P1.
func AttrsOK(attrs [][]byte) (bool, error) {
	flat, err := checkAttrs(attrs)
	if err != nil {
		return false, err
	}
	defer wipe(flat)

	return C.cbdc_attrs_ok(ptr(flat)) == 1, nil
}

// Issuer holds the C state of a credential issuer. Release it with Clear.
type Issuer struct {
	mu sync.Mutex
	c  *C.cbdc_issuer_state_struct
}

// NewIssuer returns an issuer for the Falcon-512 key pair (ipk, isk).
func NewIssuer(ipk, isk []byte) (*Issuer, error) {
	if len(ipk) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(ipk) != %d", PubKeyLen)
	}
	if len(isk) != SecKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(isk) != %d", SecKeyLen)
	}
	c := (*C.cbdc_issuer_state_struct)(C.calloc(1, C.sizeof_cbdc_issuer_state_struct))
	if c == nil {
		return nil, errors.New("cissuer: out of memory")
	}
	if C.cbdc_issuer_init(c, ptr(ipk), ptr(isk)) != 1 {
		C.free(unsafe.Pointer(c))

		return nil, errors.Wrapf(ErrInvalid, "malformed or mismatched issuer key pair")
	}

	return &Issuer{c: c}, nil
}

// Issue verifies the masked attributes against the attributes revealed to the
// issuer (attrs, with unrevealed attributes zeroed) and returns a credential.
func (s *Issuer) Issue(attrs [][]byte, idxRev []uint32, mask []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrCleared
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil {
		return nil, ErrCleared
	}
	if len(idxRev) > NAttrs {
		return nil, errors.Wrapf(ErrInvalid, "too many revealed indices: %d", len(idxRev))
	}
	flat, err := checkAttrs(attrs)
	if err != nil {
		return nil, err
	}
	defer wipe(flat)
	out := make([]byte, C.cbdc_maxlen_cred())
	var outl C.size_t
	ir, nrev := idxptr(idxRev)
	rc := C.cbdc_issuer_issue(s.c, ptr(out), &outl, ptr(flat), ir, nrev,
		ptr(mask), C.size_t(len(mask)))
	if rc != 1 {
		wipe(out)

		return nil, errors.Wrapf(ErrInvalid, "masked attributes")
	}

	return out[:outl], nil
}

// Clear wipes and releases the C state of the issuer. It is idempotent.
func (s *Issuer) Clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil {
		return
	}
	C.cbdc_issuer_clear(s.c)
	C.free(unsafe.Pointer(s.c))
	s.c = nil
}

// User holds the C state of a credential holder during issuance. Release it with Clear.
type User struct {
	mu sync.Mutex
	c  *C.cbdc_user_state_struct
}

// NewUser returns a user initialized for issuer public key ipk.
func NewUser(ipk []byte) (*User, error) {
	if len(ipk) != PubKeyLen {
		return nil, errors.Wrapf(ErrInvalid, "len(ipk) != %d", PubKeyLen)
	}
	c := (*C.cbdc_user_state_struct)(C.calloc(1, C.sizeof_cbdc_user_state_struct))
	if c == nil {
		return nil, errors.New("cissuer: out of memory")
	}
	if C.cbdc_user_init(c, ptr(ipk)) != 1 {
		C.free(unsafe.Pointer(c))

		return nil, errors.Wrapf(ErrInvalid, "malformed issuer public key")
	}

	return &User{c: c}, nil
}

// MaskAttrs outputs the masked attributes (t, P1) for issuance; idxRev lists
// the attribute indices revealed to the issuer.
func (u *User) MaskAttrs(attrs [][]byte, idxRev []uint32) ([]byte, error) {
	if u == nil {
		return nil, ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.c == nil {
		return nil, ErrCleared
	}
	if len(idxRev) > NAttrs {
		return nil, errors.Wrapf(ErrInvalid, "too many revealed indices: %d", len(idxRev))
	}
	flat, err := checkAttrs(attrs)
	if err != nil {
		return nil, err
	}
	defer wipe(flat)
	if C.cbdc_attrs_ok(ptr(flat)) != 1 {
		return nil, errors.Wrapf(ErrInvalid, "attributes exceed the norm bound, see AttrsOK")
	}
	out := make([]byte, C.cbdc_maxlen_masked_attrs())
	var outl C.size_t
	ir, nrev := idxptr(idxRev)
	if C.cbdc_user_maskattrs(u.c, ptr(out), &outl, ptr(flat), ir, nrev) != 1 {
		wipe(out)

		return nil, errors.Wrapf(ErrInvalid, "masking failed")
	}

	return out[:outl], nil
}

// Export returns the serialized secret masking randomness of the user.
func (u *User) Export() ([]byte, error) {
	if u == nil {
		return nil, ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.c == nil {
		return nil, ErrCleared
	}
	out := make([]byte, C.cbdc_maxlen_userstate())
	var outl C.size_t
	if C.cbdc_user_export(u.c, ptr(out), &outl) != 1 {
		wipe(out)

		return nil, errors.Wrapf(ErrInvalid, "no masking to export, call MaskAttrs first")
	}

	return out[:outl], nil
}

// CredVerify verifies an issued credential against the user's masked state.
func (u *User) CredVerify(cred []byte) error {
	if u == nil {
		return ErrCleared
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.c == nil {
		return ErrCleared
	}
	if C.cbdc_user_credverify(u.c, ptr(cred), C.size_t(len(cred))) != 1 {
		return errors.Wrapf(ErrInvalid, "credential")
	}

	return nil
}

// Clear wipes and releases the C state of the user. It is idempotent.
func (u *User) Clear() {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.c == nil {
		return
	}
	C.cbdc_user_clear(u.c)
	C.free(unsafe.Pointer(u.c))
	u.c = nil
}
