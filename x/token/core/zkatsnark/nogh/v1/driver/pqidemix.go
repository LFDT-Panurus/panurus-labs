/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package driver

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix"
)

const (
	// pqidemixMatchCacheCap bounds the intra-transaction MatchIdentity cache
	// on pqidemixIssuers (~16 KB). Panurus invokes MatchIdentity 2-4x per
	// pseudonym per transaction across Request.IsValid, AuditorCheck,
	// AuditRecord, ttxdb.AppendTransactionRecord, and tokens.CacheRequest
	// (tracked in LFDT-Panurus/panurus#3112). Verify is never cached.
	pqidemixMatchCacheCap = 256

	matchCacheDomain = "zkatsnark/pqidemix/match/v1"
)

type matchCache struct {
	mu    sync.RWMutex
	cap   int
	hand  int
	ring  [][32]byte
	items map[[32]byte]struct{}
}

func newMatchCache(capacity int) *matchCache {
	if capacity <= 0 {
		return nil
	}

	return &matchCache{
		cap:   capacity,
		ring:  make([][32]byte, 0, capacity),
		items: make(map[[32]byte]struct{}, capacity),
	}
}

func matchCacheKey(id, auditInfo []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(matchCacheDomain))
	var lb [8]byte
	binary.BigEndian.PutUint64(lb[:], uint64(len(id)))
	h.Write(lb[:])
	h.Write(id)
	h.Write(auditInfo)
	var out [32]byte
	h.Sum(out[:0])

	return out
}

func (c *matchCache) has(key [32]byte) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	_, ok := c.items[key]
	c.mu.RUnlock()

	return ok
}

func (c *matchCache) add(key [32]byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if _, ok := c.items[key]; ok {
		c.mu.Unlock()

		return
	}
	if len(c.ring) < c.cap {
		c.ring = append(c.ring, key)
	} else {
		delete(c.items, c.ring[c.hand])
		c.ring[c.hand] = key
		c.hand = (c.hand + 1) % c.cap
	}
	c.items[key] = struct{}{}
	c.mu.Unlock()
}

// pqidemixIssuers deserializes pqidemix identities issued by any of several issuers.
// A pqidemix deserializer checks an identity only syntactically: the issuer public
// key is used when a signature or an audit info is checked. So the first
// deserializer registered for the type would shadow the others, and the
// verifiers and matchers it returns try every issuer.
type pqidemixIssuers struct {
	deserializers []*pqidemix.Deserializer
	matches       *matchCache
}

func newPQIdemixIssuers() *pqidemixIssuers {
	return &pqidemixIssuers{
		matches: newMatchCache(pqidemixMatchCacheCap),
	}
}

// DeserializeVerifier returns a verifier that accepts a signature valid under any issuer.
func (p *pqidemixIssuers) DeserializeVerifier(ctx context.Context, id driver.Identity) (driver.Verifier, error) {
	verifiers := make([]driver.Verifier, 0, len(p.deserializers))
	for _, d := range p.deserializers {
		v, err := d.DeserializeVerifier(ctx, id)
		if err != nil {
			return nil, err
		}
		verifiers = append(verifiers, v)
	}

	return anyVerifier(verifiers), nil
}

// GetAuditInfoMatcher returns a matcher that accepts an identity matching the
// audit info under any issuer. Matching delegates to pqidemix.Deserializer.MatchIdentity
// so pooled decode scratch buffers and deterministic opening wiping are used.
func (p *pqidemixIssuers) GetAuditInfoMatcher(_ context.Context, _ driver.Identity, auditInfo []byte) (driver.Matcher, error) {
	return anyMatcher{issuers: p, auditInfo: auditInfo}, nil
}

type anyVerifier []driver.Verifier

// Verify returns nil if one of the verifiers accepts the signature.
func (a anyVerifier) Verify(message, sigma []byte) error {
	if len(a) == 0 {
		return errors.New("signature not valid: no pqidemix issuer verifiers configured")
	}
	var errs []error
	for _, v := range a {
		err := v.Verify(message, sigma)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}

	return errors.Wrap(errors.Join(errs...), "signature not valid under any pqidemix issuer")
}

type anyMatcher struct {
	issuers   *pqidemixIssuers
	auditInfo []byte
}

// Match returns nil if one of the issuers' deserializers accepts (id, auditInfo).
func (a anyMatcher) Match(ctx context.Context, id []byte) error {
	if a.issuers == nil || len(a.issuers.deserializers) == 0 {
		return errors.New("identity does not match: no pqidemix issuer matchers configured")
	}
	key := matchCacheKey(id, a.auditInfo)
	if a.issuers.matches.has(key) {
		return nil
	}
	var errs []error
	for _, d := range a.issuers.deserializers {
		err := d.MatchIdentity(ctx, id, a.auditInfo)
		if err == nil {
			a.issuers.matches.add(key)

			return nil
		}
		errs = append(errs, err)
	}

	return errors.Wrap(errors.Join(errs...), "identity does not match under any pqidemix issuer")
}
