/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package pqidemix

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"sync/atomic"

	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/anoncreds"
	"github.com/LFDT-Panurus/panurus-labs/x/token/services/identity/pqidemix/ephem"
	"github.com/LFDT-Panurus/panurus/token/driver"
	"github.com/hyperledger-labs/fabric-smart-client/pkg/utils/errors"
)

const (
	// DefaultPresCacheCapacity is the default maximum number of 32-byte keys
	// kept in a verifier-local presentation LRU cache (~512 KB RAM).
	DefaultPresCacheCapacity = 8192

	// presCacheShards is the number of independent shards in presCache.
	// Must be a power of 2.
	presCacheShards = 64

	// epkCacheShards is the number of independent shards in epkCache.
	// With maxEPKCacheCapacity = 256, 16 shards give 16 entries per shard.
	epkCacheShards = 16

	// maxEPKCacheCapacity bounds the optional unpacked ephemeral public-key
	// cache (~33 KB per ML-DSA-65 entry => <= ~8.5 MB total).
	maxEPKCacheCapacity = 256

	// maxEphemWireLen bounds the combined EPK + EphemSig byte size across
	// supported ephemeral algorithms (ML-DSA-65 is 1952 + 3309 = 5261 B).
	maxEphemWireLen = 8192
)

// maxNymLen is the length of an encoded nym, and of an identity.
var maxNymLen = anoncreds.MaxLenNym()

// maxSignatureLen bounds the size of a signature before parsing it.
var maxSignatureLen = anoncreds.MaxLenPres() + maxNymLen + maxEphemWireLen + 128

// checkIdentity checks that raw has the length of a nym. The nym itself is
// decoded, canonically, by every proof verification that uses it.
func checkIdentity(raw []byte) error {
	if len(raw) != maxNymLen {
		return errors.Errorf("invalid identity length [%d]", len(raw))
	}

	return nil
}

// Signature is a signature under a pseudonym nymEID: the protocol profile and
// ephemeral algorithm IDs, the ephemeral public key EPK, the revocation-handle
// commitment NymRH, a P2 presentation proving that (nymEID, NymRH) commit to
// the (eid, rh) attributes of an issuer credential bound to EPK via ctx_P2,
// and an ephemeral signature over the message under EPK.
type Signature struct {
	ProfileID  int
	EphemAlgID int
	EPK        []byte
	NymRH      []byte
	Pres       []byte
	EphemSig   []byte
}

func validateSignatureFields(sig *Signature) error {
	if sig.ProfileID < 0 || sig.ProfileID > 0xff {
		return errors.Errorf("invalid profile id [%d]", sig.ProfileID)
	}
	if err := ValidateProfileID(uint8(sig.ProfileID)); err != nil {
		return err
	}
	if sig.EphemAlgID < 0 || sig.EphemAlgID > 0xff {
		return errors.Errorf("invalid ephemeral algorithm id [%d]", sig.EphemAlgID)
	}
	algID := uint8(sig.EphemAlgID)
	if err := ephem.ValidateAlgID(algID); err != nil {
		return err
	}
	epkLen, err := ephem.PubKeyLen(algID)
	if err != nil {
		return err
	}
	if len(sig.EPK) != epkLen {
		return errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(sig.EPK), epkLen)
	}
	sigLen, err := ephem.SigLen(algID)
	if err != nil {
		return err
	}
	if len(sig.EphemSig) != sigLen {
		return errors.Errorf("invalid ephemeral signature length [%d], expected [%d]", len(sig.EphemSig), sigLen)
	}
	if len(sig.NymRH) != maxNymLen {
		return errors.New("invalid nym length in signature")
	}
	if len(sig.Pres) == 0 || len(sig.Pres) > anoncreds.MaxLenPres() {
		return errors.New("invalid presentation length in signature")
	}

	return nil
}

func derLenSize(n int) int {
	switch {
	case n < 0x80:
		return 1
	case n < 0x100:
		return 2
	case n < 0x10000:
		return 3
	default:
		return 4
	}
}

func appendDERLen(dst []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(dst, byte(n)) //nolint:gosec // n in [0, 0x7f]
	case n < 0x100:
		return append(dst, 0x81, byte(n))
	case n < 0x10000:
		return append(dst, 0x82, byte(n>>8), byte(n)) //nolint:gosec // n in [0x100, 0xffff]
	default:
		return append(dst, 0x83, byte(n>>16), byte(n>>8), byte(n)) //nolint:gosec // bounded by maxSignatureLen < 2^24
	}
}

func derSmallIntSize(v int) int {
	if v < 0x80 {
		return 3 // tag 0x02, len 0x01, val
	}

	return 4 // tag 0x02, len 0x02, 0x00, val
}

func appendDERSmallInt(dst []byte, v int) []byte {
	if v < 0x80 {
		return append(dst, 0x02, 0x01, byte(v)) //nolint:gosec // v in [0, 0x7f]
	}

	return append(dst, 0x02, 0x02, 0x00, byte(v)) //nolint:gosec // v in [0x80, 0xff]
}

func appendDEROctetString(dst, b []byte) []byte {
	dst = append(dst, 0x04)
	dst = appendDERLen(dst, len(b))

	return append(dst, b...)
}

// readDERLen reads a strict canonical DER length starting at raw[off].
func readDERLen(raw []byte, off int) (length, nextOff int, ok bool) {
	if off >= len(raw) {
		return 0, 0, false
	}
	b := raw[off]
	off++
	if b < 0x80 {
		return int(b), off, true
	}
	nbytes := int(b & 0x7f)
	if nbytes == 0 || nbytes > 3 || off+nbytes > len(raw) {
		return 0, 0, false
	}
	// Canonical DER forbids leading zero length bytes and long form for < 128.
	if raw[off] == 0 {
		return 0, 0, false
	}
	var l int
	for range nbytes {
		l = (l << 8) | int(raw[off])
		off++
	}
	if l < 0x80 {
		return 0, 0, false
	}

	return l, off, true
}

// readDERSmallInt reads a strict canonical DER INTEGER in [0, 255].
func readDERSmallInt(raw []byte, off int) (val, nextOff int, ok bool) {
	if off+2 > len(raw) || raw[off] != 0x02 {
		return 0, 0, false
	}
	l := int(raw[off+1])
	off += 2
	if l == 1 && off+1 <= len(raw) {
		b := raw[off]
		if b&0x80 != 0 {
			return 0, 0, false
		}

		return int(b), off + 1, true
	}
	if l == 2 && off+2 <= len(raw) {
		if raw[off] != 0x00 || raw[off+1]&0x80 == 0 {
			return 0, 0, false
		}

		return int(raw[off+1]), off + 2, true
	}

	return 0, 0, false
}

// readDEROctetString reads a strict canonical DER OCTET STRING zero-copy.
func readDEROctetString(raw []byte, off int) (val []byte, nextOff int, ok bool) {
	if off >= len(raw) || raw[off] != 0x04 {
		return nil, 0, false
	}
	l, off, ok := readDERLen(raw, off+1)
	if !ok || off+l > len(raw) {
		return nil, 0, false
	}

	return raw[off : off+l], off + l, true
}

// marshalSignaturePrefix pre-encodes the immutable canonical ASN.1 DER prefix
// of a Signature up to (and including) the EphemSig OCTET STRING tag and length
// header, for a known fixed ephemeral signature length sigLen.
func marshalSignaturePrefix(profileID, algID uint8, epk, nymRH, pres []byte) ([]byte, int, error) {
	if err := ValidateProfileID(profileID); err != nil {
		return nil, 0, err
	}
	if err := ephem.ValidateAlgID(algID); err != nil {
		return nil, 0, err
	}
	epkLen, err := ephem.PubKeyLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(epk) != epkLen {
		return nil, 0, errors.Errorf("invalid ephemeral public key length [%d], expected [%d]", len(epk), epkLen)
	}
	sigLen, err := ephem.SigLen(algID)
	if err != nil {
		return nil, 0, err
	}
	if len(nymRH) != maxNymLen {
		return nil, 0, errors.New("invalid nym length in signature")
	}
	if len(pres) == 0 || len(pres) > anoncreds.MaxLenPres() {
		return nil, 0, errors.New("invalid presentation length in signature")
	}

	bodyLen := derSmallIntSize(int(profileID)) +
		derSmallIntSize(int(algID)) +
		1 + derLenSize(len(epk)) + len(epk) +
		1 + derLenSize(len(nymRH)) + len(nymRH) +
		1 + derLenSize(len(pres)) + len(pres) +
		1 + derLenSize(sigLen) + sigLen

	prefixLen := 1 + derLenSize(bodyLen) + bodyLen - sigLen
	prefix := make([]byte, 0, prefixLen)
	prefix = append(prefix, 0x30)
	prefix = appendDERLen(prefix, bodyLen)
	prefix = appendDERSmallInt(prefix, int(profileID))
	prefix = appendDERSmallInt(prefix, int(algID))
	prefix = appendDEROctetString(prefix, epk)
	prefix = appendDEROctetString(prefix, nymRH)
	prefix = appendDEROctetString(prefix, pres)
	prefix = append(prefix, 0x04)
	prefix = appendDERLen(prefix, sigLen)

	return prefix, sigLen, nil
}

// marshalSignature encodes sig as canonical ASN.1 DER after validating fields.
func marshalSignature(sig *Signature) ([]byte, error) {
	if err := validateSignatureFields(sig); err != nil {
		return nil, err
	}
	bodyLen := derSmallIntSize(sig.ProfileID) +
		derSmallIntSize(sig.EphemAlgID) +
		1 + derLenSize(len(sig.EPK)) + len(sig.EPK) +
		1 + derLenSize(len(sig.NymRH)) + len(sig.NymRH) +
		1 + derLenSize(len(sig.Pres)) + len(sig.Pres) +
		1 + derLenSize(len(sig.EphemSig)) + len(sig.EphemSig)

	raw := make([]byte, 0, 1+derLenSize(bodyLen)+bodyLen)
	raw = append(raw, 0x30)
	raw = appendDERLen(raw, bodyLen)
	raw = appendDERSmallInt(raw, sig.ProfileID)
	raw = appendDERSmallInt(raw, sig.EphemAlgID)
	raw = appendDEROctetString(raw, sig.EPK)
	raw = appendDEROctetString(raw, sig.NymRH)
	raw = appendDEROctetString(raw, sig.Pres)
	raw = appendDEROctetString(raw, sig.EphemSig)

	return raw, nil
}

// unmarshalSignatureInto parses a signature strictly into sig (zero-copy).
func unmarshalSignatureInto(raw []byte, sig *Signature) error {
	if len(raw) == 0 || len(raw) > maxSignatureLen {
		return errors.Errorf("invalid signature length [%d]", len(raw))
	}
	if raw[0] != 0x30 {
		return errors.New("non-canonical signature encoding")
	}
	seqLen, off, ok := readDERLen(raw, 1)
	if !ok || off+seqLen != len(raw) {
		return errors.New("non-canonical signature encoding")
	}

	sig.ProfileID, off, ok = readDERSmallInt(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EphemAlgID, off, ok = readDERSmallInt(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EPK, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.NymRH, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.Pres, off, ok = readDEROctetString(raw, off)
	if !ok {
		return errors.New("non-canonical signature encoding")
	}
	sig.EphemSig, off, ok = readDEROctetString(raw, off)
	if !ok || off != len(raw) {
		return errors.New("non-canonical signature encoding")
	}
	if err := validateSignatureFields(sig); err != nil {
		return err
	}

	return nil
}

type presCacheEntry struct {
	key  [32]byte
	used atomic.Uint32
}

type presCacheShard struct {
	mu      sync.RWMutex
	cap     int
	hand    int
	entries []presCacheEntry
	items   map[[32]byte]int
	_       [40]byte // pad to avoid cross-shard false sharing
}

// presCache is a concurrency-safe sharded bounded clock-LRU cache storing only
// 32-byte SHA-256(ctx_P2 || SHA-256(pres)) keys of previously verified
// presentations. Hits acquire only RLock (zero write-lock promotions) and avoid
// pointer-heavy linked lists. It never stores presentation bytes and never
// caches negative results.
type presCache struct {
	mask   byte
	shards []presCacheShard
}

func newPresCache(capacity int) *presCache {
	if capacity <= 0 {
		return nil
	}
	nShards := presCacheShards
	if capacity < nShards {
		nShards = 1
	}
	c := &presCache{
		mask:   byte(nShards - 1),
		shards: make([]presCacheShard, nShards),
	}
	perShard := (capacity + nShards - 1) / nShards
	for i := range c.shards {
		c.shards[i] = presCacheShard{
			cap:     perShard,
			entries: make([]presCacheEntry, 0, min(perShard, 16)),
			items:   make(map[[32]byte]int, min(perShard, 16)),
		}
	}

	return c
}

func presCacheKeyDirect(profileID, ephemAlgID uint8, ipkHash [32]byte, nymEID, nymRH, epk, pres []byte) [32]byte {
	presHash := sha256.Sum256(pres)
	const stackCap = 3072
	var stackBuf [stackCap]byte
	total := len(idCtxDomain) + 2 + len(ipkHash) + 4 + len(nymEID) + 4 + len(nymRH) + 4 + len(epk) + len(presHash)
	var buf []byte
	if total <= stackCap {
		buf = stackBuf[:0]
	} else {
		buf = make([]byte, 0, total)
	}
	buf = append(buf, idCtxDomain...)
	buf = append(buf, profileID, ephemAlgID)
	buf = append(buf, ipkHash[:]...)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymEID))) //nolint:gosec // len(nymEID) == maxNymLen
	buf = append(buf, lb[:]...)
	buf = append(buf, nymEID...)
	binary.BigEndian.PutUint32(lb[:], uint32(len(nymRH))) //nolint:gosec // len(nymRH) == maxNymLen
	buf = append(buf, lb[:]...)
	buf = append(buf, nymRH...)
	binary.BigEndian.PutUint32(lb[:], uint32(len(epk))) //nolint:gosec // len(epk) <= maxEphemWireLen
	buf = append(buf, lb[:]...)
	buf = append(buf, epk...)
	buf = append(buf, presHash[:]...)

	return sha256.Sum256(buf)
}

func (c *presCache) has(key [32]byte) bool {
	if c == nil {
		return false
	}
	s := &c.shards[key[0]&c.mask]
	s.mu.RLock()
	idx, ok := s.items[key]
	if ok && s.entries[idx].used.Load() == 0 {
		s.entries[idx].used.Store(1)
	}
	s.mu.RUnlock()

	return ok
}

func (c *presCache) add(key [32]byte) {
	if c == nil {
		return
	}
	s := &c.shards[key[0]&c.mask]
	s.mu.Lock()
	if idx, ok := s.items[key]; ok {
		s.entries[idx].used.Store(1)
		s.mu.Unlock()

		return
	}
	if len(s.entries) < s.cap {
		idx := len(s.entries)
		s.entries = append(s.entries, presCacheEntry{key: key})
		s.items[key] = idx
		s.mu.Unlock()

		return
	}
	// Clock eviction: sweep until an entry with used == 0 is found.
	for {
		if s.hand >= len(s.entries) {
			s.hand = 0
		}
		if s.entries[s.hand].used.Swap(0) == 0 {
			evicted := s.entries[s.hand].key
			delete(s.items, evicted)
			s.entries[s.hand].key = key
			s.items[key] = s.hand
			s.hand++
			s.mu.Unlock()

			return
		}
		s.hand++
	}
}

func (c *presCache) clear() {
	if c == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		s.entries = s.entries[:0]
		s.hand = 0
		clear(s.items)
		s.mu.Unlock()
	}
}

type epkCacheEntry struct {
	key  [32]byte
	pk   *ephem.ParsedPublicKey
	used atomic.Uint32
}

type epkCacheShard struct {
	mu      sync.RWMutex
	cap     int
	hand    int
	entries []epkCacheEntry
	items   map[[32]byte]int
	_       [40]byte // pad to avoid cross-shard false sharing
}

// epkCache is a bounded sharded clock-LRU cache of unpacked ephemeral ML-DSA
// public keys (public data only, zero secrets). Hits acquire only RLock (zero
// write-lock promotions). Populated only after both ephemeral signature and
// presentation verification succeed.
type epkCache struct {
	mask   byte
	shards []epkCacheShard
}

func newEPKCache(capacity int) *epkCache {
	if capacity <= 0 {
		return nil
	}
	capacity = min(capacity, maxEPKCacheCapacity)
	nShards := epkCacheShards
	if capacity < nShards {
		nShards = 1
	}
	c := &epkCache{
		mask:   byte(nShards - 1),
		shards: make([]epkCacheShard, nShards),
	}
	perShard := (capacity + nShards - 1) / nShards
	for i := range c.shards {
		c.shards[i] = epkCacheShard{
			cap:     perShard,
			entries: make([]epkCacheEntry, 0, min(perShard, 16)),
			items:   make(map[[32]byte]int, min(perShard, 16)),
		}
	}

	return c
}

func (c *epkCache) get(key [32]byte, algID uint8, epk []byte) *ephem.ParsedPublicKey {
	if c == nil {
		return nil
	}
	s := &c.shards[key[0]&c.mask]
	s.mu.RLock()
	idx, ok := s.items[key]
	var pk *ephem.ParsedPublicKey
	if ok {
		pk = s.entries[idx].pk
		if s.entries[idx].used.Load() == 0 {
			s.entries[idx].used.Store(1)
		}
	}
	s.mu.RUnlock()
	if pk == nil || !pk.Matches(algID, epk) {
		return nil
	}

	return pk
}

func (c *epkCache) put(key [32]byte, pk *ephem.ParsedPublicKey) {
	if c == nil || pk == nil {
		return
	}
	s := &c.shards[key[0]&c.mask]
	s.mu.Lock()
	if idx, ok := s.items[key]; ok {
		s.entries[idx].used.Store(1)
		s.mu.Unlock()

		return
	}
	if len(s.entries) < s.cap {
		idx := len(s.entries)
		s.entries = append(s.entries, epkCacheEntry{key: key, pk: pk})
		s.items[key] = idx
		s.mu.Unlock()

		return
	}
	for {
		if s.hand >= len(s.entries) {
			s.hand = 0
		}
		if s.entries[s.hand].used.Swap(0) == 0 {
			evicted := s.entries[s.hand].key
			delete(s.items, evicted)
			s.entries[s.hand].key = key
			s.entries[s.hand].pk = pk
			s.items[key] = s.hand
			s.hand++
			s.mu.Unlock()

			return
		}
		s.hand++
	}
}

func (c *epkCache) clear() {
	if c == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		clear(s.entries)
		s.entries = s.entries[:0]
		s.hand = 0
		clear(s.items)
		s.mu.Unlock()
	}
}

// presVerifier verifies presentations and signatures under an issuer public
// key. It is safe for concurrent use: a single shared read-only verifier and
// *anoncreds.StmtCache for (idxRev=nil, idxCom=idxCom) are protected by an
// active-borrower refcount so Close releases them only once all in-flight
// verifications have returned.
type presVerifier struct {
	ipk         []byte
	ipkHash     [32]byte
	allowedAlgs map[uint8]struct{}
	cache       *presCache
	epks        *epkCache

	// poolMu protects stmtCache, verifier, active, and closed transitions
	poolMu    sync.Mutex
	stmtCache *anoncreds.StmtCache
	verifier  *anoncreds.Verifier
	active    int
	closed    atomic.Bool
}

func newPresVerifier(ipk []byte, allowedAlgs []uint8, cacheCap int) (*presVerifier, error) {
	algs := make(map[uint8]struct{})
	if len(allowedAlgs) == 0 {
		algs[ephem.AlgMLDSA65] = struct{}{}
	} else {
		for _, id := range allowedAlgs {
			if err := ephem.ValidateAlgID(id); err != nil {
				return nil, err
			}
			algs[id] = struct{}{}
		}
	}
	// fail early if the public key is not usable
	v, err := anoncreds.NewVerifier(ipk)
	if err != nil {
		return nil, errors.Wrap(err, "invalid issuer public key")
	}
	sc, err := anoncreds.NewStmtCache(ipk, nil, idxCom)
	if err != nil {
		v.Clear()

		return nil, errors.Wrap(err, "failed to build statement cache")
	}

	return &presVerifier{
		ipk:         append([]byte(nil), ipk...),
		ipkHash:     sha256.Sum256(ipk),
		allowedAlgs: algs,
		cache:       newPresCache(cacheCap),
		epks:        newEPKCache(cacheCap),
		stmtCache:   sc,
		verifier:    v,
	}, nil
}

func (p *presVerifier) isAlgAllowed(algID uint8) bool {
	_, ok := p.allowedAlgs[algID]

	return ok
}

func (p *presVerifier) isClosed() bool {
	return p.closed.Load()
}

// Close releases the shared verifier and statement cache once all active
// borrowers have exited. It is idempotent.
func (p *presVerifier) Close() {
	p.poolMu.Lock()
	p.closed.Store(true)
	var sc *anoncreds.StmtCache
	var v *anoncreds.Verifier
	if p.active == 0 {
		sc = p.stmtCache
		p.stmtCache = nil
		v = p.verifier
		p.verifier = nil
	}
	p.poolMu.Unlock()

	if v != nil {
		v.Clear()
	}
	if sc != nil {
		sc.Clear()
	}
	if p.cache != nil {
		p.cache.clear()
	}
	if p.epks != nil {
		p.epks.clear()
	}
}

func (p *presVerifier) acquire() (*anoncreds.Verifier, *anoncreds.StmtCache, error) {
	p.poolMu.Lock()
	if p.closed.Load() {
		p.poolMu.Unlock()

		return nil, nil, errors.New("verifier closed")
	}
	p.active++
	v := p.verifier
	sc := p.stmtCache
	p.poolMu.Unlock()

	return v, sc, nil
}

func (p *presVerifier) release() {
	p.poolMu.Lock()
	p.active--
	var sc *anoncreds.StmtCache
	var v *anoncreds.Verifier
	if p.closed.Load() && p.active == 0 {
		sc = p.stmtCache
		p.stmtCache = nil
		v = p.verifier
		p.verifier = nil
	}
	p.poolMu.Unlock()

	if v != nil {
		v.Clear()
	}
	if sc != nil {
		sc.Clear()
	}
}

// verifyPres checks that pres proves that nymEID and nymRH commit to the
// attributes (eid, rh) of a credential issued by the issuer, bound to epk
// through ctxP2.
func (p *presVerifier) verifyPres(profileID, ephemAlgID uint8, nymEID, nymRH, epk, pres []byte) error {
	if !p.isAlgAllowed(ephemAlgID) {
		return errors.Errorf("ephemeral algorithm [0x%02x] is not allowed by verifier policy", ephemAlgID)
	}
	if p.isClosed() {
		return errors.New("verifier closed")
	}
	var key [32]byte
	if p.cache != nil {
		key = presCacheKeyDirect(profileID, ephemAlgID, p.ipkHash, nymEID, nymRH, epk, pres)
		if p.cache.has(key) {
			return nil
		}
	}
	var ctxBuf [3072]byte
	ctx := ctxP2HashedInto(ctxBuf[:0], profileID, ephemAlgID, p.ipkHash, nymEID, nymRH, epk)
	v, sc, err := p.acquire()
	if err != nil {
		return err
	}
	defer p.release()

	nyms := [][]byte{nymEID, nymRH}
	if err := v.PresVerCached(sc, zeroAttributes(), nil, nyms, idxCom, pres, ctx); err != nil {
		return errors.Wrap(err, "invalid presentation")
	}
	if p.cache != nil && !p.isClosed() {
		p.cache.add(key)
	}

	return nil
}

// verify checks sigma as a signature of msg under the identity nymEID.
// Strict parsing and ephemeral signature verification run first, before
// touching the presentation cache or P2 verifier.
func (p *presVerifier) verify(nymEID, msg, sigma []byte) error {
	if p.isClosed() {
		return errors.New("verifier closed")
	}
	var sig Signature
	if err := unmarshalSignatureInto(sigma, &sig); err != nil {
		return err
	}
	if sig.ProfileID < 0 || sig.ProfileID > 0xff || sig.EphemAlgID < 0 || sig.EphemAlgID > 0xff {
		return errors.New("invalid profile or algorithm identifier in signature")
	}
	profileID := uint8(sig.ProfileID)
	algID := uint8(sig.EphemAlgID)
	if !p.isAlgAllowed(algID) {
		return errors.Errorf("ephemeral algorithm [0x%02x] is not allowed by verifier policy", algID)
	}
	var cSigBuf [ctxSigLen]byte
	cSig := ctxSigHashedInto(&cSigBuf, profileID, algID, p.ipkHash, nymEID, sig.NymRH)
	var epkKey [32]byte
	var parsedPK *ephem.ParsedPublicKey
	epkHit := false
	if p.epks != nil {
		epkKey = sha256.Sum256(sig.EPK)
		if pk := p.epks.get(epkKey, algID, sig.EPK); pk != nil {
			if err := pk.Verify(cSig, msg, sig.EphemSig); err != nil {
				return errors.Wrap(err, "invalid ephemeral signature")
			}
			epkHit = true
		} else {
			pk, err := ephem.ParsePublicKey(algID, sig.EPK)
			if err != nil {
				return errors.Wrap(err, "invalid ephemeral signature")
			}
			if err := pk.Verify(cSig, msg, sig.EphemSig); err != nil {
				return errors.Wrap(err, "invalid ephemeral signature")
			}
			parsedPK = pk
		}
	} else {
		if err := ephem.Verify(algID, sig.EPK, cSig, msg, sig.EphemSig); err != nil {
			return errors.Wrap(err, "invalid ephemeral signature")
		}
	}

	if err := p.verifyPres(profileID, algID, nymEID, sig.NymRH, sig.EPK, sig.Pres); err != nil {
		return err
	}
	if p.epks != nil && !epkHit && parsedPK != nil && !p.isClosed() {
		p.epks.put(epkKey, parsedPK)
	}

	return nil
}

// Verifier verifies signatures under a pseudonym.
type Verifier struct {
	nymEID []byte
	pv     *presVerifier
}

var _ driver.Verifier = (*Verifier)(nil)

// Verify checks that sigma is a valid signature of message.
func (v *Verifier) Verify(message, sigma []byte) error {
	return v.pv.verify(v.nymEID, message, sigma)
}
