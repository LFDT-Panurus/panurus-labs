/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

// Package logupgkr implements the projective-fraction binary GKR tree used by
// Native LogUp-GKR in HyperPlonk+WHIR.
//
// Given leaves (P_k, Q_k) of length 2^k, each internal layer i < k combines
// adjacent child fractions (pL, qL) = (P_{i+1}[2x], Q_{i+1}[2x]) and
// (pR, qR) = (P_{i+1}[2x+1], Q_{i+1}[2x+1]) via
//
//	P_i[x] = pL*qR + pR*qL
//	Q_i[x] = qL*qR
//
// so that the root fraction satisfies P_0[0]/Q_0[0] = Σ_{x ∈ {0,1}^k} P_k[x]/Q_k[x]
// whenever every leaf denominator Q_k[x] is nonzero.
package logupgkr

import (
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/frvec"
	"github.com/LFDT-Panurus/panurus-labs/x/token/core/zkatsnark/nogh/v1/crypto/internal/hyperplonk/internal/par"
)

// Tree holds layers 0..k of a projective-fraction binary tree. Layer i has
// length 1<<i, layer k aliases the input leaves, and layer 0 holds the root
// fraction (P[0][0], Q[0][0]).
type Tree struct {
	P [][]fr.Element
	Q [][]fr.Element
}

// SlabLen returns the exact number of field elements required in the slab
// passed to BuildInto for a tree with n leaves (n a power of two): 2*(n-1)
// when n > 1 (covering internal layers 0..k-1 of both P and Q), or 0 when
// n <= 1.
func SlabLen(n int) int {
	if n <= 1 {
		return 0
	}

	return 2 * (n - 1)
}

// Build constructs the projective-fraction tree for leaves (pLeaves, qLeaves)
// of equal power-of-two length.
func Build(pLeaves, qLeaves []fr.Element) Tree {
	if len(pLeaves) != len(qLeaves) {
		panic("logupgkr: pLeaves and qLeaves must have equal length")
	}
	n := len(pLeaves)
	if n == 0 {
		return Tree{}
	}
	if n == 1 {
		return Tree{
			P: [][]fr.Element{pLeaves},
			Q: [][]fr.Element{qLeaves},
		}
	}
	slab := make([]fr.Element, SlabLen(n))

	return BuildInto(pLeaves, qLeaves, slab)
}

// BuildInto constructs the projective-fraction tree for leaves (pLeaves, qLeaves)
// of equal power-of-two length, placing internal layers 0..k-1 in the
// caller-provided slab (which must have length at least SlabLen(len(pLeaves))).
func BuildInto(pLeaves, qLeaves, slab []fr.Element) Tree {
	if len(pLeaves) != len(qLeaves) {
		panic("logupgkr: pLeaves and qLeaves must have equal length")
	}
	n := len(pLeaves)
	if n == 0 {
		return Tree{}
	}
	if n&(n-1) != 0 {
		panic("logupgkr: leaf count must be a power of two")
	}
	if n == 1 {
		return Tree{
			P: [][]fr.Element{pLeaves},
			Q: [][]fr.Element{qLeaves},
		}
	}
	if len(slab) < SlabLen(n) {
		panic("logupgkr: slab too small")
	}

	d := 0
	for 1<<d < n {
		d++
	}
	pLayers := make([][]fr.Element, d+1)
	qLayers := make([][]fr.Element, d+1)
	pLayers[d] = pLeaves
	qLayers[d] = qLeaves

	slabP := slab[:n-1]
	slabQ := slab[n-1 : 2*(n-1)]
	off := n - 1
	for i := d - 1; i >= 0; i-- {
		sz := 1 << i
		off -= sz
		pLayers[i] = slabP[off : off+sz : off+sz]
		qLayers[i] = slabQ[off : off+sz : off+sz]
	}

	if d < 12 || par.Workers() <= 1 {
		for i := d - 1; i >= 0; i-- {
			combineLayer(pLayers[i], qLayers[i], pLayers[i+1], qLayers[i+1])
		}

		return Tree{P: pLayers, Q: qLayers}
	}

	// Reduce independent L2-resident subtrees in a single par.Range barrier.
	topLevel := 5
	if d >= 15 {
		topLevel = 6
	}
	numSub := 1 << topLevel
	par.Range(numSub, 1, func(start, end int) {
		for s := start; s < end; s++ {
			for i := d - 1; i >= topLevel; i-- {
				sz := 1 << (i - topLevel)
				dstStart := s * sz
				combineLayer(
					pLayers[i][dstStart:dstStart+sz],
					qLayers[i][dstStart:dstStart+sz],
					pLayers[i+1][2*dstStart:2*(dstStart+sz)],
					qLayers[i+1][2*dstStart:2*(dstStart+sz)],
				)
			}
		}
	})
	for i := topLevel - 1; i >= 0; i-- {
		combineLayer(pLayers[i], qLayers[i], pLayers[i+1], qLayers[i+1])
	}

	return Tree{P: pLayers, Q: qLayers}
}

func combineLayer(curP, curQ, nextP, nextQ []fr.Element) {
	frvec.LogUpCombineLayer(curP, curQ, nextP, nextQ)
}

// Halves splits layer i+1 (pLayer, qLayer) into even-indexed (pL, qL) and
// odd-indexed (pR, qR) tables of length len(pLayer)/2.
func Halves(pLayer, qLayer []fr.Element) (pL, pR, qL, qR []fr.Element) {
	if len(pLayer) != len(qLayer) || len(pLayer)%2 != 0 {
		panic("logupgkr: layers must have equal even length")
	}
	dst := make([]fr.Element, 2*len(pLayer))

	return HalvesInto(pLayer, qLayer, dst)
}

func halvesIntoPar(pLayer, qLayer, pL, pR, qL, qR []fr.Element, half int) {
	par.Range(half, 1<<12, func(start, end int) {
		frvec.Deinterleave(pL[start:end], pR[start:end], pLayer[2*start:2*end])
		frvec.Deinterleave(qL[start:end], qR[start:end], qLayer[2*start:2*end])
	})
}

// HalvesInto splits layer i+1 (pLayer, qLayer) into even-indexed (pL, qL) and
// odd-indexed (pR, qR) slices backed by dst (which must have length at least
// 2*len(pLayer)).
func HalvesInto(pLayer, qLayer, dst []fr.Element) (pL, pR, qL, qR []fr.Element) {
	if len(pLayer) != len(qLayer) || len(pLayer)%2 != 0 {
		panic("logupgkr: layers must have equal even length")
	}
	half := len(pLayer) / 2
	if len(dst) < 4*half {
		panic("logupgkr: destination buffer too small")
	}
	pL = dst[0:half:half]
	pR = dst[half : 2*half : 2*half]
	qL = dst[2*half : 3*half : 3*half]
	qR = dst[3*half : 4*half : 4*half]
	if half == 0 {
		return pL, pR, qL, qR
	}
	if half < 2*(1<<12) || par.Workers() <= 1 {
		frvec.Deinterleave(pL, pR, pLayer)
		frvec.Deinterleave(qL, qR, qLayer)

		return pL, pR, qL, qR
	}
	halvesIntoPar(pLayer, qLayer, pL, pR, qL, qR, half)

	return pL, pR, qL, qR
}

// Combine linearly interpolates the left and right child fraction evaluations
// at t: p = (1-t)*p0 + t*p1 and q = (1-t)*q0 + t*q1.
func Combine(p0, q0, p1, q1, t fr.Element) (p, q fr.Element) {
	p.Sub(&p1, &p0).Mul(&p, &t).Add(&p, &p0)
	q.Sub(&q1, &q0).Mul(&q, &t).Add(&q, &q0)

	return p, q
}

// FoldClaim computes the verifier's next-layer batched claim
// ((1-t)*p0 + t*p1) + lambda*((1-t)*q0 + t*q1).
func FoldClaim(p0, q0, p1, q1, t, lambda fr.Element) fr.Element {
	p, q := Combine(p0, q0, p1, q1, t)
	var out fr.Element
	out.Mul(&lambda, &q).Add(&out, &p)

	return out
}

// BuildLeavesQuery populates the query-side LogUp leaf fractions:
//
//	dstP[i] = qLuSel[i]
//	dstQ[i] = gamma + qLuTID[i] + beta*a[i] + beta^2*b[i]
func BuildLeavesQuery(dstP, dstQ, qLuSel, qLuTID, a, b []fr.Element, beta, gamma fr.Element) {
	buildLeaves(dstP, dstQ, qLuSel, qLuTID, a, b, beta, gamma)
}

// BuildLeavesTable populates the table-side LogUp leaf fractions:
//
//	dstP[j] = mult[j]
//	dstQ[j] = gamma + tID[j] + beta*tKey[j] + beta^2*tVal[j]
func BuildLeavesTable(dstP, dstQ, mult, tID, tKey, tVal []fr.Element, beta, gamma fr.Element) {
	buildLeaves(dstP, dstQ, mult, tID, tKey, tVal, beta, gamma)
}

func buildLeavesPar(dstP, dstQ, num, id, col1, col2 []fr.Element, beta, gamma *fr.Element) {
	par.Range(len(dstP), 1<<12, func(start, end int) {
		copy(dstP[start:end], num[start:end])
		frvec.LogUpBuildLeaves(dstQ[start:end], id[start:end], col1[start:end], col2[start:end], beta, gamma)
	})
}

func buildLeaves(dstP, dstQ, num, id, col1, col2 []fr.Element, beta, gamma fr.Element) {
	n := len(dstP)
	if len(dstQ) != n || len(num) != n || len(id) != n || len(col1) != n || len(col2) != n {
		panic("logupgkr: all leaf input and output slices must have equal length")
	}
	if n == 0 {
		return
	}
	if n < 2*(1<<12) || par.Workers() <= 1 {
		copy(dstP, num)
		frvec.LogUpBuildLeaves(dstQ, id, col1, col2, &beta, &gamma)

		return
	}
	buildLeavesPar(dstP, dstQ, num, id, col1, col2, &beta, &gamma)
}
