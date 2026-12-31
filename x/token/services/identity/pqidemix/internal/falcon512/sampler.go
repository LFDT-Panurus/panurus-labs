/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

// Derived from Thomas Pornin's Falcon reference implementation
// (Falcon-impl-20211101, MIT license; see LICENSE.falcon).

//nolint:gosec // G115: bit-exact Falcon-512 discrete Gaussian sampler arithmetic
package falcon512

type samplerContext struct {
	p        prng
	sigmaMin fpr
}

var gaussian0Dist = [54]uint32{
	10745844, 3068844, 3741698,
	5559083, 1580863, 8248194,
	2260429, 13669192, 2736639,
	708981, 4421575, 10046180,
	169348, 7122675, 4136815,
	30538, 13063405, 7650655,
	4132, 14505003, 7826148,
	417, 16768101, 11363290,
	31, 8444042, 8086568,
	1, 12844466, 265321,
	0, 1232676, 13644283,
	0, 38047, 9111839,
	0, 870, 6138264,
	0, 14, 12545723,
	0, 0, 3104126,
	0, 0, 28824,
	0, 0, 198,
	0, 0, 1,
}

func gaussian0Sampler(p *prng) int {
	lo := p.getU64()
	hi := p.getU8()
	v0 := uint32(lo) & 0xFFFFFF
	v1 := uint32(lo>>24) & 0xFFFFFF
	v2 := uint32(lo>>48) | (hi << 16)

	z := 0
	for u := 0; u < len(gaussian0Dist); u += 3 {
		w0 := gaussian0Dist[u+2]
		w1 := gaussian0Dist[u+1]
		w2 := gaussian0Dist[u+0]
		cc := (v0 - w0) >> 31
		cc = (v1 - w1 - cc) >> 31
		cc = (v2 - w2 - cc) >> 31
		z += int(cc)
	}

	return z
}

func berExp(p *prng, x, ccs fpr) int {
	s := int(fprTrunc(fprMul(x, fprInvLog2)))
	r := fprSub(x, fprMul(fprOf(int64(s)), fprLog2))

	sw := uint32(s)
	sw ^= (sw ^ 63) & -((63 - sw) >> 31)
	s = int(sw)

	z := fprUrsh((fprExpmP63(r, ccs)<<1)-1, s)

	var w uint32
	for i := 56; ; i -= 8 {
		w = p.getU8() - (uint32(z>>uint(i)) & 0xFF)
		if w != 0 || i == 0 {
			break
		}
	}

	return int(w >> 31)
}

func sampler(spc *samplerContext, mu, isigma fpr) int {
	s := int(fprFloor(mu))
	r := fprSub(mu, fprOf(int64(s)))

	dss := fprHalf(fprSqr(isigma))
	ccs := fprMul(isigma, spc.sigmaMin)

	for {
		z0 := gaussian0Sampler(&spc.p)
		b := int(spc.p.getU8()) & 1
		z := b + ((b<<1)-1)*z0

		x := fprMul(fprSqr(fprSub(fprOf(int64(z)), r)), dss)
		x = fprSub(x, fprMul(fprOf(int64(z0*z0)), fprInv2SqrSigma0))
		if berExp(&spc.p, x, ccs) != 0 {
			return s + z
		}
	}
}
