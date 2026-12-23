/*
Copyright IBM Corp. All Rights Reserved.
SPDX-License-Identifier: Apache-2.0
*/

package whir

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/polynomial"
	"github.com/stretchr/testify/require"
)

func TestDifFFTLazyMatchesGnark(t *testing.T) {
	q := fr.Modulus()
	qMinus1 := new(big.Int).Sub(q, big.NewInt(1))
	var maxElem fr.Element
	maxElem.SetBigInt(qMinus1)

	for _, logN := range []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14} {
		n := 1 << logN
		dom := domain(n)
		tw, err := dom.Twiddles()
		require.NoError(t, err)

		// Random inputs
		a := make([]fr.Element, n)
		for i := range a {
			_, err := a[i].SetRandom()
			require.NoError(t, err)
		}
		want := append([]fr.Element(nil), a...)
		dom.FFT(want, fft.DIF, fft.WithNbTasks(1))

		got := append([]fr.Element(nil), a...)
		difFFTLazy(got, tw, 0)

		for i := range got {
			require.Equal(t, want[i], got[i], "random mismatch at logN=%d idx=%d", logN, i)
		}

		// Extreme boundary inputs: 0, q-1, 1, alternating
		for i := range a {
			switch i % 4 {
			case 0:
				a[i] = maxElem
			case 1:
				a[i].SetZero()
			case 2:
				a[i].SetOne()
			case 3:
				a[i] = maxElem
			}
		}
		want = append([]fr.Element(nil), a...)
		dom.FFT(want, fft.DIF, fft.WithNbTasks(1))

		got = append([]fr.Element(nil), a...)
		difFFTLazy(got, tw, 0)

		for i := range got {
			require.Equal(t, want[i], got[i], "boundary mismatch at logN=%d idx=%d", logN, i)
		}
	}
}

func TestSHA256TwoPaddedMatchesStdlib(t *testing.T) {
	if !hasHWSHA256 {
		t.Skip("hardware SHA-256 not available")
	}
	for _, tc := range []struct {
		msgLen int
		bits   uint64
	}{
		{0, 0},
		{55, 55 * 8},
		{65, 65 * 8},
		{513, 513 * 8},
		{545, 545 * 8},
	} {
		msgLen := tc.msgLen
		nBlocks := (msgLen + 9 + 63) / 64
		bufA := make([]byte, nBlocks*64)
		bufB := make([]byte, nBlocks*64)
		for i := range msgLen {
			bufA[i] = byte((i*31 + 7) & 0xff)
			bufB[i] = byte((i*17 + 123) & 0xff)
		}
		bufA[msgLen] = 0x80
		bufB[msgLen] = 0x80
		binary.BigEndian.PutUint64(bufA[nBlocks*64-8:], tc.bits)
		binary.BigEndian.PutUint64(bufB[nBlocks*64-8:], tc.bits)

		var gotA, gotB Digest
		sha256TwoPadded(&gotA, &gotB, bufA, bufB, nBlocks)
		require.Equal(t, sha256.Sum256(bufA[:msgLen]), gotA, "msgLen=%d stream A", msgLen)
		require.Equal(t, sha256.Sum256(bufB[:msgLen]), gotB, "msgLen=%d stream B", msgLen)
	}
}

func TestVectorKernelsMatchReference(t *testing.T) {
	const n = 257
	a := make([]fr.Element, n)
	b := make([]fr.Element, n)
	for i := range n {
		_, err := a[i].SetRandom()
		require.NoError(t, err)
		_, err = b[i].SetRandom()
		require.NoError(t, err)
	}
	var scalar fr.Element
	_, err := scalar.SetRandom()
	require.NoError(t, err)

	// subVecInPlace
	wantSub := append([]fr.Element(nil), a...)
	for i := range n {
		wantSub[i].Sub(&wantSub[i], &b[i])
	}
	gotSub := append([]fr.Element(nil), a...)
	subVecInPlace(gotSub, b)
	require.Equal(t, wantSub, gotSub)

	// addScaledVec
	wantAdd := append([]fr.Element(nil), a...)
	for i := range n {
		var tmp fr.Element
		tmp.Mul(&scalar, &b[i])
		wantAdd[i].Add(&wantAdd[i], &tmp)
	}
	gotAdd := append([]fr.Element(nil), a...)
	addScaledVec(gotAdd, b, &scalar)
	require.Equal(t, wantAdd, gotAdd)

	// innerProd
	var wantIP, tmp fr.Element
	for i := range n {
		tmp.Mul(&a[i], &b[i])
		wantIP.Add(&wantIP, &tmp)
	}
	gotIP := innerProd(a, b)
	require.Equal(t, wantIP, gotIP)

	// addScaledVec2
	var scalar2 fr.Element
	_, err = scalar2.SetRandom()
	require.NoError(t, err)
	wantAdd2 := append([]fr.Element(nil), a...)
	addScaledVec2Generic(wantAdd2, b, &scalar, a, &scalar2)
	gotAdd2 := append([]fr.Element(nil), a...)
	addScaledVec2(gotAdd2, b, &scalar, a, &scalar2)
	require.Equal(t, wantAdd2, gotAdd2)

	// mulVecLazy (canonicalize lazy [0, 2q) output via Add(&x, &zero))
	var zero fr.Element
	wantMul := make([]fr.Element, n)
	mulVecLazyGeneric(wantMul, a, b)
	gotMul := make([]fr.Element, n)
	mulVecLazy(gotMul, a, b)
	for i := range n {
		gotMul[i].Add(&gotMul[i], &zero)
	}
	require.Equal(t, wantMul, gotMul)

	// fromMontLazy
	wantFM := append([]fr.Element(nil), a...)
	fromMontLazyGeneric(wantFM)
	gotFM := append([]fr.Element(nil), a...)
	fromMontLazy(gotFM)
	for i := range n {
		gotFM[i].Add(&gotFM[i], &zero)
	}
	require.Equal(t, wantFM, gotFM)

	// subVecInPlaceGeneric parity
	wantSubG := append([]fr.Element(nil), a...)
	subVecInPlaceGeneric(wantSubG, b)
	require.Equal(t, wantSubG, gotSub)

	// subBottom3Stages (requires multiple of 8)
	sub8 := make([]fr.Element, 64)
	for i := range sub8 {
		_, err := sub8[i].SetRandom()
		require.NoError(t, err)
	}
	wantBot := append([]fr.Element(nil), sub8...)
	subBottom3StagesGeneric(wantBot)
	gotBot := append([]fr.Element(nil), sub8...)
	subBottom3Stages(gotBot)
	require.Equal(t, wantBot, gotBot)

	// difFFTLazyGeneric parity
	dom := domain(64)
	tw, err := dom.Twiddles()
	require.NoError(t, err)
	wantFFT := append([]fr.Element(nil), sub8...)
	difFFTLazyGeneric(wantFFT, tw, 0)
	gotFFT := append([]fr.Element(nil), sub8...)
	difFFTLazy(gotFFT, tw, 0)
	require.Equal(t, wantFFT, gotFFT)

	// packStdLeaf16Fast
	leaf := make([]fr.Element, 16)
	for i := range leaf {
		_, err := leaf[i].SetRandom()
		require.NoError(t, err)
		leaf[i].Mul(&leaf[i], &stdOne)
	}
	var wantPack, gotPack [16 * fr.Bytes]byte
	packStdLeaf16(wantPack[:], leaf)
	packStdLeaf16Fast(gotPack[:], leaf)
	require.Equal(t, wantPack, gotPack)

	// subVec4InPlace, copySub4, and addScaledVec boundary tests (0, q-1, random, non-mult of 8).
	var qMinusOne fr.Element
	qMinusOne.SetOne().Neg(&qMinusOne)
	for _, m := range []int{1, 7, 8, 9, 19, 64} {
		t0 := make([]fr.Element, m)
		t1 := make([]fr.Element, m)
		t2 := make([]fr.Element, m)
		t3 := make([]fr.Element, m)
		for i := range m {
			switch i % 4 {
			case 0:
				t0[i], t1[i], t2[i], t3[i] = fr.Element{}, qMinusOne, fr.Element{}, qMinusOne
			case 1:
				t0[i], t1[i], t2[i], t3[i] = qMinusOne, fr.Element{}, qMinusOne, fr.Element{}
			case 2:
				t0[i], t1[i], t2[i], t3[i] = qMinusOne, qMinusOne, qMinusOne, qMinusOne
			default:
				_, err := t0[i].SetRandom()
				require.NoError(t, err)
				_, err = t1[i].SetRandom()
				require.NoError(t, err)
				_, err = t2[i].SetRandom()
				require.NoError(t, err)
				_, err = t3[i].SetRandom()
				require.NoError(t, err)
			}
		}
		w0 := append([]fr.Element(nil), t0...)
		w1 := append([]fr.Element(nil), t1...)
		w2 := append([]fr.Element(nil), t2...)
		w3 := append([]fr.Element(nil), t3...)
		subVecInPlaceGeneric(w2, w0)
		subVecInPlaceGeneric(w3, w1)
		subVecInPlaceGeneric(w1, w0)
		subVecInPlaceGeneric(w3, w2)

		g0 := append([]fr.Element(nil), t0...)
		g1 := append([]fr.Element(nil), t1...)
		g2 := append([]fr.Element(nil), t2...)
		g3 := append([]fr.Element(nil), t3...)
		subVec4InPlace(g0, g1, g2, g3)
		require.Equal(t, w0, g0, "subVec4InPlace q0 m=%d", m)
		require.Equal(t, w1, g1, "subVec4InPlace q1 m=%d", m)
		require.Equal(t, w2, g2, "subVec4InPlace q2 m=%d", m)
		require.Equal(t, w3, g3, "subVec4InPlace q3 m=%d", m)

		c0 := make([]fr.Element, m)
		c1 := make([]fr.Element, m)
		c2 := make([]fr.Element, m)
		c3 := make([]fr.Element, m)
		copySub4(c0, c1, c2, c3, t0, t1, t2, t3)
		require.Equal(t, w0, c0, "copySub4 c0 m=%d", m)
		require.Equal(t, w1, c1, "copySub4 c1 m=%d", m)
		require.Equal(t, w2, c2, "copySub4 c2 m=%d", m)
		require.Equal(t, w3, c3, "copySub4 c3 m=%d", m)

		var sc fr.Element
		_, err := sc.SetRandom()
		require.NoError(t, err)
		wantAS := append([]fr.Element(nil), t0...)
		addScaledVecGeneric(wantAS, t1, &sc)
		gotAS := append([]fr.Element(nil), t0...)
		addScaledVec(gotAS, t1, &sc)
		require.Equal(t, wantAS, gotAS, "addScaledVec m=%d", m)
	}
}

func TestEncodeBitRevAndHashCPUMatchesReference(t *testing.T) {
	for _, logN := range []int{2, 4, 8, 10, 12, 14} {
		n := 1 << logN
		table := make(polynomial.MultiLin, n)
		for i := range table {
			_, err := table[i].SetRandom()
			require.NoError(t, err)
		}

		// Reference univariate coefficients via multiLinToUnivar.
		univar := make([]fr.Element, n)
		multiLinToUnivar(univar, table)

		for _, logInvRate := range []int{1, 2, 3, 4} {
			logDomain := logN + logInvRate
			size := 1 << logDomain
			dom := domain(size)

			for _, stdForm := range []bool{false, true} {
				want := make([]fr.Element, size)
				copy(want[:n], univar)
				if stdForm {
					for i := range n {
						want[i].Mul(&want[i], &stdOne)
					}
				}
				dom.FFT(want, fft.DIF, fft.WithNbTasks(1))

				got := encodeBitRevAndHashCPU(table, logDomain, 0, nil, nil, stdForm)
				require.Equal(t, want, got, "logN=%d logInvRate=%d stdForm=%v", logN, logInvRate, stdForm)
				putFrSlice(got)
			}
		}
	}
}

func BenchmarkDifFFTLazy(b *testing.B) {
	const n = 1 << 14
	dom := domain(n)
	tw, err := dom.Twiddles()
	require.NoError(b, err)
	orig := make([]fr.Element, n)
	for i := range orig {
		_, _ = orig[i].SetRandom()
	}
	a := make([]fr.Element, n)
	b.ResetTimer()
	for b.Loop() {
		copy(a, orig)
		difFFTLazy(a, tw, 0)
	}
}

func BenchmarkMulVecLazy(b *testing.B) {
	const n = 1 << 14
	src := make([]fr.Element, n)
	tw := make([]fr.Element, n)
	dst := make([]fr.Element, n)
	for i := range n {
		_, _ = src[i].SetRandom()
		_, _ = tw[i].SetRandom()
	}
	b.ResetTimer()
	for b.Loop() {
		mulVecLazy(dst, src, tw)
	}
}

func BenchmarkEncodeBitRevStd(b *testing.B) {
	const n = 1 << 18
	table := make(polynomial.MultiLin, n)
	for i := range n {
		_, _ = table[i].SetRandom()
	}
	for _, tc := range []struct {
		name      string
		logDomain int
	}{
		{"n18_logD20", 20},
		{"n18_logD21", 21},
	} {
		b.Run(tc.name, func(b *testing.B) {
			// Warm up cached domains, twiddles, and buffer pool.
			putFrSlice(encodeBitRevAndHashCPU(table, tc.logDomain, 0, nil, nil, true))
			b.ResetTimer()
			for b.Loop() {
				res := encodeBitRevAndHashCPU(table, tc.logDomain, 0, nil, nil, true)
				putFrSlice(res)
			}
		})
	}
}
