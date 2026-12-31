# SPDX-License-Identifier: Apache-2.0
# Profile128 (DELTA = 1.0036, NADDS = 256)
# P2: 2 committed nyms (CBDC_MAXCOM = 2, CBDC_COM_ROWS = 3, CBDC_COM_RHO = 11, bnd_rho = 41)
from math import sqrt

vname = "p2_param"                     # variable name

deg   = 64                             # ring Rp degree d
mod   = 12289                          # ring Rp modulus p
dim   = (8 + 2 * 3, 40 + 5 * 1 + 2 * 11)  # (14, 67) dimensions of A in Rp^(m,n)

# partition of w: [r1,r2], [tau], [s1,s2], 5x[attr], 2x[rho]
wpart = [
    list(range(0, 16)),
    list(range(16, 24)),
    list(range(24, 40)),
    [40], [41], [42], [43], [44],
    list(range(45, 56)),
    list(range(56, 67)),
]
# l2-norm bounds: l2(r1,r2) <= 109, l2(s1,s2) <= sqrt(34034726), 5x(l2(attr) <= 64), 2x(l2(rho) <= 41)
wl2   = [109, 0, sqrt(34034726), 64, 64, 64, 64, 64, 41, 41]
wbin  = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0]  # binary coeffs: tau is binary

# Optional: some linf-norm bound on w.
# Tighter bounds result in smaller proofs.
wlinf = 5833
