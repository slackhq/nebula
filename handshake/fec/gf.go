package fec

// Arithmetic over GF(2^8) with the reducing polynomial x^8+x^4+x^3+x^2+1 (0x11d).
// Addition is XOR. Multiplication uses log/exp tables; the exp table is doubled so
// the sum of two logs never needs reducing mod 255.

const gfPoly = 0x11d

var (
	gfExp [510]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := range 255 {
		gfExp[i] = byte(x)
		gfExp[i+255] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= gfPoly
		}
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// gfInv returns the multiplicative inverse of a. a must be non-zero.
func gfInv(a byte) byte {
	return gfExp[255-int(gfLog[a])]
}

func mulTable(c byte) (t [256]byte) {
	lc := int(gfLog[c])
	for s := 1; s < 256; s++ {
		t[s] = gfExp[int(gfLog[s])+lc]
	}
	return t
}

// mulAdd computes dst ^= c*src element-wise. dst must be at least as long as src.
func mulAdd(dst, src []byte, c byte) {
	switch c {
	case 0:
		return
	case 1:
		for i, s := range src {
			dst[i] ^= s
		}
		return
	}

	t := mulTable(c)
	for i, s := range src {
		dst[i] ^= t[s]
	}
}

// mulScale computes dst *= c element-wise in place.
func mulScale(dst []byte, c byte) {
	switch c {
	case 0:
		clear(dst)
		return
	case 1:
		return
	}

	t := mulTable(c)
	for i, s := range dst {
		dst[i] = t[s]
	}
}

// coefficient returns the generator matrix entry for repair symbol index row and
// data symbol index col. Repair rows are a Cauchy matrix 1/(x_row + y_col) with
// x_row = row and y_col = col: rows are always >= k and columns < k so the two
// sets are disjoint, which makes every square submatrix invertible and the
// systematic code [I; C] MDS. A row depends only on its index, never on how many
// repair symbols exist, so new repair symbols can be generated at any time.
func coefficient(row, col int) byte {
	return gfInv(byte(row) ^ byte(col))
}

// solve solves m*x = rhs in place via Gauss-Jordan elimination without
// pivoting, where m is a flat n x n Cauchy matrix (every leading principal
// minor is non-zero) and row r of rhs lives in out at missing[r]*symSize.
// It returns false if a zero pivot is encountered.
func solve(m []byte, n int, out []byte, missing []byte, symSize int) bool {
	for col := range n {
		pivot := m[col*n+col]
		if pivot == 0 {
			return false
		}
		pivotRow := out[int(missing[col])*symSize : (int(missing[col])+1)*symSize]
		if pivot != 1 {
			scale := gfInv(pivot)
			for c := col + 1; c < n; c++ {
				m[col*n+c] = gfMul(m[col*n+c], scale)
			}
			mulScale(pivotRow, scale)
		}
		for r := range n {
			if r == col {
				continue
			}
			f := m[r*n+col]
			if f == 0 {
				continue
			}
			for c := col + 1; c < n; c++ {
				m[r*n+c] ^= gfMul(f, m[col*n+c])
			}
			dstRow := out[int(missing[r])*symSize : (int(missing[r])+1)*symSize]
			mulAdd(dstRow, pivotRow, f)
		}
	}
	return true
}
