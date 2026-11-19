package merkle

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

// The reference is RFC 6962 section 2.1 written as the RFC writes it, recursively: MTH splits a
// list at the largest power of two below its length, and PATH follows the side the leaf is on.
// It shares nothing with the iterative verifier but the two hash functions' definitions.

func refLeaf(d []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, d...))
	return h[:]
}

func refNode(l, r []byte) []byte {
	h := sha256.Sum256(append(append([]byte{1}, l...), r...))
	return h[:]
}

func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return refLeaf(leaves[0])
	}
	k := split(len(leaves))
	return refNode(mth(leaves[:k]), mth(leaves[k:]))
}

func path(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := split(len(leaves))
	if m < k {
		return append(path(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(path(m-k, leaves[k:]), mth(leaves[:k]))
}

func leaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte(fmt.Sprintf("leaf %d", i))
	}
	return out
}

func TestEveryLeafOfEveryTreeUpTo70(t *testing.T) {
	for n := 1; n <= 70; n++ {
		ls := leaves(n)
		root := mth(ls)
		for m := 0; m < n; m++ {
			p := path(m, ls)
			if err := Verify(int64(m), int64(n), LeafHash(ls[m]), root, p); err != nil {
				t.Fatalf("leaf %d of %d: %v", m, n, err)
			}
		}
	}
}

// Every way of getting a proof slightly wrong must fail: another leaf, another index, another
// tree size, a flipped bit in any proof hash, a hash missing or added.
func TestWrongProofsFail(t *testing.T) {
	for n := 1; n <= 33; n++ {
		ls := leaves(n)
		root := mth(ls)
		for m := 0; m < n; m++ {
			p := path(m, ls)
			leaf := LeafHash(ls[m])
			if Verify(int64(m), int64(n), LeafHash([]byte("other")), root, p) == nil {
				t.Fatalf("%d/%d: another leaf verified", m, n)
			}
			for _, m2 := range []int{m - 1, m + 1} {
				if m2 >= 0 && m2 < n && Verify(int64(m2), int64(n), leaf, root, p) == nil {
					t.Fatalf("%d/%d: verified at index %d", m, n, m2)
				}
			}
			for i := range p {
				bad := make([][]byte, len(p))
				copy(bad, p)
				bad[i] = bytes.Clone(p[i])
				bad[i][i%32] ^= 1
				if Verify(int64(m), int64(n), leaf, root, bad) == nil {
					t.Fatalf("%d/%d: hash %d flipped and still verified", m, n, i)
				}
			}
			if len(p) > 0 && Verify(int64(m), int64(n), leaf, root, p[:len(p)-1]) == nil {
				t.Fatalf("%d/%d: a short proof verified", m, n)
			}
			if Verify(int64(m), int64(n), leaf, root, append(p, root)) == nil {
				t.Fatalf("%d/%d: a long proof verified", m, n)
			}
		}
	}
}

// The proof does not pin the tree's size: leaf 0's path in a tree of 3 also leads to that tree's
// root when read as a proof in a tree of 4. Only a signed checkpoint binds size and root, which
// is why the verifier requires the checkpoint's size to be the proof's.
func TestSizeIsNotBoundByTheProof(t *testing.T) {
	ls := leaves(3)
	if err := Verify(0, 4, LeafHash(ls[0]), mth(ls), path(0, ls)); err != nil {
		t.Fatalf("expected the size-3 proof to verify as size 4 too: %v", err)
	}
}

func TestOutOfRange(t *testing.T) {
	h := LeafHash(nil)
	for _, c := range []struct{ index, size int64 }{{0, 0}, {-1, 5}, {5, 5}, {6, 5}, {0, -1}} {
		if _, err := RootFromProof(c.index, c.size, h, nil); err == nil {
			t.Errorf("index %d in size %d was accepted", c.index, c.size)
		}
	}
	if _, err := RootFromProof(0, 2, h, [][]byte{make([]byte, 31)}); err == nil {
		t.Error("a 31-byte proof hash was accepted")
	}
}

// A single-leaf tree's root is the leaf hash, with an empty proof.
func TestSingleLeaf(t *testing.T) {
	h := LeafHash([]byte("x"))
	if err := Verify(0, 1, h, h, nil); err != nil {
		t.Fatal(err)
	}
}

func FuzzRootFromProof(f *testing.F) {
	f.Add(int64(3), int64(7), []byte("abc"), 3)
	f.Fuzz(func(t *testing.T, index, size int64, seed []byte, depth int) {
		if depth < 0 || depth > 70 {
			return
		}
		p := make([][]byte, depth)
		for i := range p {
			s := sha256.Sum256(append(seed, byte(i)))
			p[i] = s[:]
		}
		// Must not panic or loop, whatever the shape.
		_, _ = RootFromProof(index, size, LeafHash(seed), p)
	})
}
