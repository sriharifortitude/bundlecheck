// Package merkle checks inclusion proofs in an RFC 6962 Merkle tree, as RFC 9162 section 2.1.3.2
// describes, which is how Rekor proves an entry is in its log.
package merkle

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

// LeafHash is the hash of a leaf: SHA-256 of 0x00 and the leaf's data.
func LeafHash(data []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	return h.Sum(nil)
}

func nodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// RootFromProof computes the root a leaf hash and its audit path lead to, for the leaf at index
// in a tree of size leaves.
func RootFromProof(index, size int64, leaf []byte, path [][]byte) ([]byte, error) {
	if index < 0 || size <= 0 || index >= size {
		return nil, fmt.Errorf("leaf %d cannot be in a tree of %d leaves", index, size)
	}
	for i, p := range path {
		if len(p) != sha256.Size {
			return nil, fmt.Errorf("proof hash %d is %d bytes, not %d", i, len(p), sha256.Size)
		}
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range path {
		if sn == 0 {
			return nil, errors.New("the proof is longer than the tree is deep")
		}
		if fn%2 == 1 || fn == sn {
			r = nodeHash(p, r)
			if fn%2 == 0 {
				for fn%2 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return nil, errors.New("the proof is shorter than the tree is deep")
	}
	return r, nil
}

// Verify checks that the leaf at index is in the tree of the given size and root.
func Verify(index, size int64, leaf, root []byte, path [][]byte) error {
	got, err := RootFromProof(index, size, leaf, path)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, root) {
		return errors.New("the proof leads to a different root")
	}
	return nil
}
