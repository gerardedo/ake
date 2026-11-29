// SPDX-License-Identifier: Apache-2.0

package xmss

import "encoding/binary"

type address [8]uint32

func (a *address) setType(t uint32) {
	a[3] = t
	a[4], a[5], a[6], a[7] = 0, 0, 0, 0
}

func (a *address) setOTS(i uint32)        { a[4] = i }
func (a *address) setChain(i uint32)      { a[5] = i }
func (a *address) setHash(i uint32)       { a[6] = i }
func (a *address) setLTree(i uint32)      { a[4] = i }
func (a *address) setTreeHeight(i uint32) { a[5] = i }
func (a *address) setTreeIndex(i uint32)  { a[6] = i }
func (a *address) setKeyAndMask(i uint32) { a[7] = i }

func (a *address) bytes() (out [32]byte) {
	for i := range a {
		binary.BigEndian.PutUint32(out[4*i:], a[i])
	}
	return out
}
