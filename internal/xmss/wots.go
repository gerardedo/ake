// SPDX-License-Identifier: Apache-2.0

package xmss

func baseW(input []byte, output []uint8) {
	var total byte
	bits := 0
	in := 0
	for i := range output {
		if bits == 0 {
			total = input[in]
			in++
			bits = 8
		}
		bits -= WOTSLogWidth
		output[i] = (total >> bits) & (WOTSWidth - 1)
	}
}

func chainLengths(message *[N]byte) (lengths [WOTSLen]uint8) {
	baseW(message[:], lengths[:WOTSLen1])
	checksum := uint32(0)
	for _, value := range lengths[:WOTSLen1] {
		checksum += WOTSWidth - 1 - uint32(value)
	}
	// WOTSLen2*log2(w) is 12 bits. RFC 8391 left-aligns them in the
	// two-byte checksum string before converting it to base w.
	checksum <<= 4
	encoded := [2]byte{byte(checksum >> 8), byte(checksum)}
	baseW(encoded[:], lengths[WOTSLen1:])
	return lengths
}

func chainInto(start *[N]byte, first, steps uint8, publicSeed *[N]byte, addr *address, out *[N]byte) {
	copy(out[:], start[:])
	var next [N]byte
	for i := first; i < first+steps && i < WOTSWidth; i++ {
		addr.setHash(uint32(i))
		randomizedFInto(out, publicSeed, addr, &next)
		clear(out[:])
		copy(out[:], next[:])
		clear(next[:])
	}
}

func wotsPrivateElementInto(seed *[N]byte, chainIndex uint32, out *[N]byte) {
	input := uint32Input(chainIndex)
	prfInto(seed, &input, out)
	clear(input[:])
}

func wotsPublic(seed, publicSeed *[N]byte, leafIndex uint32) (out [WOTSSignatureSize]byte) {
	var addr address
	addr.setType(addressOTS)
	addr.setOTS(leafIndex)
	for i := uint32(0); i < WOTSLen; i++ {
		addr.setChain(i)
		var secret, value [N]byte
		wotsPrivateElementInto(seed, i, &secret)
		chainInto(&secret, 0, WOTSWidth-1, publicSeed, &addr, &value)
		copy(out[int(i)*N:], value[:])
		clear(secret[:])
		clear(value[:])
	}
	return out
}

func wotsSignInto(seed, publicSeed, message *[N]byte, leafIndex uint32, out *[WOTSSignatureSize]byte) {
	lengths := chainLengths(message)
	var addr address
	addr.setType(addressOTS)
	addr.setOTS(leafIndex)
	for i := uint32(0); i < WOTSLen; i++ {
		addr.setChain(i)
		var secret, value [N]byte
		wotsPrivateElementInto(seed, i, &secret)
		chainInto(&secret, 0, lengths[i], publicSeed, &addr, &value)
		copy(out[int(i)*N:], value[:])
		clear(secret[:])
		clear(value[:])
	}
	clear(lengths[:])
}

func wotsPublicFromSignature(signature []byte, publicSeed, message *[N]byte, leafIndex uint32) (out [WOTSSignatureSize]byte, ok bool) {
	if len(signature) != WOTSSignatureSize {
		return out, false
	}
	lengths := chainLengths(message)
	var addr address
	addr.setType(addressOTS)
	addr.setOTS(leafIndex)
	for i := uint32(0); i < WOTSLen; i++ {
		var start [N]byte
		copy(start[:], signature[int(i)*N:int(i+1)*N])
		addr.setChain(i)
		var value [N]byte
		chainInto(&start, lengths[i], WOTSWidth-1-lengths[i], publicSeed, &addr, &value)
		copy(out[int(i)*N:], value[:])
		clear(start[:])
		clear(value[:])
	}
	clear(lengths[:])
	return out, true
}

func lTree(public *[WOTSSignatureSize]byte, publicSeed *[N]byte, leafIndex uint32) (out [N]byte) {
	var addr address
	addr.setType(addressLTree)
	addr.setLTree(leafIndex)
	length := WOTSLen
	for height := uint32(0); length > 1; height++ {
		parents := length / 2
		addr.setTreeHeight(height)
		for i := 0; i < parents; i++ {
			var left, right [N]byte
			copy(left[:], public[(2*i)*N:(2*i+1)*N])
			copy(right[:], public[(2*i+1)*N:(2*i+2)*N])
			addr.setTreeIndex(uint32(i))
			parent := randomizedH(&left, &right, publicSeed, &addr)
			copy(public[i*N:(i+1)*N], parent[:])
			clear(left[:])
			clear(right[:])
			clear(parent[:])
		}
		if length&1 != 0 {
			copy(public[parents*N:(parents+1)*N], public[(length-1)*N:length*N])
			length = parents + 1
		} else {
			length = parents
		}
	}
	copy(out[:], public[:N])
	return out
}
