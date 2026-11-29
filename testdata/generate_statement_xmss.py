#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Generate the ake statement XMSS-SHA2_10_256 known-answer vector.

This is a from-scratch RFC 8391 implementation. It deliberately shares no
source, constants module, or intermediate values with the Go implementation.
"""

import hashlib
import json
from pathlib import Path

N = 32
HEIGHT = 10
LEAVES = 1 << HEIGHT
W = 16
LEN1 = 64
LEN2 = 3
WOTS_LEN = LEN1 + LEN2
OID = 1
COMPOSITE_SIGNATURE_SIZE = 4627 + 64


def u32(value):
    return value.to_bytes(4, "big")


def pad(value):
    return value.to_bytes(N, "big")


def prf(key, value):
    return hashlib.sha256(pad(3) + key + value).digest()


def hash_f(key, value):
    return hashlib.sha256(pad(0) + key + value).digest()


def hash_h(key, left, right):
    return hashlib.sha256(pad(1) + key + left + right).digest()


def h_msg(randomizer, root, index, message):
    return hashlib.sha256(pad(2) + randomizer + root + index.to_bytes(N, "big") + message).digest()


def address(kind, ots=0, chain=0, hash_step=0, height=0, tree_index=0, key_mask=0):
    if kind == 0:
        words = [0, 0, 0, kind, ots, chain, hash_step, key_mask]
    elif kind == 1:
        words = [0, 0, 0, kind, ots, height, tree_index, key_mask]
    else:
        words = [0, 0, 0, kind, 0, height, tree_index, key_mask]
    return b"".join(u32(word) for word in words)


def f_masked(value, public_seed, *, ots, chain_index, step):
    key = prf(public_seed, address(0, ots=ots, chain=chain_index, hash_step=step, key_mask=0))
    mask = prf(public_seed, address(0, ots=ots, chain=chain_index, hash_step=step, key_mask=1))
    return hash_f(key, bytes(a ^ b for a, b in zip(value, mask)))


def h_masked(left, right, public_seed, *, kind, leaf, height, tree_index):
    kwargs = dict(kind=kind, ots=leaf, height=height, tree_index=tree_index)
    key = prf(public_seed, address(key_mask=0, **kwargs))
    left_mask = prf(public_seed, address(key_mask=1, **kwargs))
    right_mask = prf(public_seed, address(key_mask=2, **kwargs))
    return hash_h(
        key,
        bytes(a ^ b for a, b in zip(left, left_mask)),
        bytes(a ^ b for a, b in zip(right, right_mask)),
    )


def base_w(data, count):
    out = []
    for byte in data:
        out.extend((byte >> 4, byte & 15))
        if len(out) >= count:
            return out[:count]
    return out


def chain_lengths(message_digest):
    lengths = base_w(message_digest, LEN1)
    checksum = sum(W - 1 - value for value in lengths) << 4
    lengths.extend(base_w(checksum.to_bytes(2, "big"), LEN2))
    return lengths


def chain(value, first, steps, public_seed, leaf, chain_index):
    for step in range(first, min(first + steps, W)):
        value = f_masked(value, public_seed, ots=leaf, chain_index=chain_index, step=step)
    return value


def wots_private(seed, chain_index):
    return prf(seed, chain_index.to_bytes(N, "big"))


def wots_public(seed, public_seed, leaf):
    return [chain(wots_private(seed, i), 0, W - 1, public_seed, leaf, i) for i in range(WOTS_LEN)]


def wots_sign(seed, public_seed, leaf, digest):
    lengths = chain_lengths(digest)
    return b"".join(chain(wots_private(seed, i), 0, lengths[i], public_seed, leaf, i) for i in range(WOTS_LEN))


def wots_from_signature(signature, public_seed, leaf, digest):
    lengths = chain_lengths(digest)
    return [
        chain(signature[i * N:(i + 1) * N], lengths[i], W - 1 - lengths[i], public_seed, leaf, i)
        for i in range(WOTS_LEN)
    ]


def l_tree(nodes, public_seed, leaf):
    height = 0
    nodes = list(nodes)
    while len(nodes) > 1:
        parents = [
            h_masked(nodes[i], nodes[i + 1], public_seed, kind=1, leaf=leaf, height=height, tree_index=i // 2)
            for i in range(0, len(nodes) - 1, 2)
        ]
        if len(nodes) & 1:
            parents.append(nodes[-1])
        nodes = parents
        height += 1
    return nodes[0]


def fs_gen(state):
    return prf(state, bytes(N)), prf(state, (1).to_bytes(N, "big"))


def build_tree(initial_state, public_seed):
    levels = [[]]
    state = initial_state
    for leaf in range(LEAVES):
        state, output = fs_gen(state)
        levels[0].append(l_tree(wots_public(output, public_seed, leaf), public_seed, leaf))
    for height in range(HEIGHT):
        current = levels[height]
        levels.append([
            h_masked(current[i], current[i + 1], public_seed, kind=2, leaf=0, height=height, tree_index=i // 2)
            for i in range(0, len(current), 2)
        ])
    return levels


def state_at(initial_state, index):
    state = initial_state
    for _ in range(index):
        state, _ = fs_gen(state)
    return state


def sign(state, randomizer_key, public_key, levels, index, message):
    root = public_key[4:36]
    public_seed = public_key[36:]
    next_state, output = fs_gen(state)
    randomizer = prf(randomizer_key, index.to_bytes(N, "big"))
    digest = h_msg(randomizer, root, index, message)
    signature = u32(index) + randomizer + wots_sign(output, public_seed, index, digest)
    for height in range(HEIGHT):
        signature += levels[height][(index >> height) ^ 1]
    return signature, next_state


def verify(public_key, message, signature):
    if len(public_key) != 68 or int.from_bytes(public_key[:4], "big") != OID or len(signature) != 2500:
        return False
    root = public_key[4:36]
    public_seed = public_key[36:]
    index = int.from_bytes(signature[:4], "big")
    if index >= LEAVES:
        return False
    randomizer = signature[4:36]
    digest = h_msg(randomizer, root, index, message)
    node = l_tree(wots_from_signature(signature[36:36 + WOTS_LEN * N], public_seed, index, digest), public_seed, index)
    offset = 36 + WOTS_LEN * N
    for height in range(HEIGHT):
        sibling = signature[offset + height * N:offset + (height + 1) * N]
        if (index >> height) & 1:
            node = h_masked(sibling, node, public_seed, kind=2, leaf=0, height=height, tree_index=index >> (height + 1))
        else:
            node = h_masked(node, sibling, public_seed, kind=2, leaf=0, height=height, tree_index=index >> (height + 1))
    return node == root


def main():
    initial_state = bytes(range(32))
    randomizer_key = bytes(range(32, 64))
    public_seed = bytes(range(64, 96))
    message = b"ake statement XMSS conformance v1"
    levels = build_tree(initial_state, public_seed)
    public_key = u32(OID) + levels[-1][0] + public_seed
    flattened = b"".join(node for level in levels for node in level)
    cases = []
    for index in (0, 1, 1023):
        state = state_at(initial_state, index)
        signature, next_state = sign(state, randomizer_key, public_key, levels, index, message)
        assert verify(public_key, message, signature)
        cases.append({
            "index": index,
            "state": state.hex(),
            "signature": signature.hex(),
            "next_state": next_state.hex(),
        })
    vector = {
        "profile": "XMSS-SHA2_10_256 with forward-evolving FsGen",
        "initial_state": initial_state.hex(),
        "randomizer_key": randomizer_key.hex(),
        "public_seed": public_seed.hex(),
        "public_key": public_key.hex(),
        "tree_sha384": hashlib.sha384(flattened).hexdigest(),
        "message": message.hex(),
        "framing": {},
        "cases": cases,
    }
    key_id = bytes(range(48))
    index = 17
    kind = 1
    statement_input = b"ake-statement-input-v1" + key_id + u32(index) + bytes([kind]) + hashlib.sha384(message).digest()
    static = bytes((i * 3) & 255 for i in range(COMPOSITE_SIGNATURE_SIZE))
    xmss_signature = u32(index) + bytes((i * 5 + 7) & 255 for i in range(4, 2500))
    wire = b"AKSG" + bytes([1]) + key_id + u32(index) + bytes([kind]) + static + xmss_signature
    vector["framing"] = {
        "key_id": key_id.hex(),
        "index": index,
        "kind": kind,
        "statement_input": statement_input.hex(),
        "signature_wire_sha384": hashlib.sha384(wire).hexdigest(),
    }
    output = Path(__file__).with_name("statement-xmss-kat.json")
    output.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
