#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Separate Python-stdlib re-derivation of strict ake-pq-v1 KATs, written by this project.

It includes an AES-256-GCM, for the sealed records the vectors fix, which
record/testdata/generate.py also uses when the cryptography package is absent.
It is written for checking fixed vectors and is neither fast nor constant
time.
"""

import hashlib
import hmac
import json
import sys

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P


def inv(x):
    return pow(x, P - 2, P)


def decompress(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    if y >= P:
        raise ValueError("non-canonical y")
    x2 = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        raise ValueError("not on curve")
    if x == 0 and sign:
        raise ValueError("bad sign")
    if x & 1 != sign:
        x = P - x
    return x, y


def decode_any(b):
    """The point a decoder reads that does not ask for the canonical
    encoding: y is reduced modulo p, and the sign bit is ignored where
    x = 0. The construction's rule never uses it; the signature vectors use
    it to show what a more permissive verifier accepts."""
    y = (int.from_bytes(b, "little") & ((1 << 255) - 1)) % P
    x, y = decompress(y.to_bytes(32, "little"))
    if x & 1 != b[31] >> 7:
        x = (P - x) % P
    return x, y


def ed_canonical(encoded):
    """Whether 32 bytes are the canonical encoding of a point."""
    try:
        decompress(encoded)
    except ValueError:
        return False
    return True


def compress(pt):
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_add(p, q):
    x1, y1 = p
    x2, y2 = q
    x3 = (x1 * y2 + x2 * y1) * inv(1 + D * x1 * x2 * y1 * y2) % P
    y3 = (y1 * y2 + x1 * x2) * inv(1 - D * x1 * x2 * y1 * y2) % P
    return x3, y3


def ed_mul(pt, k):
    acc = (0, 1)
    while k:
        if k & 1:
            acc = ed_add(acc, pt)
        pt = ed_add(pt, pt)
        k >>= 1
    return acc


B = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202 % P,
    46316835694926478169428394003475163141307993866256225615783033603165251855960 % P,
)


def sha512(b):
    return hashlib.sha512(b).digest()


def ed_scalar(seed):
    a = int.from_bytes(sha512(seed)[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed_public(seed):
    return compress(ed_mul(B, ed_scalar(seed)))


def ed_sign(seed, msg):
    h = sha512(seed)
    a = ed_scalar(seed)
    public = ed_public(seed)
    r = int.from_bytes(sha512(h[32:] + msg), "little") % L
    encoded_r = compress(ed_mul(B, r))
    challenge = int.from_bytes(sha512(encoded_r + public + msg), "little") % L
    return encoded_r + ((r + challenge * a) % L).to_bytes(32, "little")


def ed_equation(public, msg, sig, decompress=decompress):
    """Whether [S]B = R + [k]A holds, without the cofactor, for a canonically
    encoded R and A and an S below L. With decode_any in place of decompress
    it is the answer of a verifier that takes any encoding of R and A."""
    if len(sig) != 64:
        return False
    r, scalar = sig[:32], int.from_bytes(sig[32:], "little")
    if scalar >= L:
        return False
    challenge = int.from_bytes(sha512(r + public + msg), "little") % L
    try:
        right = ed_add(decompress(r), ed_mul(decompress(public), challenge))
    except ValueError:
        return False
    return compress(ed_mul(B, scalar)) == compress(right)


def ed_small_order(encoded):
    """Whether a canonically encoded point is one of the eight of small order."""
    return ed_mul(decompress(encoded), 8) == (0, 1)


def ed_key_valid(encoded):
    """Whether a key is the canonical encoding of a point of order exactly L.

    decompress refuses an encoding that does not re-encode to itself: a y
    that is not below p, and x = 0 with the sign bit set. A point that L
    takes to the identity is the identity itself or has order L, and the
    identity is refused, so the eight points of small order and every sum of
    one of them with a point of order L are refused.
    """
    if len(encoded) != 32:
        return False
    try:
        point = decompress(encoded)
    except ValueError:
        return False
    return point != (0, 1) and ed_mul(point, L) == (0, 1)


def ed_verify(public, msg, sig):
    """The construction's rule: a key of order L in its canonical encoding,
    the equation without the cofactor, and an R that is not a point of small
    order."""
    return (ed_key_valid(public) and ed_equation(public, msg, sig)
            and not ed_small_order(sig[:32]))


def x25519(scalar_bytes, point_bytes):
    scalar = int.from_bytes(scalar_bytes, "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    x1 = int.from_bytes(point_bytes, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for bit in reversed(range(255)):
        current = (scalar >> bit) & 1
        swap ^= current
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = current
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * inv(z2) % P).to_bytes(32, "little")


BASEPOINT = (9).to_bytes(32, "little")
SUITE = b"ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM"
ED_CORPUS_SUITE = b"ake-pq-v1/Ed25519-Signed/X25519-4DH/ML-KEM-768-OTK/HKDF-SHA256/AES-256-GCM"
COMPOSITE_LABEL = b"AKE-COMPSIG-MLDSA87-Ed25519-SHA512"
KDF_LABEL = b"ake-kdf-v1"
HANDSHAKE_LABEL = b"ake-handshake-v1"
TRANSCRIPT_LABEL = b"ake-transcript-v1"
SESSION_BINDING_LABEL = b"ake-session-binding-v1"
SPK_LABEL = b"ake-spk-v1"
SPK_ID_PREFIX = b"ake-spk-id-v1"
OTK_LABEL = b"ake-otk-v1"
EXPORT_LABEL = b"ake-export-v1"
DIR_I2R = b"ake-dir-i2r-v1"
DIR_R2I = b"ake-dir-r2i-v1"
KAT_EXPORT = b"ake-kat-export-v1"
RECORD_ROOT_EXPORT = b"ake-record-root-v1"
REKEY_INPUT_EXPORT = b"ake-record-rekey-input-v1"
CHANNEL_TAG_EXPORT = b"ake-record-channel-tag-v1"
LINK_REFUSAL_EXPORT = b"ake-record-link-refusal-v1"
LINK_ROOT_EXPORT = b"ake-record-link-root-v1"
PURPOSE_LABEL = b"ake-record-handshake-purpose-v1"
LINK_PURPOSE_LABEL = b"ake-record-link-purpose-v1"
ENVELOPE_PREFIX = b"ake-envelope-v1/"
ENVELOPE_LABEL = b"ake-envelope-v1"
ENVELOPE_SIGNATURE_LABEL = b"ake-envelope-signature-v1"
ENVELOPE_TRANSCRIPT_LABEL = b"ake-envelope-transcript-v1"


def lp(value):
    return len(value).to_bytes(2, "big") + value


def aad(*fields):
    return b"".join(len(field).to_bytes(4, "big") + field for field in fields)


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha384).digest()


def hkdf_expand(prk, info, size=32):
    output, previous, counter = b"", b"", 1
    while len(output) < size:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha384).digest()
        output += previous
        counter += 1
    return output[:size]


def hkdf(ikm, info):
    return hkdf_expand(hkdf_extract(b"\0" * 48, ikm), info, 48)


def _aes_sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF
        box[p] = q ^ rot(q, 1) ^ rot(q, 2) ^ rot(q, 3) ^ rot(q, 4) ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


AES_SBOX = _aes_sbox()


def _xtime(value):
    return ((value << 1) ^ (0x1B if value & 0x80 else 0)) & 0xFF


def aes256_round_keys(key):
    words = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        word = list(words[i - 1])
        if i % 8 == 0:
            word = [AES_SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= rcon
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            word = [AES_SBOX[b] for b in word]
        words.append([a ^ b for a, b in zip(words[i - 8], word)])
    return [sum(words[r * 4:r * 4 + 4], []) for r in range(15)]


def aes256_encrypt_block(round_keys, block):
    state = [b ^ k for b, k in zip(block, round_keys[0])]
    for rnd in range(1, 15):
        state = [AES_SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if rnd != 14:
            mixed = []
            for col in range(0, 16, 4):
                a = state[col:col + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[i] ^ total ^ _xtime(a[i] ^ a[(i + 1) % 4])
                          for i in range(4)]
            state = mixed
        state = [b ^ k for b, k in zip(state, round_keys[rnd])]
    return bytes(state)


def _ghash_multiply(x, y):
    product = 0
    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            product ^= y
        y = (y >> 1) ^ (0xE1 << 120) if y & 1 else y >> 1
    return product


def aes256_gcm_seal(key, nonce, plaintext, associated):
    """AES-256-GCM with a 96-bit nonce; returns ciphertext || tag."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("AES-256-GCM needs a 32-byte key and a 12-byte nonce")
    round_keys = aes256_round_keys(key)
    h = int.from_bytes(aes256_encrypt_block(round_keys, bytes(16)), "big")
    ciphertext = b""
    for index in range(0, len(plaintext), 16):
        counter = nonce + (index // 16 + 2).to_bytes(4, "big")
        stream = aes256_encrypt_block(round_keys, counter)
        ciphertext += bytes(a ^ b for a, b in zip(plaintext[index:index + 16], stream))
    digest = 0
    for data in (associated, ciphertext):
        for index in range(0, len(data), 16):
            block = data[index:index + 16].ljust(16, b"\0")
            digest = _ghash_multiply(digest ^ int.from_bytes(block, "big"), h)
    lengths = (len(associated) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    digest = _ghash_multiply(digest ^ int.from_bytes(lengths, "big"), h)
    mask = aes256_encrypt_block(round_keys, nonce + (1).to_bytes(4, "big"))
    tag = (digest ^ int.from_bytes(mask, "big")).to_bytes(16, "big")
    return ciphertext + tag


def unix_seconds(timestamp):
    """The signed 64-bit number of seconds in two's complement, most
    significant byte first: a time before 1970 has the top bit set."""
    return timestamp.to_bytes(8, "big", signed=True)


def spk_input(context, party, identity, timestamp, public):
    return (lp(SPK_LABEL) + lp(SUITE) + lp(context) + lp(party) + lp(identity)
            + unix_seconds(timestamp) + lp(public))


def otk_input(context, party, identity, timestamp, spk_id, spk_public, otk_id,
              x_public, mlkem_public):
    return (lp(OTK_LABEL) + lp(SUITE) + lp(context) + lp(party) + lp(identity)
            + unix_seconds(timestamp) + lp(spk_id.encode())
            + lp(spk_public) + lp(otk_id) + lp(x_public) + lp(mlkem_public))


def wire_string(value):
    return len(value).to_bytes(2, "big") + value


def check(name, got, expected):
    want = bytes.fromhex(expected)
    if got != want:
        print(f"FAIL {name}: got {got.hex()} want {expected}")
        return False
    return True


def run_case(case):
    ok = True
    # CIRCL independently derives the ML-DSA public keys and signatures.
    # Python's standard library supplies neither, so take only those parts
    # from the fixture and derive the classical components and all framing.
    def identity(seed_field, public_field):
        seed = bytes.fromhex(case[seed_field])
        ed_seed = hashlib.sha256(b"ake-test-ed25519-v1" + seed).digest()
        x_private = hashlib.sha256(b"ake-test-x25519-v1" + seed).digest()
        encoded = bytes.fromhex(case[public_field])
        if len(encoded) != 2592 + 32 + 32:
            raise ValueError(f"{public_field} has {len(encoded)} bytes")
        return ed_seed, x_private, encoded[:2592] + ed_public(ed_seed) + x25519(x_private, BASEPOINT)

    def sign(site, ed_seed, message):
        nonlocal ok
        rep = b"CompositeAlgorithmSignatures2025" + COMPOSITE_LABEL + b"\x00" + sha512(message)
        ok &= check(site + "_representative", rep, case[site + "_representative"])
        held = bytes.fromhex(case[site + "_signature"])
        if len(held) != 4627 + 64:
            raise ValueError(f"{site} signature has {len(held)} bytes")
        ed_sig = ed_sign(ed_seed, rep)
        if not ed_verify(ed_public(ed_seed), rep, held[4627:]):
            print(f"FAIL {site} Ed25519 signature verification")
            ok = False
        return held[:4627] + ed_sig

    initiator_seed, initiator_x_private, initiator_identity = identity("initiator_seed", "initiator_identity")
    responder_seed, responder_x_private, responder_identity = identity("receiver_seed", "responder_identity")
    ok &= check("initiator_identity", initiator_identity, case["initiator_identity"])
    ok &= check("responder_identity", responder_identity, case["responder_identity"])

    context = case["context"].encode()
    initiator_id = case["initiator_id"].encode()
    responder_id = case["responder_id"].encode()
    info = case["info"].encode()
    timestamp = case["timestamp"]
    spk_private = bytes.fromhex(case["spk_priv"])
    spk_public = x25519(spk_private, BASEPOINT)
    ok &= check("spk_public", spk_public, case["spk_public"])
    signed_spk = spk_input(context, responder_id, responder_identity, timestamp, spk_public)
    spk_signature = sign("spk", responder_seed, signed_spk)
    ok &= check("spk_signature", spk_signature, case["spk_signature"])
    spk_id = hashlib.sha384(SPK_ID_PREFIX + signed_spk).digest()[:16].hex()
    if spk_id != case["spk_id"]:
        print(f"FAIL spk_id: got {spk_id} want {case['spk_id']}")
        ok = False

    otk_private = bytes.fromhex(case["otk_priv"])
    otk_public = x25519(otk_private, BASEPOINT)
    mlkem_public = bytes.fromhex(case["otk_mlkem_public"])
    otk_id = case["otk_id"].encode()
    signed_otk = otk_input(context, responder_id, responder_identity, timestamp, spk_id,
                           spk_public, otk_id, otk_public, mlkem_public)
    otk_signature = sign("otk", responder_seed, signed_otk)
    ok &= check("otk_public", otk_public, case["otk_public"])
    ok &= check("otk_signature", otk_signature, case["otk_signature"])
    otk_digest = hashlib.sha384(aad(
        OTK_LABEL, spk_id.encode(), otk_id, otk_public, mlkem_public,
        otk_signature,
    )).digest()
    ok &= check("otk_digest", otk_digest, case["otk_digest"])

    ephemeral_private = bytes.fromhex(case["eph_priv"])
    ephemeral_public = x25519(ephemeral_private, BASEPOINT)
    ok &= check("ephemeral_public", ephemeral_public, case["ephemeral_public"])
    kem_ct = bytes.fromhex(case["kem_ciphertext"])
    kem_ss = bytes.fromhex(case["kem_shared_secret"])
    commitment = aad(
        HANDSHAKE_LABEL, SUITE, context, info, initiator_id, responder_id,
        initiator_identity, responder_identity, spk_id.encode(), spk_public, otk_id,
        otk_public, mlkem_public, ephemeral_public, kem_ct,
    )
    is_envelope = info.startswith(ENVELOPE_PREFIX)
    if is_envelope:
        # An Envelope's transcript hash covers the commitment alone: its
        # signature is made further down, over the record this hash keys.
        transcript = hashlib.sha384(aad(ENVELOPE_TRANSCRIPT_LABEL, commitment)).digest()
    else:
        signed = commitment
        initiator_signature = sign("initiator", initiator_seed, signed)
        transcript = hashlib.sha384(aad(TRANSCRIPT_LABEL, commitment)).digest()
    ok &= check("transcript_hash", transcript, case["transcript_hash"])
    binding = hashlib.sha384(aad(
        SESSION_BINDING_LABEL, SUITE, context, info, initiator_id, responder_id,
        initiator_identity, responder_identity,
    )).digest()
    ok &= check("session_binding", binding, case["session_binding"])

    dhs = [
        x25519(initiator_x_private, spk_public),
        x25519(ephemeral_private, responder_identity[-32:]),
        x25519(ephemeral_private, spk_public),
        x25519(ephemeral_private, otk_public),
    ]
    receiver_dhs = [
        x25519(spk_private, initiator_identity[-32:]),
        x25519(responder_x_private, ephemeral_public),
        x25519(spk_private, ephemeral_public),
        x25519(otk_private, ephemeral_public),
    ]
    if dhs != receiver_dhs:
        print("FAIL receiver DH derivation")
        ok = False
    for number, value in enumerate(dhs, start=1):
        ok &= check(f"dh{number}", value, case[f"dh{number}"])
    ikm = b"".join(dhs) + kem_ss
    ok &= check("ikm", ikm, case["ikm"])
    secret = hkdf(ikm,
                  aad(KDF_LABEL, SUITE, context, info, transcript))
    ok &= check("session_secret", secret, case["session_secret"])
    ok &= check("dir_i2r", hkdf_expand(secret, DIR_I2R), case["dir_i2r"])
    ok &= check("dir_r2i", hkdf_expand(secret, DIR_R2I), case["dir_r2i"])
    ok &= check("export", hkdf_expand(secret, aad(EXPORT_LABEL, SUITE, transcript, KAT_EXPORT)), case["export"])
    ok &= check("record_root_export", hkdf_expand(
        secret, aad(EXPORT_LABEL, SUITE, transcript, RECORD_ROOT_EXPORT)
    ), case["record_root_export"])
    ok &= check("rekey_input_export", hkdf_expand(
        secret, aad(EXPORT_LABEL, SUITE, transcript, REKEY_INPUT_EXPORT)
    ), case["rekey_input_export"])

    send_key = hkdf_expand(secret, DIR_I2R)

    def first_record(nonce, plaintext, caller_aad):
        return aes256_gcm_seal(send_key, bytes.fromhex(nonce), plaintext, aad(transcript, caller_aad))

    if is_envelope:
        # The one record of an Envelope, under the envelope's associated
        # data, and then the signature over the commitment and that record.
        caller_aad = bytes.fromhex(case["envelope_caller_aad"])
        envelope_aad = aad(ENVELOPE_LABEL, caller_aad)
        ok &= check("envelope_aad", envelope_aad, case["envelope_aad"])
        nonce = bytes.fromhex(case["envelope_nonce"])
        sealed = first_record(case["envelope_nonce"], bytes.fromhex(case["envelope_plaintext"]), envelope_aad)
        ok &= check("envelope_ciphertext", sealed, case["envelope_ciphertext"])
        signed = aad(ENVELOPE_SIGNATURE_LABEL, commitment, nonce,
                     hashlib.sha384(envelope_aad).digest(), hashlib.sha384(sealed).digest())
        initiator_signature = sign("initiator", initiator_seed, signed)
    ok &= check("initiator_signature", initiator_signature, case["initiator_signature"])

    bundle_wire = (b"\x01\x01" + wire_string(responder_id) + responder_identity + spk_public
                   + spk_signature + unix_seconds(timestamp))
    otk_wire = (b"\x01\x03" + wire_string(otk_id) + wire_string(spk_id.encode())
                + otk_public + mlkem_public + otk_signature)
    message_wire = (b"\x01\x02" + wire_string(initiator_id) + wire_string(responder_id)
                    + wire_string(info) + initiator_identity + ephemeral_public + wire_string(otk_id)
                    + wire_string(spk_id.encode()) + kem_ct + initiator_signature)
    ok &= check("bundle_wire", bundle_wire, case["bundle_wire"])
    ok &= check("otk_wire", otk_wire, case["otk_wire"])
    ok &= check("initial_message_wire", message_wire, case["initial_message_wire"])

    def export(label):
        return hkdf_expand(secret, aad(EXPORT_LABEL, SUITE, transcript, label))

    tag_export = export(CHANNEL_TAG_EXPORT)
    ok &= check("channel_tag_export", tag_export, case["channel_tag_export"])
    ok &= check("link_refusal_export", export(LINK_REFUSAL_EXPORT), case["link_refusal_export"])
    ok &= check("link_root_export", export(LINK_ROOT_EXPORT), case["link_root_export"])

    if is_envelope:
        # An Envelope: the handshake above over the prefixed application
        # info, around the record sealed and signed above.
        ok &= check("envelope_app_info", info[len(ENVELOPE_PREFIX):], case["envelope_app_info"].encode().hex())
        envelope_wire = (b"\x01\x04" + len(message_wire).to_bytes(4, "big") + message_wire
                         + nonce + len(sealed).to_bytes(4, "big") + sealed)
        ok &= check("envelope_wire", envelope_wire, case["envelope_wire"])
        ok &= check("envelope_digest", hashlib.sha384(envelope_wire).digest(), case["envelope_digest"])
        if (case["name"] == ENVELOPE_EMPTY_AAD_CASE) != (caller_aad == b""):
            print(f"FAIL envelope_caller_aad: only {ENVELOPE_EMPTY_AAD_CASE} has none")
            ok = False
        for name in case:
            if name.startswith(("purpose_", "link_purpose_", "empty_aad_")) and case[name]:
                print(f"FAIL {name}: an envelope has one record, its own")
                ok = False
        return ok

    if case["name"] == BEFORE_1970_CASE:
        # A time before 1970, and one first record with no caller associated
        # data in place of the purpose records: it is authenticated with
        # AAD(TH, ""), which is 56 bytes.
        if timestamp >= 0 or bundle_wire[-8] & 0x80 == 0:
            print("FAIL timestamp: not a time before 1970 with the top bit set on the wire")
            ok = False
        effective = aad(transcript, b"")
        if len(effective) != 56:
            print("FAIL empty_aad_effective_aad: not 56 bytes")
            ok = False
        ok &= check("empty_aad_effective_aad", effective, case["empty_aad_effective_aad"])
        ok &= check("empty_aad_ciphertext",
                    first_record(case["empty_aad_nonce"], bytes.fromhex(case["empty_aad_plaintext"]), b""),
                    case["empty_aad_ciphertext"])
        for name in case:
            if name.startswith(("envelope_", "purpose_", "link_purpose_")) and case[name]:
                print(f"FAIL {name}: set on the handshake whose first record has no caller associated data")
                ok = False
        return ok

    # The first records the record layer defines: one purpose byte, and the
    # longer record of a handshake toward a Link.
    ok &= check("purpose_aad", PURPOSE_LABEL, case["purpose_aad"])
    ok &= check("purpose_plaintext", b"\x01", case["purpose_plaintext"])
    ok &= check("purpose_ciphertext",
                first_record(case["purpose_nonce"], b"\x01", PURPOSE_LABEL),
                case["purpose_ciphertext"])
    ok &= check("link_purpose_aad", LINK_PURPOSE_LABEL, case["link_purpose_aad"])
    link_purpose = bytes.fromhex(case["link_purpose_plaintext"])
    # The vectors carry the 48 bytes d0 to ff where a Link has its options
    # digest, which record/testdata/generate.py derives.
    if (len(link_purpose) != 57 or link_purpose[0] != 2 or link_purpose[1:9] != tag_export[:8]
            or link_purpose[9:] != bytes(range(0xD0, 0x100))):
        print("FAIL link_purpose_plaintext: not purpose || channel tag || stand-in options digest")
        ok = False
    ok &= check("link_purpose_ciphertext",
                first_record(case["link_purpose_nonce"], link_purpose, LINK_PURPOSE_LABEL),
                case["link_purpose_ciphertext"])
    for name in case:
        if name.startswith(("envelope_", "empty_aad_")) and case[name]:
            print(f"FAIL {name}: set on a handshake with purpose records")
            ok = False
    return ok


# The cases testdata/kat.json holds, in order: the list katInputs returns in
# kat_test.go. A file with any other list fails, so a case that went missing
# does not pass for want of being run.
CASE_NAMES = [
    "strict-4dh-basic",
    "strict-4dh-distinct-domains",
    "strict-4dh-long-ids",
    "strict-4dh-multibyte-ids",
    "strict-4dh-before-1970",
    "envelope",
    "envelope-empty-aad",
]

# The case with a timestamp before 1970 and a first record that has no
# caller associated data, and the Envelope that has none.
BEFORE_1970_CASE = "strict-4dh-before-1970"
ENVELOPE_EMPTY_AAD_CASE = "envelope-empty-aad"

# The identifiers of this case have characters of two, three and four bytes
# in UTF-8. Every length this script writes is len() of a bytes value, so it
# counts bytes; the case fails for a script, or a library, that counts
# characters.
MULTIBYTE_CASE = "strict-4dh-multibyte-ids"


def has_each_width(text):
    widths = {len(character.encode()) for character in text}
    return {2, 3, 4} <= widths


SIGNATURE_SITES = ["bundle", "one-time prekey", "initial message"]
SIGNATURE_REFUSALS = ["cofactored_only", "non_canonical_r", "high_s", "small_order_r"]
# The two keys that are not canonically encoded. A decoder that takes them
# reads each as the identity point: y = 1 with the sign bit set where x = 0,
# and y = p + 1.
NON_CANONICAL_KEYS = {
    "sign_bit_key": bytes([1] + [0] * 30 + [0x80]),
    "high_y_key": (P + 1).to_bytes(32, "little"),
}
# The keys that are refused, each with its order when that is small: the sum
# of the signer's key and a point of order 8, the identity point, a point of
# order 8, and the identity point in the two encodings above.
KEY_REFUSALS = [("mixed_key", 0), ("small_order_key", 1), ("order8_key", 8),
                ("sign_bit_key", 1), ("high_y_key", 1)]
SIGNATURE_UNDER = {
    "mixed_key": "mixed_signature",
    "small_order_key": "small_order_key_signature",
    "order8_key": "order8_key_signature",
    "sign_bit_key": "sign_bit_key_signature",
    "high_y_key": "high_y_key_signature",
}
MESSAGE_UNDER = {
    "mixed_key": "mixed_message_sha256",
    "small_order_key": "small_order_key_message_sha256",
    "order8_key": "order8_key_message_sha256",
    "sign_bit_key": "sign_bit_key_message_sha256",
    "high_y_key": "high_y_key_message_sha256",
}


def signature_without_secret(key, message, order):
    """The signature (R, S) = ([s]B, s) under a key of small order.

    s is the SHA-512 of the message followed by a counter of two bytes,
    most significant first, reduced modulo L. The counter is the smallest
    for which k = SHA-512(R || key || message) is a multiple of the key's
    order as the 512-bit value and after reduction modulo L, so that [k]key
    is the identity point; for the identity point, of order 1, it is zero.
    """
    for counter in range(1 << 16):
        s = int.from_bytes(sha512(message + counter.to_bytes(2, "big")), "little") % L
        encoded_r = compress(ed_mul(B, s))
        k = int.from_bytes(sha512(encoded_r + key + message), "little")
        if k % order == 0 and (k % L) % order == 0:
            return encoded_r + s.to_bytes(32, "little")
    raise ValueError("no counter gives a signature")


def signature_with_order8_r(seed, encoded_t, message_under):
    """A key that is not of prime order and the signature under it whose R is
    the point T of order 8 that encoded_t encodes.

    The key is [a + c]B + T, with a the secret scalar of the seed, and the
    signature is (T, k*(a + c)) with k = SHA-512(T || key || message), the
    message being the one signed under that key. The counter c is the
    smallest, from zero, for which k leaves 7 when divided by 8 as the
    512-bit value and after reduction modulo L: [k]T is then -T and
    [S]B = T + [k]key holds.
    """
    a = ed_scalar(seed)
    point = ed_add(ed_mul(B, a), decompress(encoded_t))
    for counter in range(1 << 16):
        key = compress(point)
        k = int.from_bytes(sha512(encoded_t + key + message_under(key)), "little")
        if k % 8 == 7 and (k % L) % 8 == 7:
            return key, encoded_t + ((k % L) * (a + counter) % L).to_bytes(32, "little")
        point = ed_add(point, B)
    raise ValueError("no counter gives a signature")


def run_signature_vectors(vectors):
    """Checks testdata/kat-signatures.json at two of its three sites.

    The signed prekey's message and the handshake commitment are rebuilt from
    the file's inputs, the commitment once for each key a vector is signed
    under. The message of a one-time prekey contains its ML-KEM
    encapsulation key, of which the file gives the SHA-256 and which this
    script cannot derive, so that site is left to the Go test.
    """
    names = [site["name"] for site in vectors["sites"]]
    if names != SIGNATURE_SITES:
        print(f"FAIL signature sites: got {names} want {SIGNATURE_SITES}")
        return False
    sites = {site["name"]: site for site in vectors["sites"]}
    inputs, derived = vectors["inputs"], vectors["derived"]
    context = inputs["context"].encode()
    initiator_id = inputs["initiator_id"].encode()
    responder_id = inputs["responder_id"].encode()
    responder_identity = ed_public(bytes.fromhex(inputs["responder_seed"]))
    spk_public = x25519(bytes.fromhex(inputs["spk_priv"]), BASEPOINT)
    signed_spk = (lp(SPK_LABEL) + lp(ED_CORPUS_SUITE) + lp(context) + lp(responder_id)
                  + unix_seconds(inputs["timestamp"]) + lp(spk_public))
    spk_id = hashlib.sha256(SPK_ID_PREFIX + signed_spk).digest()[:16].hex()

    otk_public = x25519(bytes.fromhex(inputs["otk_priv"]), BASEPOINT)
    ephemeral_public = x25519(bytes.fromhex(inputs["eph_priv"]), BASEPOINT)

    def commitment(identity):
        # The commitment names the initiator's identity key.
        return aad(
            HANDSHAKE_LABEL, ED_CORPUS_SUITE, context, inputs["info"].encode(), initiator_id, responder_id,
            identity, responder_identity, spk_id.encode(), spk_public, inputs["otk_id"].encode(),
            otk_public,
            bytes.fromhex(derived["otk_mlkem_public_sha256"]),
            ephemeral_public,
            bytes.fromhex(inputs["kem_ciphertext_byte"]) * 1088,
        )

    order8_point = bytes.fromhex(derived["order8_point"])
    ok = True
    for name, seed, message_under in (
        ("bundle", bytes.fromhex(inputs["responder_seed"]), lambda identity: signed_spk),
        ("initial message", bytes.fromhex(inputs["initiator_seed"]), commitment),
    ):
        site = sites[name]
        public = ed_public(seed)
        message = message_under(public)
        ok &= check(f"{name} public_key", public, site["public_key"])
        ok &= check(f"{name} message_sha256", hashlib.sha256(message).digest(), site["message_sha256"])
        if not ed_verify(public, message, bytes.fromhex(site["accepted"])):
            print(f"FAIL {name}: the accepted signature does not verify")
            ok = False
        for refusal in SIGNATURE_REFUSALS:
            if ed_verify(public, message, bytes.fromhex(site[refusal])):
                print(f"FAIL {name}: {refusal} verifies")
                ok = False
        # Only the rule about R stands against this one.
        if not ed_equation(public, message, bytes.fromhex(site["small_order_r"])):
            print(f"FAIL {name}: small_order_r does not satisfy the equation without the cofactor")
            ok = False
        # non_canonical_r: R is the identity point written as p + 1. The
        # encoding of R refuses it, before the rule about a small-order R is
        # asked; a verifier that takes any encoding finds the equation to
        # hold and R to be the identity point.
        signature = bytes.fromhex(site["non_canonical_r"])
        if (signature[:32] != NON_CANONICAL_KEYS["high_y_key"] or ed_canonical(signature[:32])
                or ed_equation(public, message, signature)):
            print(f"FAIL {name}: non_canonical_r is not refused for the encoding of its R")
            ok = False
        if not ed_equation(public, message, signature, decode_any) or decode_any(signature[:32]) != (0, 1):
            print(f"FAIL {name}: non_canonical_r does not satisfy the equation once its R is decoded as the identity point")
            ok = False
        # order8_r_signature: R is the point of order 8, under a key that is
        # not of prime order. The equation holds for a canonically encoded R
        # and an S below L, and only the rule about R stands against the
        # signature; a rule that refused the identity point alone would not.
        key, signature = signature_with_order8_r(seed, order8_point, message_under)
        ok &= check(f"{name} order8_r_key", key, site["order8_r_key"])
        ok &= check(f"{name} order8_r_signature", signature, site["order8_r_signature"])
        key, signature = bytes.fromhex(site["order8_r_key"]), bytes.fromhex(site["order8_r_signature"])
        key_message = message_under(key)
        ok &= check(f"{name} order8_r message", hashlib.sha256(key_message).digest(), site["order8_r_message_sha256"])
        if signature[:32] != order8_point or not ed_equation(key, key_message, signature):
            print(f"FAIL {name}: order8_r_signature does not satisfy the equation with order8_point as R")
            ok = False
        if ed_mul(decompress(signature[:32]), 4) == (0, 1) or not ed_small_order(signature[:32]):
            print(f"FAIL {name}: the R of order8_r_signature is not refused as a point of order 8")
            ok = False
        if ed_key_valid(key) or ed_verify(key, key_message, signature):
            print(f"FAIL {name}: order8_r_key is accepted as a key")
            ok = False
        # The keys that are refused. Under each the equation holds for a
        # canonically encoded R that is not of small order and an S below L,
        # so only the rule about the key stands against the signature. A key
        # that is not canonically encoded is decoded as a verifier would that
        # takes any encoding, to show that the equation holds for it.
        for field, order in KEY_REFUSALS:
            key = bytes.fromhex(site[field])
            key_message = message_under(key)
            signature = bytes.fromhex(site[SIGNATURE_UNDER[field]])
            canonical = field not in NON_CANONICAL_KEYS
            decode = decompress if canonical else decode_any
            ok &= check(f"{name} {field} message", hashlib.sha256(key_message).digest(),
                        site[MESSAGE_UNDER[field]])
            if ed_canonical(key) != canonical:
                print(f"FAIL {name}: {field} is taken as canonically encoded: {not canonical}")
                ok = False
            if not ed_equation(key, key_message, signature, decode) or ed_small_order(signature[:32]):
                print(f"FAIL {name}: the signature under {field} is refused for something other than the key")
                ok = False
            if ed_key_valid(key) or ed_verify(key, key_message, signature):
                print(f"FAIL {name}: {field} is accepted as a key")
                ok = False
            if order:
                # A key of small order: the encoding of the point the file
                # names, and the signature nobody needs a secret for.
                want_key = NON_CANONICAL_KEYS.get(field, order8_point if order == 8 else compress((0, 1)))
                ok &= check(f"{name} {field}", key, want_key.hex())
                if ed_mul(decode(key), order) != (0, 1) or (order == 8 and ed_mul(decode(key), 4) == (0, 1)):
                    print(f"FAIL {name}: {field} is not a point of order {order}")
                    ok = False
                ok &= check(f"{name} {SIGNATURE_UNDER[field]}",
                            signature_without_secret(key, key_message, order), signature.hex())
    return ok


def main():
    with open(sys.argv[1], encoding="utf-8") as handle:
        vectors = json.load(handle)
    names = [case["name"] for case in vectors["cases"]]
    if names != CASE_NAMES:
        print(f"FAIL cases: got {names} want {CASE_NAMES}")
        return 1
    if len(sys.argv) > 2:
        with open(sys.argv[2], encoding="utf-8") as handle:
            if not run_signature_vectors(json.load(handle)):
                print("signature vectors FAILED")
                return 1
        print("PASS signature vectors")
    failures = 0
    for case in vectors["cases"]:
        if case["name"] == MULTIBYTE_CASE:
            for field in ("context", "initiator_id", "responder_id", "info"):
                if not has_each_width(case[field]):
                    print(f"FAIL {case['name']}: {field} lacks a character of two, three or four bytes")
                    failures += 1
        if run_case(case):
            print(f"PASS {case['name']}")
        else:
            failures += 1
    if failures:
        print(f"{failures}/{len(vectors['cases'])} cases FAILED")
        return 1
    print(f"all {len(vectors['cases'])} cases re-derived")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
