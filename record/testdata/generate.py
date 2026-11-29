#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate kat.json with Python's hashlib and an AES-GCM that is not Go's.

This script is a cross-check and not a library dependency. CI runs it and
compares its output with kat.json. Treat any changed output as a protocol
change; do not regenerate a vector to make a test pass.

AES-GCM comes from the cryptography package when it is installed, and
otherwise from the project's own pure-Python AES-256-GCM in
testdata/crosscheck/ake_crosscheck.py, which needs the script to be run as a
file from the repository. Every block of the file, a Channel's, a Driver's
and a Link's, is produced with the one that is used. Run with cryptography
43.0.0 and run with the fallback, the script gives the file byte for byte.
Whichever is used, the output must equal the checked-in file:

    python3 -I record/testdata/generate.py | cmp - record/testdata/kat.json

Every record is header || IV || ciphertext || tag. Go draws a record's IV
inside its cryptographic module, in cipher.NewGCMWithRandomNonce; a vector
fixes it (record_iv), and the Go tests seal the vector's record under that
IV through a seam that only they reach, and open the vector's record as any
record is opened.
"""

import hashlib
import hmac
import json
import struct

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    import importlib.util
    import os
    import sys

    sys.dont_write_bytecode = True
    _path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..", "..", "testdata", "crosscheck", "ake_crosscheck.py",
    )
    _spec = importlib.util.spec_from_file_location("ake_crosscheck", _path)
    _crosscheck = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_crosscheck)

    class AESGCM:
        def __init__(self, key):
            self._key = bytes(key)

        def encrypt(self, nonce, data, associated_data):
            return _crosscheck.aes256_gcm_seal(
                self._key, bytes(nonce), bytes(data), bytes(associated_data)
            )


INITIAL_ROOT = bytes(range(32))
# One rekey-input export per rekey; two rekeys chain epochs 0 -> 1 -> 2.
REKEY_INPUTS = [bytes(range(32, 64)), bytes(range(96, 128))]
# The initiator's attempt number for each rekey: non-zero, different from each
# other and from the epoch they lead to.
REKEY_ATTEMPTS = [3, 7]
BINDING = bytes(range(64, 112))
PLAINTEXT = b"record-kat-plaintext"
CALLER_AAD = b"record-kat-aad"
SEQUENCES = 3
I2R, R2I = 0, 1


def hkdf_key(root, info, length):
    prk = hmac.digest(bytes(48), root, hashlib.sha384)
    output = b""
    block = b""
    for counter in range(1, (length + 47) // 48 + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        output += block
    return output[:length]


def mac(key, message):
    return hmac.new(key, message, hashlib.sha384).digest()


def rekey_combiner(carried, rekey_input, epoch):
    """The rekey combiner of SPEC section 11: every value it computes, by
    the names the specification gives them."""
    x = hashlib.sha384(
        aad(b"ake-record-rekey-context-v1", BINDING, struct.pack(">I", epoch))
    ).digest()
    c_q = mac(carried, b"ake-record-rekey-cq-v1" + x)
    c_h = mac(rekey_input, b"ake-record-rekey-ch-v1" + x)
    t_q = mac(carried, b"ake-record-rekey-tq-v1" + c_h)
    t_h = mac(rekey_input, b"ake-record-rekey-th-v1" + c_q)
    p = bytes(a ^ b for a, b in zip(t_q, t_h))
    return {
        "x": x,
        "c_q": c_q,
        "c_h": c_h,
        "t_q": t_q,
        "t_h": t_h,
        "p": p,
        "epoch_root": mac(p, b"ake-record-rekey-er-v1")[:32],
        "next_rekey_secret": mac(p, b"ake-record-rekey-rs-v1")[:32],
    }


def expand(root, label, epoch):
    info = label + struct.pack(">I", epoch)
    return hkdf_key(root, info, 32)


def step(chain):
    message = hmac.new(chain, b"ake-record-message-key-v1", hashlib.sha384).digest()
    nxt = hmac.new(chain, b"ake-record-next-chain-v1", hashlib.sha384).digest()
    return message[:32], nxt[:32]


def aad(*fields):
    return b"".join(struct.pack(">I", len(field)) + field for field in fields)


def record_iv(name):
    """The IV of the vector record called name: twelve bytes that differ
    from record to record."""
    return hashlib.sha384(b"record-kat-iv " + name.encode()).digest()[:12]


def confirmation(root, epoch, attempt, sender_direction):
    return hkdf_key(
        root,
        aad(
            b"ake-record-rekey-confirm-v1",
            BINDING,
            struct.pack(">I", epoch),
            struct.pack(">I", attempt),
            bytes([sender_direction]),
        ),
        32,
    )


def direction_vector(root, epoch, direction, chain_label):
    chain = expand(root, chain_label, epoch)
    out = {"chain": chain.hex(), "records": []}
    epoch_word = epoch | (0x80000000 if direction else 0)
    for sequence in range(SEQUENCES):
        message, nxt = step(chain)
        header = bytes([1, direction]) + struct.pack(">IQ", epoch_word, sequence)
        effective = aad(b"ake-record-aad-v1", header, CALLER_AAD)
        iv = record_iv(
            "epoch %d %s %d" % (epoch, "r2i" if direction else "i2r", sequence)
        )
        wire = header + iv + AESGCM(message).encrypt(iv, PLAINTEXT, effective)
        out["records"].append(
            {
                "sequence": sequence,
                "message_key": message.hex(),
                "next_chain": nxt.hex(),
                "header": header.hex(),
                "effective_aad": effective.hex(),
                "iv": iv.hex(),
                "record": wire.hex(),
            }
        )
        chain = nxt
    return out


rekey_secret = hkdf_key(
    INITIAL_ROOT,
    aad(b"ake-record-rekey-chain-v1", BINDING, struct.pack(">I", 0)),
    32,
)
out = {
    "comment": "ake record known-answer vector; generated by generate.py with Python hashlib/hmac and an AES-GCM that is not Go's.",
    "initial_root": INITIAL_ROOT.hex(),
    "binding": BINDING.hex(),
    "initial_rekey_secret": rekey_secret.hex(),
    "plaintext": PLAINTEXT.hex(),
    "caller_aad": CALLER_AAD.hex(),
    "rekeys": [],
    "epochs": [],
}
epoch_roots = [INITIAL_ROOT]
for index, rekey_input in enumerate(REKEY_INPUTS):
    epoch = index + 1
    combined = rekey_combiner(rekey_secret, rekey_input, epoch)
    root, rekey_secret = combined["epoch_root"], combined["next_rekey_secret"]
    epoch_roots.append(root)
    attempt = REKEY_ATTEMPTS[index]
    initiator_tag = confirmation(root, epoch, attempt, I2R)
    responder_tag = confirmation(root, epoch, attempt, R2I)
    out["rekeys"].append(
        {
            "epoch": epoch,
            "attempt": attempt,
            "rekey_input": rekey_input.hex(),
            "x": combined["x"].hex(),
            "c_q": combined["c_q"].hex(),
            "c_h": combined["c_h"].hex(),
            "t_q": combined["t_q"].hex(),
            "t_h": combined["t_h"].hex(),
            "p": combined["p"].hex(),
            "next_rekey_secret": rekey_secret.hex(),
            "initiator_confirmation": initiator_tag.hex(),
            "responder_confirmation": responder_tag.hex(),
            "initiator_confirmation_wire": (
                struct.pack(">II", epoch, attempt) + initiator_tag
            ).hex(),
            "responder_confirmation_wire": (
                struct.pack(">II", epoch, attempt) + responder_tag
            ).hex(),
        }
    )
for epoch, root in enumerate(epoch_roots):
    out["epochs"].append(
        {
            "epoch": epoch,
            "root": root.hex(),
            "i2r": direction_vector(root, epoch, I2R, b"ake-record-i2r-v1"),
            "r2i": direction_vector(root, epoch, R2I, b"ake-record-r2i-v1"),
        }
    )


CHAIN_LABELS = {I2R: b"ake-record-i2r-v1", R2I: b"ake-record-r2i-v1"}


def seal(root, epoch, direction, sequence, plaintext, caller_aad, iv):
    """One Channel record: the chain is walked to sequence and one key used."""
    chain = expand(root, CHAIN_LABELS[direction], epoch)
    for _ in range(sequence + 1):
        message, chain = step(chain)
    epoch_word = epoch | (0x80000000 if direction else 0)
    header = bytes([1, direction]) + struct.pack(">IQ", epoch_word, sequence)
    effective = aad(b"ake-record-aad-v1", header, caller_aad)
    return header + iv + AESGCM(message).encrypt(iv, plaintext, effective)


# A Driver's framing over the Channel above. Every frame starts with a kind:
# 0x00 a record, 0x01 a control frame. A record's plaintext starts with a
# type: 0x00 application data, 0x03 the opener of an epoch, whose payload is
# the sender's count of application records so far.
FRAME_RECORD, FRAME_CONTROL, FRAME_ANSWER, FRAME_REFUSAL = 0, 1, 2, 3
TYPE_DATA, TYPE_OPENER, TYPE_ANSWER, TYPE_ECHO, TYPE_READY, TYPE_ABANDONED = (
    0, 3, 4, 5, 6, 7,
)
TYPE_UNASSIGNED = 9
CHANNEL_AAD = b"record-kat-channel-aad"
OPENER_COUNT = 2
driver_aad = aad(b"ake-record-driver-v1", CHANNEL_AAD)


def record_frame(
    name, root, epoch, direction, sequence, kind, payload, record_aad
):
    """A record frame, whose record carries the IV record_iv(name) right
    after its header."""
    return bytes([FRAME_RECORD]) + seal(
        root, epoch, direction, sequence, bytes([kind]) + payload, record_aad,
        record_iv(name),
    )


first_rekey = out["rekeys"][0]
confirmation_frame = bytes([FRAME_CONTROL, I2R]) + bytes.fromhex(
    first_rekey["initiator_confirmation_wire"]
)
reply_frame = bytes([FRAME_CONTROL, R2I]) + bytes.fromhex(
    first_rekey["responder_confirmation_wire"]
)
out["driver"] = {
    "channel_aad": CHANNEL_AAD.hex(),
    "record_aad": driver_aad.hex(),
    "data_i2r": record_frame(
        "driver data_i2r", INITIAL_ROOT, 0, I2R, 0, TYPE_DATA, PLAINTEXT,
        driver_aad,
    ).hex(),
    "data_r2i": record_frame(
        "driver data_r2i", INITIAL_ROOT, 0, R2I, 0, TYPE_DATA, PLAINTEXT,
        driver_aad,
    ).hex(),
    "unassigned_type_r2i": record_frame(
        "driver unassigned_type_r2i", INITIAL_ROOT, 0, R2I, 1,
        TYPE_UNASSIGNED, b"x", driver_aad,
    ).hex(),
    "opener_count": OPENER_COUNT,
    "opener_i2r": record_frame(
        "driver opener_i2r", epoch_roots[1], 1, I2R, 0, TYPE_OPENER,
        struct.pack(">Q", OPENER_COUNT), driver_aad,
    ).hex(),
    "confirmation_frame": confirmation_frame.hex(),
    "reply_frame": reply_frame.hex(),
}

# A Link's derivations and framing. The three values a Link takes from a
# handshake are fixed here; the root vectors pin how a Session exports them.
LINK_ROOT = bytes(range(128, 160))
REFUSAL_KEY = bytes(range(160, 192))
TAG_EXPORT = bytes(range(192, 224))
SALT = bytes(range(16))
ECHO_NONCE = bytes(range(48, 64))
channel_tag = TAG_EXPORT[:8]


def link_options(resend, timeout, max_skip, window, channel_aad):
    """Durations in nanoseconds; max_skip and window after defaults."""
    digest = hashlib.sha384(
        b"ake-record-link-options-v1"
        + struct.pack(">QQQQQ", resend, timeout, max_skip, window, len(channel_aad))
        + channel_aad
    ).digest()
    inner = aad(b"ake-record-link-options-v1", channel_aad, digest)
    return {
        "resend_interval_ns": resend,
        "rekey_timeout_ns": timeout,
        "max_skip": max_skip,
        "replay_window": window,
        "channel_aad": channel_aad.hex(),
        "digest": digest.hex(),
        "driver_aad": inner.hex(),
        "record_aad": aad(b"ake-record-driver-v1", inner).hex(),
    }


# The first set leaves the limits at their defaults (a replay window of 64
# and a MaxSkip of 64) and has no channel associated data. The frames below
# are sealed under the second.
options = [
    link_options(1_000_000_000, 30_000_000_000, 64, 64, b""),
    link_options(250_000_000, 5_000_000_000, 128, 256, CHANNEL_AAD),
]
link_aad = bytes.fromhex(options[1]["record_aad"])
link_epoch_root = hkdf_key(
    LINK_ROOT, aad(b"ake-record-link-salted-root-v1", SALT), 32
)
refusal_mac = hmac.new(
    REFUSAL_KEY, b"ake-record-link-refusal-options-v1", hashlib.sha384
).digest()[:16]


def link_frame(name, direction, sequence, kind, payload):
    return channel_tag + record_frame(
        "link " + name, link_epoch_root, 0, direction, sequence, kind, payload,
        link_aad,
    )


answer = link_frame("answer_frame", R2I, 0, TYPE_ANSWER, b"")
out["link"] = {
    "link_root": LINK_ROOT.hex(),
    "refusal_key": REFUSAL_KEY.hex(),
    "tag_export": TAG_EXPORT.hex(),
    "channel_tag": channel_tag.hex(),
    "salt": SALT.hex(),
    "echo_nonce": ECHO_NONCE.hex(),
    "options": options,
    "epoch_root": link_epoch_root.hex(),
    # The answer travels as tag || 0x02 || salt || record, without the record
    # frame's own kind byte.
    "answer_frame": (
        channel_tag + bytes([FRAME_ANSWER]) + SALT + answer[len(channel_tag) + 1:]
    ).hex(),
    "echo_frame": link_frame("echo_frame", I2R, 0, TYPE_ECHO, ECHO_NONCE).hex(),
    "ready_frame": link_frame("ready_frame", R2I, 1, TYPE_READY, ECHO_NONCE).hex(),
    "data_frame": link_frame("data_frame", I2R, 1, TYPE_DATA, PLAINTEXT).hex(),
    "abandoned_frame": link_frame(
        "abandoned_frame", R2I, 2, TYPE_ABANDONED, b""
    ).hex(),
    "refusal_mac": refusal_mac.hex(),
    "refusal_frame": (channel_tag + bytes([FRAME_REFUSAL]) + refusal_mac).hex(),
    "control_frame": (channel_tag + confirmation_frame).hex(),
}

# Counters wider than one byte. Every vector above numbers its epochs,
# attempts and sequences below 256, so an encoding that kept only the low
# byte or two of a counter would reproduce them all. Here one record is
# sealed by the responder at an epoch and a sequence number whose bytes all
# differ, under the message key that one ratchet step gives from a stated
# chain key, and one pair of confirmations is derived from a stated epoch
# root for an epoch and an attempt of the same kind. The sequence number is
# given as a decimal string: it is past what a reader that keeps JSON
# numbers as doubles holds exactly.
WIDE_CHAIN = bytes(range(224, 256))
WIDE_ROOT = bytes(range(16, 48))
WIDE_EPOCH = 0x01020304
WIDE_SEQUENCE = 0x0102030405060708
WIDE_ATTEMPT = 0x0A0B0C0D
wide_message, wide_next = step(WIDE_CHAIN)
wide_header = bytes([1, R2I]) + struct.pack(
    ">IQ", WIDE_EPOCH | 0x80000000, WIDE_SEQUENCE
)
wide_effective = aad(b"ake-record-aad-v1", wide_header, CALLER_AAD)
wide_initiator_tag = confirmation(WIDE_ROOT, WIDE_EPOCH, WIDE_ATTEMPT, I2R)
wide_responder_tag = confirmation(WIDE_ROOT, WIDE_EPOCH, WIDE_ATTEMPT, R2I)
wide_iv = record_iv("wide_counters")
out["wide_counters"] = {
    "epoch": WIDE_EPOCH,
    "sequence": str(WIDE_SEQUENCE),
    "chain": WIDE_CHAIN.hex(),
    "message_key": wide_message.hex(),
    "next_chain": wide_next.hex(),
    "header": wide_header.hex(),
    "effective_aad": wide_effective.hex(),
    "iv": wide_iv.hex(),
    "record": (
        wide_header
        + wide_iv
        + AESGCM(wide_message).encrypt(wide_iv, PLAINTEXT, wide_effective)
    ).hex(),
    "root": WIDE_ROOT.hex(),
    "attempt": WIDE_ATTEMPT,
    "initiator_confirmation": wide_initiator_tag.hex(),
    "responder_confirmation": wide_responder_tag.hex(),
    "initiator_confirmation_wire": (
        struct.pack(">II", WIDE_EPOCH, WIDE_ATTEMPT) + wide_initiator_tag
    ).hex(),
    "responder_confirmation_wire": (
        struct.pack(">II", WIDE_EPOCH, WIDE_ATTEMPT) + wide_responder_tag
    ).hex(),
}
print(json.dumps(out, indent=2))
