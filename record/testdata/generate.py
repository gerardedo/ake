#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate kat.json with Python's hashlib and an AES-GCM that is not Go's.

This script is a cross-check and not a library dependency. CI runs it and
compares its output with kat.json. Treat any changed output as a protocol
change; do not regenerate a vector to make a test pass.

The script runs as a file from the repository: it takes Ed25519 and X25519
from the project's own pure-Python implementations in
testdata/crosscheck/ake_crosscheck.py, and the ML-DSA-87 components of the
in-band cases' identities and signatures, which it cannot compute, from
inband-mldsa.json beside it. AES-GCM comes from the cryptography package
when it is installed, and otherwise from the AES-256-GCM of that same file.
Every block of the file, a Channel's, a Driver's and a Link's, is produced
with the one that is used. Run with cryptography 43.0.0 and run with the
fallback, the script gives the file byte for byte. Whichever is used, the
output must equal the checked-in file:

    python3 -I record/testdata/generate.py | cmp - record/testdata/kat.json

Every record is header || IV || ciphertext || tag. Go draws a record's IV
inside its cryptographic module, in cipher.NewGCMWithRandomNonce; a vector
fixes it (record_iv), and the Go tests seal the vector's record under that
IV through a seam that only they reach, and open the vector's record as any
record is opened.
"""

import hashlib
import hmac
import importlib.util
import json
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
_path = os.path.join(_HERE, "..", "..", "testdata", "crosscheck", "ake_crosscheck.py")
_spec = importlib.util.spec_from_file_location("ake_crosscheck", _path)
_crosscheck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_crosscheck)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:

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
    # The same options with an in-band signer: one byte 0x01 after the AAD.
    signed = hashlib.sha384(
        b"ake-record-link-options-v1"
        + struct.pack(">QQQQQ", resend, timeout, max_skip, window, len(channel_aad))
        + channel_aad
        + b"\x01"
    ).digest()
    return {
        "resend_interval_ns": resend,
        "rekey_timeout_ns": timeout,
        "max_skip": max_skip,
        "replay_window": window,
        "channel_aad": channel_aad.hex(),
        "digest": digest.hex(),
        "driver_aad": inner.hex(),
        "record_aad": aad(b"ake-record-driver-v1", inner).hex(),
        "digest_with_signer": signed.hex(),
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


def channel_instance(channel_root):
    """The instance identifier of the channel whose epoch-0 root is
    channel_root."""
    return hkdf_key(
        channel_root, aad(b"ake-record-channel-instance-v1", BINDING), 32
    )


# The instance identifier of the Link's channel above: derived from the
# channel's epoch-0 root, which is the root the responder's salt gives, and
# not from the Link's root export.
out["link"]["channel_instance"] = channel_instance(link_epoch_root).hex()


# The composite signatures of the in-band rekey: ML-DSA-87 || Ed25519 over
# the RFC 10073-style representative of the message under the label of its
# kind, which is also the ML-DSA context.
INBAND_OFFER_COMPOSITE_LABEL = b"AKE-RECORD-INBAND-OFFER-V1-MLDSA87-Ed25519-SHA512"
INBAND_ANSWER_COMPOSITE_LABEL = b"AKE-RECORD-INBAND-ANSWER-V1-MLDSA87-Ed25519-SHA512"
MLDSA_PUBLIC_SIZE = 2592
MLDSA_SIGNATURE_SIZE = 4627
# The identity seeds of the in-band cases: the channel initiator signs the
# offers and the channel responder the answers.
INBAND_INITIATOR_SEED = b"record inband vector initiator"
INBAND_RESPONDER_SEED = b"record inband vector responder"

with open(os.path.join(_HERE, "inband-mldsa.json"), encoding="utf-8") as _f:
    INBAND_MLDSA = json.load(_f)


def composite_representative(label, message):
    return (
        b"CompositeAlgorithmSignatures2025"
        + label
        + b"\x00"
        + hashlib.sha512(message).digest()
    )


class InbandIdentity:
    """A test identity of the in-band cases: SHA-256 of each component's
    label followed by the seed gives its three private components, with the
    X25519 scalar clamped. The ML-DSA-87 public key is a fixed input; the
    Ed25519 and X25519 public keys are computed here."""

    def __init__(self, seed, mldsa_public):
        self.seed = seed
        self.ed_seed = hashlib.sha256(b"ake-test-ed25519-v1" + seed).digest()
        scalar = bytearray(hashlib.sha256(b"ake-test-x25519-v1" + seed).digest())
        scalar[0] &= 248
        scalar[31] &= 127
        scalar[31] |= 64
        self.mldsa_public = bytes.fromhex(mldsa_public)
        assert len(self.mldsa_public) == MLDSA_PUBLIC_SIZE
        self.public = (
            self.mldsa_public
            + _crosscheck.ed_public(self.ed_seed)
            + _crosscheck.x25519(bytes(scalar), _crosscheck.BASEPOINT)
        )

    def sign(self, label, message, mldsa_signature):
        """The composite signature over message under label: the fixed
        ML-DSA-87 component, checked for its length, and the Ed25519
        component computed here, which must verify."""
        mldsa_signature = bytes.fromhex(mldsa_signature)
        assert len(mldsa_signature) == MLDSA_SIGNATURE_SIZE
        representative = composite_representative(label, message)
        ed_signature = _crosscheck.ed_sign(self.ed_seed, representative)
        assert _crosscheck.ed_verify(
            self.public[MLDSA_PUBLIC_SIZE:MLDSA_PUBLIC_SIZE + 32],
            representative,
            ed_signature,
        )
        return mldsa_signature + ed_signature


INBAND_INITIATOR = InbandIdentity(
    INBAND_INITIATOR_SEED, INBAND_MLDSA["initiator_mldsa_public"]
)
INBAND_RESPONDER = InbandIdentity(
    INBAND_RESPONDER_SEED, INBAND_MLDSA["responder_mldsa_public"]
)


def inband_case(name, channel_root, root, carried, epoch, attempt, prim, mldsa):
    """One in-band rekey from epoch to epoch + 1 of the channel whose epoch-0
    root is channel_root: its instance identifier, the admission key of
    epoch, the two cores, the messages the two identities sign and their
    signatures, the tags over each core and its signature, the transcript
    over the cores, the rekey input and the rekey derivation that follows
    it. prim holds, as hex, the offer's XPub and the answer's XPub, the
    offer's EK, the answer's CT and the two shared secrets: what the
    primitives give for one case's inputs, so that both cores are valid.
    mldsa holds the ML-DSA-87 components of the case's two signatures."""
    assert mldsa["name"] == name
    instance = channel_instance(channel_root)
    admit_key = hkdf_key(
        root,
        aad(b"ake-record-inband-admit-v1", BINDING, struct.pack(">I", epoch)),
        32,
    )
    xpub_i, xpub_r, ek, ct, ss_k, ss_x = (bytes.fromhex(v) for v in prim)
    head = struct.pack(">II", epoch + 1, attempt)
    offer_core = head + xpub_i + ek
    answer_core = head + xpub_r + ct
    offer_message = aad(
        b"ake-record-inband-offer-sig-v1", BINDING, instance, offer_core
    )
    answer_message = aad(
        b"ake-record-inband-answer-sig-v1",
        BINDING,
        instance,
        offer_core,
        answer_core,
    )
    offer_signature = INBAND_INITIATOR.sign(
        INBAND_OFFER_COMPOSITE_LABEL, offer_message, mldsa["offer"]
    )
    answer_signature = INBAND_RESPONDER.sign(
        INBAND_ANSWER_COMPOSITE_LABEL, answer_message, mldsa["answer"]
    )
    offer_body = offer_core + offer_signature
    answer_body = answer_core + answer_signature
    assert len(offer_body) == len(answer_body) == 6299
    offer_tag = mac(admit_key, b"ake-record-inband-offer-v1" + offer_body)[:32]
    answer_tag = mac(admit_key, b"ake-record-inband-answer-v1" + answer_body)[:32]
    transcript = hashlib.sha384(
        aad(
            b"ake-record-inband-transcript-v1",
            BINDING,
            instance,
            struct.pack(">I", epoch + 1),
            struct.pack(">I", attempt),
            offer_core,
            answer_core,
        )
    ).digest()
    # HKDF-SHA384 with the transcript as its salt and a label as its info.
    prk = mac(transcript, ss_k + ss_x)
    rekey_input = mac(prk, b"ake-record-inband-rekey-input-v1" + b"\x01")[:32]
    combined = rekey_combiner(carried, rekey_input, epoch + 1)
    next_admit_key = hkdf_key(
        combined["epoch_root"],
        aad(b"ake-record-inband-admit-v1", BINDING, struct.pack(">I", epoch + 1)),
        32,
    )
    return {
        "name": name,
        "channel_root": channel_root.hex(),
        "channel_instance": instance.hex(),
        "root": root.hex(),
        "rekey_secret": carried.hex(),
        "epoch": epoch,
        "attempt": attempt,
        "offer_core": offer_core.hex(),
        "answer_core": answer_core.hex(),
        "initiator_seed": INBAND_INITIATOR.seed.hex(),
        "responder_seed": INBAND_RESPONDER.seed.hex(),
        "initiator_identity": INBAND_INITIATOR.public.hex(),
        "responder_identity": INBAND_RESPONDER.public.hex(),
        "offer_message": offer_message.hex(),
        "answer_message": answer_message.hex(),
        "offer_signature": offer_signature.hex(),
        "answer_signature": answer_signature.hex(),
        "ss_k": ss_k.hex(),
        "ss_x": ss_x.hex(),
        "admit_key": admit_key.hex(),
        "offer_tag": offer_tag.hex(),
        "answer_tag": answer_tag.hex(),
        "transcript": transcript.hex(),
        "rekey_input": rekey_input.hex(),
        "next_epoch_root": combined["epoch_root"].hex(),
        "next_rekey_secret": combined["next_rekey_secret"].hex(),
        "next_admit_key": next_admit_key.hex(),
    }


# The public values and shared secrets of the in-band cases, as the primitives
# give them for the inputs of TestInbandKATFromPrimitives: X25519 of two fixed
# scalars at the base point, the encapsulation key of an ML-KEM-1024 key seed,
# and the ciphertext and shared secret of an encapsulation under fixed
# randomness. The script needs neither primitive; the Go test reproduces them.
PRIM0_XPUB_I = "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
PRIM0_XPUB_R = "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
PRIM0_EK = (
    "4b94c29450111191823b3514c9ac1ea3d9825ccb86393a2dfb04654fa2192d37"
    "bfad1c497c6502eee5ca80a73bfce0baf5a54a88585a401397a3d232f426a7af"
    "b082bc21a44317090eaac7592c2ea88a653c4491ea193931335f52e989a3c4cc"
    "56d9c553732d57c470fb41ab759b65d2d04445382fcd9c4e344a1128fa9e11e0"
    "4358e192ed014b23232a7ee2b22e23717f44111ee33575399c37646da9813ec9"
    "b212afe94e5dc5c2330a7294cc1f4234a6d3fbb4f1685ab8892c04acb17cd1c1"
    "70d7b0611b6a7176c794cc8c67f55fc923c2ad203100f365991882c30243d778"
    "13843b5ec7c964032263706092ecf00c7516be64e4598ca4226c069bb5e67e41"
    "75cf2286c8dd5c488a6c5861f31baa0bd0269470e8b551dd3bcd38c86c12f9cd"
    "b176c77dc8b6c02a701f478902c8553f694c0d82727b4c4a5c2c1041212aa127"
    "4808b82111b377ec75214e9b1978f76004d4139d98613f4b8e98d20af7b53407"
    "3a509a959b7a7564f9b40ca218bf61829320a8502017954d328d7ac6c769ec29"
    "700756e7b0685b340d5e118059504a49a9a50a10198eb10a5784678eb427d7b4"
    "babb9552933b062897973e1318eaf0a0eac37584a65401b1703e042accd83753"
    "1483f241cadcd1c1d378119e694429db199ac891e4c5343757085bb3ae783667"
    "350c4458d97672e861e80b1d2679510ea3a6f2360c77a46942c7a06a554d2280"
    "80c84b47aef14db17620cb16c06ab30a1be4cda7082be9f87e9c211c46916349"
    "a5ba8eaa5201c7294a3c0885b53b657452108825ec646c90a04612324ee7d031"
    "afe5343132cbef67b6efb1a5ec2809b773538ce77b3d8b04eb0b3c2256011e4c"
    "716c19a8ba0752bf71492117649f0615c3290fc29a46fde4bd52db9286d60338"
    "8244259c15a7ac2b640a60cc03376a5841a3fb8a473568fa9b1a267215f34c01"
    "697b0f0e627175d72105b7707c29b9e614bdc33a6f6c818a95370b427882d7b4"
    "76796a9ec6eb993274cd9b2391a82ba45e3393d2e9ae9721ca9d6c1b988b5827"
    "713f90a6585de9433528c02b03ce10bb5f720138d0fbb4c30c1266b918e52925"
    "dfe17b37f95d22bca54f475919ac859098c0f0d08ac5875ef29b56fd141e6ef1"
    "5f700a0b66f39595c588177373c4669b21bc071e4c3aa5f0b4a31b6258f35da2"
    "4ac3cd29c7f2092410c5078355b138fb53a6b9ae6e0b9c08243e7baa45c47376"
    "eb8c7f13d4cf51aa736fa31540c9241f370da544bf9f9c28d9a57e2f2a7ca95a"
    "4e4b466e641ab3bcc76adf1139d567a6f12b52f3a65e7ec0aae26bcaa8c55833"
    "b04e59998ebc9a1930fbb6d2233c53d2c1f8b9518e3c2de73a19dee6b380a5b3"
    "2971cf64e129fd6c1fa6e75d4a234501e966dd3a540af5c8f4f34a6b4a253ee2"
    "8492566d5e67c6f55855fcb0506fb06c156744d9a03a31a26fa94cad14f157b7"
    "f303d07a69c773768fcb4d079c09059703a0c3a94de4b99ea3a2f16583d0f917"
    "0a3950db07b4f0bc30802927f9f7961b6259892636a9502a2705303637799dd3"
    "44da451c1cf7bf67840ceb3079ab8c6b8c1927f64053c612450c45c9e603bc16"
    "666e596b3471e103b6f15447424d17022048111ffbd37e1c670f64f14b8a7b32"
    "b94c1a49b45dd2fc38cd5289d910ad63602cf5e13042c64ac6797b89fb551ad0"
    "8e05a92d200cccb7e712ef23c9312cb350f029ab537e287347fd3075ac10906a"
    "783f1c6c07ccb88f41228c4be1c640f790b5c3a5d5d3ca792495d74bc4615626"
    "58c07ac600276b924ab5bc9be1f0494cb76f82f460a7480972663381e1699960"
    "61d799859ec54d4f5ca5c411c01db1597b165977669de13a928a34afbac258fe"
    "a8c4764239c9421dc3119bf5b47699206978327b1c5345ef746a7983841f056e"
    "2534100ab24d4e9abbd0b17c6a95bd4c3c0e40f69e1612aceeb28b99086c9511"
    "6e7204273893390bf46b899b36286b0ebf1947bb9884f732ca27da82b19b5dc0"
    "cc7f8885714910888b2310c4f9319d410b34e6433b9003e2176bb99525745610"
    "6e8952163b8ba592530cc5aa0aeb43ad398fe9e97baa523d7a4431677c3d3af0"
    "719e475db85ca95af5089beabeb05b2faab4896ba60f81c88472a57b46a82882"
    "6a0cdfb446f8189182d2bf5eac4ec1cc5deaf599c8a13e48235406d17ffddc83"
    "44b6c66984a868aa92fa02227a086950eb0c8701ed58dc628776b983882e1175"
)
PRIM0_CT = (
    "e3181072a536b08b26fcee1d36fa0ebbb6826a9388ac4dd8aebebf8561087fcc"
    "9da397d4febceece0c3465ea0c0839a882ca7eca9931c328a8841441f68e9466"
    "46f8d8cdb3b7b9fdadf17105915f0a46335ee57a3e6d99de15ed9943f842fd5e"
    "980f4ee8ce20e458ad9dd25c496aa952841ea6eb4f6a0332ee926036ff4a0d0a"
    "a466f5a4912fcb75fa7e7c4bff8cd498a827c690f72016ed6b53b48ccaa48ac1"
    "9b9a65ed3a3449a4c73f87eafa2434a7319a7960bbc358c725f816b6d37f077b"
    "8745de72c8a9533de68536ea69438b4854a9fdfd925fb334d717d1592e6fb466"
    "2b065e635cf69816dbcd8c1ddaa16d3076114bd15abac744b7fbb81989d894d2"
    "7fe2e2dec0a3b6ed188e45ddfcbe1a436daaa5f9d213a975d7bc347fba1ee419"
    "187efc022a7cdc81851502e6d900a195976757eb138ee7cda03c85e5d39a25c8"
    "5eac68a003188951161f4f236d0a80ae21eedfc1789abc6295763c2be282f625"
    "1007a2106ffdb917ab9240467c749e9184f4924e7d882b5b1bed85ea69245edb"
    "9c826859be44ceffcecd11c48c344e5e67ef9106ce130eb8d6914c8bffe39ac0"
    "d399e6b587ec468cdd7b0851261b4c8aeec87ac0d5e5c2c56a599c4e1543d799"
    "cfea30a70c1ba88f851e01843d2868226dc057f85c5d94597a8c79d3a1c80861"
    "6b5914732b5db1561a102173cd134f193f830d8270ae3d5ee0186ec8c230c37c"
    "7bb00588a613d88b0e6f7122989e7ba120aee8b4fa96bcaee108e7a9b9b3a658"
    "70a7caf8d7f0fa64832d91e62cd0d763f20cfec18a7ae5e1d3e7d88230b93fac"
    "fcdb8b1cad4d16a1d490ef1fb6b659e3b35ceb2280443f3a5b657d4d4f250e3e"
    "06abb48dde8366d0ddca58bb8a60c9bfb06e6e61d063b4874500f1fba515e581"
    "5939d901b146d11d3c31531ba0da536bf60b6b005fc06794e05729fc2c76d66d"
    "b0f7770bdf1800fb5e7e437fb93b4f6e69e168c135a403a7f4113eed038cae09"
    "c45b8316eac7f8bd8dbbd32728d8d922947278fbe65276878d4f69809b6b44c8"
    "809ce37f99e0412ed77316dd8b0154729b35715a5a941105e9b8ccd4a7bffdce"
    "84a19d35a1a30ab91cdc9aa1ad69f7b6ab4627407680fed47445dc4867a46261"
    "d0c0349d5709695b934baa1de9a6ed28fa02ddfa990a2f692d491f43020ce7e1"
    "88c7e16955d21619d6469c30fe8a954eadcb12832f8d735e33db9ac3066acffd"
    "3318edf50cc91d3f9c7a92bc0877ae5619cbfdb2028d9b0f81c116da8beae2f0"
    "0022720067bf20d10bce0e0c5900606dd28627018177faa78e4c71f380ea9f44"
    "06638b11350d71a4849aa610198064c6269cea93e712f9b269de6391048a7d39"
    "532dbe5a48aeabd7b8cd92de929d07fd70563eea3ecc8e4fcb3afa7bdeff8fc8"
    "cf6f43ffba0dfefc32c82c9b39355a089f699744fbf5cc27bb57097239cbba0f"
    "34a3c14c5e59a038c1d1e28c0d672c0fa972804668cca0b748cee97e6c649469"
    "21ddbc63c3787fb8ec5d1dc94809f2bf9d05fb87531cab22b580a4b9a259898d"
    "108bc25382adac3b401c1e4dcbc1aca81ca1b4e3f49407662ff7d5eaf7886a58"
    "d2dbc39f2069eeb413bbd15d417c5e0706537c819846ae0fe418d5a4cc2daec9"
    "c5b25dbb53f30aba5886f02f91df5f7e7788e79c68cabaefb4e8fbadb88b8fc8"
    "e5ba209d8e140555e6c903fd17519222fca486323da47384e32fd3d1d6f63eed"
    "81f21d42752213f3bf17c4ffbf9bb359e8426487cbea44e1f67bf4b2132235ca"
    "d4a46593789df9b0513644f3f79a2d5628f105a4867d1b68ccd5a715a44098be"
    "d1357563f6c4eb273235b210782ce3c882962408c3205e101f09f4ad2dcda873"
    "063d7352c97ea461f64cbc7fdb7f537684c035e1744af058235e345e87b78deb"
    "b32752107da50cb19b12eb88a862b745588bcdec65a53a115b17b507db14ebee"
    "d3dd87eea43afa14daf98458a6714c991873ad088e357be9a806b54f4423bf9a"
    "4ef84d48e79310b8f4ad6182245e0b369404e858ded728bb19b8cf799b39476a"
    "aabf733c5e4252004a8a0ef7a874e3fba17f6483e8ad0b315f303b2eaa8dbfe7"
    "dd0a4fbc620630f43fa8e81946b25a05697bc3cf8b5a926cd38e2473ea3ab46c"
    "46c7f5dffcbb87cf3569bd504f92872a4817e52ebaa586eeb89ef4875391aaff"
    "549e7cdb406439a7d3ab1418a8bfc1dc89496c1afb8acdaf11859fec84cd7065"
)
PRIM0_SS_K = "73c1cf0080d39a69657b4a6cd48c11cf6c888d970667b00d5abbc196a5240486"
PRIM0_SS_X = "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056"
PRIM1_XPUB_I = "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14"
PRIM1_XPUB_R = "ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b"
PRIM1_EK = (
    "59114284b641ceb83bfd85460374082a67ad235547edb690bca55411b0967d9c"
    "cb38b4209a67723326b4170b050cd2c5a839b4f97c7bd18080b4c9b8aa892eb6"
    "130a02f8a03042160b9a44a01587ad924d0db51747cc44112a6b0e3a9f0ac9af"
    "2220b53b30c8c52692c8a296539b49927a4738f90d0c25c90b833fa59a282881"
    "b609b3924d6b98f5399a42dbc4b89347b49802db522213073602e3c6c38ac420"
    "8187c0704bf6b7386190b36e24a54173a715c95dc6222450877291f0b1962532"
    "b5b86d317937ef8a997061b15528389a55898a0194bb39246b589ca0ac1eeed3"
    "0c98f972200b0f7ebb5d92a00fab74110d528a31000efe5873902334c4620d40"
    "452700715e39d14c36b6c5b1d8014bc3240a9706581a1e3bc03ed12398ada47b"
    "7fa206b1b3af5ee464bdb981cb0c271feaa814ab84d4d6bad0e7038e4726c27a"
    "22e62494f5f7ad370871fe490ff78017529cb70ca98f7c05c1dff944e37abd13"
    "f629b75cb822945b87a40a152b8f2b4305cb881ba3079c857b6aaab8c79d6b12"
    "42378576c00e9b713f8cf61c94f7b6aa9ac75e86c3f35468f9c790ead73a9082"
    "6870579ed886b3888b06a153c0fac26f9ca674aee400c350cb56247681c2643b"
    "25c266e87b9733c992ea036da5969a100dffe98d004634dd246513b3697e59ca"
    "d3626c14146e533488d0d963257c4ed18c76fd7bcd22fa5c54ac4dcc157dbf3b"
    "3cff58ac509b232fdac6abe58725994fdc5a7a95f9555d8a4468036e55f71d53"
    "e67c04a31150c2a7825182219b43f1d26a6ff31b0c5300d799803e186c09069f"
    "c7f65874784f4e6a97fbb3a8bcb5267e10b3a64b1c4a450f6f69013ba3297a18"
    "4c5cda038aa1469d6610df450ef3b5ae935910d6173d83a26e59e16b8acb6e37"
    "b501ef5823b6d6022601ab2c3b8a86d0bbbb767e261bb7a0a2bbec196025aa30"
    "4fb7471074ba796a0a66e568c754a723990bd3796349cb831b1220d3a190ce02"
    "1ba9f2a6c576c94ec406a663961d40834da92b1c769f504481719166f4154928"
    "a54035c0512f311a3b2160814974268878acc61a8f4538ef788cc9cc11d465af"
    "f2c0af4893a4e1520f0e1a6911014a70e60b1381903fc9643f4121c13196e08b"
    "2e7816c2f084bac4a127b02826f31479cfc5ca3d626838a0606ea9a41b3caf67"
    "22a76566a0b089ae454585bcfa3fcba0bd3dc408bebab2f6e2c3a0e98cf9cca5"
    "ec0702ecdc931da4b423e71a662c4fbc337cbe5717ad4984609c7484a3ba0a50"
    "1ed11aacc7814cc9036dd2da8099643f73102cec917fe3856bf12487e8b613b8"
    "94cd54b4028d5284a296bbb6c71ea557ccdf8673ca6722d5994f24291ce754a5"
    "a0a47b4c28c669936872286487aa777ba494b86986eaf70c74128668e491b5ac"
    "8fc3bc545a6974a9f07f318464fd8c32b3cb6a04127413b31fd3450462dc572f"
    "d97485d19e0aa0cd2d440b5b77966eeb365e69cdf27b9e3e324578355393cc6f"
    "783b964a5996bae256b713074b4ba14eec91b051b834dc045e4a9fc354a70683"
    "9bf09bb94b97425b709ca597cf012889e136705740c429e53832c1a52d3122bb"
    "d7623f4b897b388a98168751ebc8315660ad3070785506b0521514826744941a"
    "7cf29195395cd6346323949cebcca6ae5436ff586f56e147a942517fd143bf9b"
    "78cdb66afd357207643712312e823a0f199a926d463b9323caccf979ea7099d0"
    "e3ccf5a39e996088c7c8c7c86b3dc4a46b72bcc7740607048916295335fec939"
    "7aaa5007450854623d7dab965cc11ddc0247ecd847a7582581ca671f9449d0d9"
    "a4f3cca7174c02cce7892078a2d2349008c53423645b16448fb775372c69c269"
    "11bf0111498ce4a90a52035833486d7787a6902e1ca65863828617307f2014ae"
    "d6919fe74b75ec524af7b01cd29a7b64356aa9e16eef078cb36b233fa3b98f76"
    "a341791f7f2b058caba0084761077154dd315b96bb0ce7a328fb0a3369316834"
    "c62e735811ae701d77ec2a88146633521e9602023cf45d894b4fd1b550cf4642"
    "fe0741b3541297a937e3021e84eb748956cb12fa2035e06193f9baae2b5a4ec8"
    "314c42a03cd69ba8f7cb81d59452cc2ad09912e7c163bad24316c4219245b84d"
    "b20ea73b9037c48b6662534a3c0fbd4b96848227083429cd789a8460cf55b43e"
    "19803ac00e5389ab5c61cf39692eefda34d2f767c58e452a0426ec979909c978"
)
PRIM1_CT = (
    "e0fc14cbd89cfedf173091db338b901608ab2c503fb8849e5b2c730ac9a018f0"
    "7362409d953dfd7a156cc47e03eddaee75250451dd2124e5d85b740f831988c6"
    "6325903d3df7120fadff84a156726a5529cbc576a471075b6f29a1617ce9d05e"
    "54a525ac3e1304c14c15928817b78c2e520457998f765e7da4106e46e4d4748f"
    "8e81af6be5b6087abc9b63d5051e5f3c12d03f3ab854e7e1914a8f001bb00de7"
    "7c69e71893bcc55cc69db357f9a36eef6274b1be31980068d8a78093b0fb7595"
    "db47f19a791b3b4be1266bc361ea2c87c684f6d8363dd82b9ad12d8688a22dd7"
    "f04841a466fe8c8ecee255dc994d0d91a29b44f4c512d3b651951b8248c68cae"
    "ad2019f4439c32bdfbbe42330c3ea76ce15132e309f2b70212a4445223aef859"
    "faaf8e13551a88249fd51a73630ea33b28a4f4b6f272a2cf26d70931a6fc0225"
    "63f2dc10fbe21b142ee0cc60c0b8ba90cea142c1c5177120dad8d296cfaf5529"
    "5c7266d477291af7cb586dda50461810bf306a14088a2ff560a2ff91cb498f22"
    "9c080fc666485164d08661f1a80be4ac5d1d7f7175704c67c297d9670f955ac0"
    "f94ab612d51d34555690946bd48aa15f9d03ff8c52a5502dd22e5d58e3a56939"
    "a5241da3e542003b25076c1b157ffe124778276ac7a3107c330e5ff1c9e62a22"
    "c80fb051f79e4c0e9fd49ce8aa8514d527ea18bb14fbd40f83778b7979bfd8db"
    "93ef28e50bf57103821dfe42b73e5d291c4bb034fc983c3a1eca3d50d68cb365"
    "281cbb16601332cfe1b4e9409f75058aba3ec6dc025fad6a707a0f3294482646"
    "5186e9967ec2a1eb7c9d72231261863fc965632e127e753840a5f622c7236d87"
    "aa843f7900df269d0121f2111e9d120a00e8f2590fa4e61c08db3b69aaa0d8fd"
    "1b43a403e8fa0b69f2e63ae0ff8ac89b65b33cbe497f947fa1ba6784664f82b2"
    "5f15c47e858c841746afa14e27fe169cf837189626f6fae77453e007f249cc5f"
    "c236915dd20a645648f29801718de7fa35e00ff775dd76109f7cbd6d97042314"
    "3e334acc08bb9a25bddf13d084774c8b4e9c04bad8b5f9a8e88d6bb590a48652"
    "e7b17ef40f33c92fc0bb49226bd99507329dac3ea2bc3de695f9392f54f400bb"
    "bd35b67e7e316fe4d4c77c77a85750b3b5ef7d4be462952adf6094a8c91bf9f7"
    "efc21954caacde78bd005c72d1ff7ef579d746b5c1e12739f58b469be3522b61"
    "574797a99664951246390d0af915f495ae1b7033da57683effa1aae50a78c3d2"
    "8ec09719c337fd15bbfb811c79b5d00697b29afb4a03b242ff493e0025caebdc"
    "cd80b89785c1ae2471562a2ef39b35f22e4c69a056e25164a6f221415b005104"
    "217ec71f61dba7239065ba809c70dbb1a740211a246efc71582410152726841f"
    "1d8689e4ebb505e3555762a66ce4b6fcf43e99e59956c194d1fb6de6834a8a62"
    "d9966aea53b6d7fb6158d63ebfc1edcb0754c2a46179204e9fc42622e1e4ead4"
    "2f31797db0728c70335a1024a4d6ad756c05afb238752ec696f05828136a4b8f"
    "3b516b20ad188ad790e8a762d984dcfaae45a67aac3dd4e4b667e7d8b6e981e3"
    "4808b934c6f129038d2622547f78fd12ad3f87c7465d86bb20acb4dead80da97"
    "0e73604514ad5b48041d0904aa8acf7dd4c6d1d90d1d480c61e763273934c003"
    "d67c4e6025d91c3c15390b3e1dddff8cf9e45bb25f183d574d213ad32aef756c"
    "3b765c9b48ff2a85f27f6b6eb308d325cb4b4aa93f5f6727753c92293438786e"
    "e3b45936570d22126162239cf0781b210a9768a5b0dab5966f1a81f436ff5458"
    "182ce62e194677b486fb539440064d2ad7edda82fb5e593aa9b66825624a0d6b"
    "f9e3a1fb93251fb2b4f332653b872956af19eb7cd7a383c734a3810db4729c17"
    "3dc8cd8e93e99be31484f0032e099719d8acd05f1dd994df90cc3e5a30639d97"
    "7ccbacc265dd7ea2e92c0054adfc9cac146267746417ae5121dca5a8183fde6c"
    "7a94d614c1b0ec01259b8b7f41f200b5a759929bc3515a96b147cb25349bff93"
    "777d9eb145cca5e026b91360622d05f795c33fb1634328d90e4dba22531f34b7"
    "eab55c6ae5f302c3262dffd0071a48a976d07ab1fbde922a838734a0ee00bf81"
    "a99f9dc1b090437d832672a40ddd7fb0410627de8a40b18b1be96c1312402839"
    "f36daa4711a4d9cb699b0ccd284c0fa2c7ae6019a530302208479d9f5a9d480e"
)
PRIM1_SS_K = "f28a324d89da26c3f02a95ad3b9eaa6231095fc9782cf0d64f3b3ef493721f1a"
PRIM1_SS_X = "3c528e9fd39731b15d10de8feb5f71d3f65b73c993581dedb03315a9ed177730"

# Both cases are of the channel whose epoch-0 root is INITIAL_ROOT: the first
# rekeys it out of epoch 0, the second out of a later epoch whose root and
# carried secret are stated.
assert len(INBAND_MLDSA["signatures"]) == 2
out["inband"] = [
    inband_case(
        "first_epoch",
        INITIAL_ROOT,
        INITIAL_ROOT,
        hkdf_key(
            INITIAL_ROOT,
            aad(b"ake-record-rekey-chain-v1", BINDING, struct.pack(">I", 0)),
            32,
        ),
        0,
        1,
        (PRIM0_XPUB_I, PRIM0_XPUB_R, PRIM0_EK, PRIM0_CT, PRIM0_SS_K, PRIM0_SS_X),
        INBAND_MLDSA["signatures"][0],
    ),
    inband_case(
        "later_epoch",
        INITIAL_ROOT,
        bytes(range(144, 176)),
        bytes(range(176, 208)),
        0x01020304,
        0x0A0B0C0D,
        (PRIM1_XPUB_I, PRIM1_XPUB_R, PRIM1_EK, PRIM1_CT, PRIM1_SS_K, PRIM1_SS_X),
        INBAND_MLDSA["signatures"][1],
    ),
]

# The in-band frames, from the first case: its offer and its answer as
# Marshal gives them, core || signature || admission tag, 6331 bytes each;
# a Driver puts the frame kind before one, 0x04 an offer and 0x05 an
# answer, and a Link puts the channel tag before the Driver's frame. The
# messages are those of the channel of INITIAL_ROOT, so the Link's frames,
# like its tagged control frame, pin the framing and not a message of the
# Link's channel.
FRAME_INBAND_OFFER, FRAME_INBAND_ANSWER = 4, 5
_first_inband = out["inband"][0]
inband_offer_wire = bytes.fromhex(
    _first_inband["offer_core"]
    + _first_inband["offer_signature"]
    + _first_inband["offer_tag"]
)
inband_answer_wire = bytes.fromhex(
    _first_inband["answer_core"]
    + _first_inband["answer_signature"]
    + _first_inband["answer_tag"]
)
assert len(inband_offer_wire) == len(inband_answer_wire) == 6331
inband_offer_frame = bytes([FRAME_INBAND_OFFER]) + inband_offer_wire
inband_answer_frame = bytes([FRAME_INBAND_ANSWER]) + inband_answer_wire
out["driver"]["inband_offer_wire"] = inband_offer_wire.hex()
out["driver"]["inband_offer_frame"] = inband_offer_frame.hex()
out["driver"]["inband_answer_frame"] = inband_answer_frame.hex()
out["link"]["inband_offer_frame"] = (channel_tag + inband_offer_frame).hex()
out["link"]["inband_answer_frame"] = (channel_tag + inband_answer_frame).hex()
print(json.dumps(out, indent=2))
