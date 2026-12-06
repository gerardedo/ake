# ake-pq-v1 protocol specification

## 1. Scope

`ake-pq-v1` is one asynchronous hybrid authenticated key exchange. It is not
Signal X3DH or PQXDH and is not wire-compatible with either. There are no
optional handshake modes.

The receiver publishes a signed medium-term X25519 prekey and separate,
individually signed hybrid one-time-prekey records. The initiator can start
while the receiver is offline. Every successful handshake uses four X25519 DH
values, one one-time ML-KEM-1024 encapsulation, and an explicit mandatory
ML-DSA-87 + Ed25519 composite initiator signature.

## 2. Suite and notation

The suite identifier is the exact ASCII string:

```text
ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM
```

Names:

- `IK_A`, `IK_B`: complete hybrid identities of initiator A and responder B.
  Each public identity is `ML-DSA-87.public || Ed25519.public ||
  X25519.public`, with the three keys generated independently.
- `SPK_B`: B's medium-term native X25519 signed prekey.
- `OTK_B`: B's one-time native X25519 key.
- `MLKEM_OTK_B`: B's one-time ML-KEM-1024 key.
- `EK_A`: A's ephemeral native X25519 key.
- `Context`: deployment-specific signed-prekey domain.
- `AppInfo`: public application/session domain and channel identifier.
  Applications MUST NOT put secrets or personal data in it; repeated values
  are linkable on the wire. Applications SHOULD use an opaque random channel
  id or a digest of application-level channel context.
- `ID_A`, `ID_B`: application party identifiers.

`LP(x) = uint16be(len(x)) || x`.

`AAD(x...) = uint32be(len(x1)) || x1 || ...`. Despite its name it is a
general length-framed concatenation: it builds signature and KDF inputs as
well as AEAD associated data. A field is at most 2^32 - 1 bytes, the
largest length its prefix can state; a longer one is refused, never
truncated.

Terms. Several words have two uses in this document; the qualified forms
below are used wherever the meaning is not plain from the section.

- Initiator and responder are the roles in a handshake: A sends the
  `InitialMessage`, B accepts it. In sections 1, 5, 8 and 9, and in section
  17 where it speaks of a first message, "the receiver" is the responder, as
  the endpoint that receives the `InitialMessage`; in sections 10 to 13, and
  in section 17 where it speaks of a loss report, a receiver is whichever
  endpoint opens a record. A record
  channel keeps the roles of the handshake that created it, and its
  initiator starts every rekey handshake.
- A signed-prekey epoch is the period in which one `SPK_B` is published,
  together with its one-time prekeys (sections 4, 5 and 16). A record epoch
  is the period between two rekeys of a record channel, numbered from 0
  (section 11). They are unrelated.
- The grace epoch is the previous signed-prekey epoch, kept after a rotation
  for handshakes already in flight (section 16). The grace window is the
  time it is kept. Its reserved OTKs are the one-time prekeys of that epoch
  that initiators were given before the rotation and that a handshake in
  flight may still name. `RekeyGrace` is a count of
  old-record-epoch records still accepted after a rekey (section 11).
- A staged signed-prekey epoch is one given to the backend but not yet
  published (section 16). In section 8, "the candidate SPK" is simply the
  signed prekey the caller passed to `Accept`. In section 11, a candidate is
  a rekey handshake the responder holds and has not committed to; the staged
  or pending transition is the next record epoch an endpoint has prepared;
  and the responder is committed once it has accepted the initiator's
  confirmation.
- Key confirmation is the proof, by the first authenticated record, that the
  peer holds the session key (section 9). A rekey confirmation is the
  40-byte value the initiator sends to name its staged transition, and the
  reply is the responder's rekey confirmation sent in answer (section 11).
  That is the sense of "the reply" from section 10 on. In sections 9 and 17
  the responder's reply is something else: the first record it sends back
  after a handshake. A rekey handshake has no reply of either kind for its
  initiator to wait for before it stages.
  For a Link (section 13), a confirmation is neither: it is the check an
  endpoint runs on a channel it has just taken into use, and a probe is the
  same check on a channel it has held for a while.
- In section 13 a channel is one Channel pair, named on the wire by its
  channel tag. A channel attempt is a new-channel handshake an endpoint
  started, and a channel candidate one it received and answered; neither is
  a rekey attempt or a rekey candidate. To adopt a channel is to make it the
  endpoint's current one, and an endpoint is seeking while it wants a new
  one. The answer, the echo and the ready are the three records by which a
  new channel is taken into use, and the answer is not the reply of section
  9. An abandoned record is the last one sealed on a channel that is being
  given up. A hint is an unauthenticated request to be sent a handshake.
- The word record has five senses, told apart by what the record is of and
  not by the section it stands in. A record of a Channel, of a Driver or of
  a Link, and a record that the record layer seals, opens or counts, is one
  sealed unit of a Channel (section 10, "Records"). A record of a Session,
  its first record among them, and the one record of an Envelope, is one
  message sealed under the Session's own key, a nonce and a ciphertext
  (section 9). The record of a one-time prekey is its signed public part,
  and its private record or private pair is the two private halves a store
  keeps for it (section 5). A wire record, or an encoded record of the
  handshake, is one of the four encodings that begin with a version and a
  kind (section 15). A `BatchID` record is what a store keeps to know that
  a replenishment batch was completed (section 16). A frame
  is what a Driver or a Link puts on the wire: a kind byte and a body, for a
  Link behind a channel tag. A record frame carries one record. A control
  frame carries a rekey confirmation or its reply, is not sealed, and is not
  a record. An epoch opener is the first record an endpoint seals in a new
  record epoch.
- An endpoint follows into a record epoch when its receiving direction moves
  to it, on the first record of that epoch that opens.
- A life of an endpoint is the time between two starts of its process. What
  a Channel, a Driver or a Link holds exists only in memory and ends with
  the life; prekey state outlives it (section 16).
- In section 13, the record path carries frames and the handshake path
  carries each `InitialMessage` with its first record. `r` is the resend
  interval and `T` the rekey timeout. L and H are the endpoints with the
  lower and the higher identity key.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP
14 (RFC 2119, RFC 8174) when they appear in capitals.

All integer lengths are byte lengths.

Identifiers are text. `Context`, `AppInfo`, `ID_A` and `ID_B`, and the
`CallerAppInfo` of an envelope (section 9), MUST each be valid UTF-8 (RFC
3629): the shortest encodings, one after another, of code points from U+0000
to U+10FFFF that are not surrogates (U+D800 to U+DFFF), and nothing else.
That refuses a byte outside an encoded code point, a truncated sequence, an
overlong form, an encoded surrogate, alone or as a pair, a value above
U+10FFFF and a form of five or six bytes. A length limit counts bytes, and
an identifier that the limit would cut inside an encoded code point is too
long, not shortened. An implementation MUST NOT sign, derive a key from or
send an identifier that is not valid, and MUST refuse one that is not
wherever it enters: from its caller, from a wire encoding (section 15) and
from a stored form (section 16). The rule is what lets a stored form keep an
identifier in a text encoding such as JSON and read back the bytes that were
signed.

Beyond that rule an identifier is opaque: it is signed, hashed and compared
as its bytes, and nothing is normalized, removed or replaced. Every valid
identifier within the bounds of section 3, other than an `AppInfo` that
begins with the prefix section 9 reserves for envelopes, MUST be accepted
and kept byte for byte, among them one that holds U+0000, one that begins
with U+FEFF, one that holds a noncharacter such as U+FFFE or U+10FFFF,
U+FFFD itself, a private-use or an unassigned code point, and a decomposed
form, which names another party than the composed one. Every
implementation MUST carry an identifier as its bytes with their length,
through every step that holds it, so that none ends it at a zero byte,
drops a leading U+FEFF or puts U+FFFD in place of any of its bytes.
Applications should
choose and enforce their own text normalization if human-readable
identifiers are used.

## 3. Algorithms and sizes

The suite uses the algorithms and parameter sets selected by CNSA 2.0 for its
post-quantum and symmetric components — ML-DSA-87, ML-KEM-1024, SHA-384,
SHA-512 and AES-256 — while retaining Ed25519 and X25519 as additional
classical hybrid components. SHA-384 is the protocol hash and the basis for
HMAC and HKDF. SHA-512 prehashes the signed input for the composite
signature. These algorithm choices make no claim of CNSA 2.0 compliance for
the protocol.
[NSA CNSA 2.0 FAQ](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf)

| Purpose | Primitive / size |
|---|---|
| Identity | ML-DSA-87 public (2592 bytes), Ed25519 public (32 bytes), independent X25519 public (32 bytes) |
| Authentication signature | ake-specific ML-DSA-87 + Ed25519, 4627 + 64 = 4691 bytes |
| Classical DH | X25519, 32-byte public/private/shared value |
| Post-quantum KEM | ML-KEM-1024 (FIPS 203) |
| ML-KEM public / ciphertext / shared secret | 1568 / 1568 / 32 bytes |
| Transcript hash and KDF | SHA-384, HKDF-SHA384 |
| Signature representative hash | SHA-512 |
| Session AEAD | AES-256-GCM, random 96-bit nonce |

The complete public identity is 2656 bytes. Trust pins, equality checks and
lexicographic identity ordering cover all 2656 bytes. The compact private
stored form is 96 bytes: the independent ML-DSA-87 seed, Ed25519 seed and
canonically clamped X25519 scalar, 32 bytes each. Identity restore
requires the expected complete public identity, re-derives its three public
components, and rejects a mismatch. All-zero secret components and X25519
scalars outside the canonical clamped form are invalid.

Every signature uses an ake-specific, unregistered ML-DSA-87 + Ed25519
instantiation of the RFC 10073 construction [COMPOSITE]. Each signature
domain has an ake-specific label with no registered algorithm identifier. For
a label `Label` and signed input `M`, define:

```text
CompositeRepresentative(Label, M) =
    ASCII("CompositeAlgorithmSignatures2025")
 || ASCII(Label)
 || 0x00
 || SHA-512(M)

CompositeSignFor(IK.private, Label, M) =
    ML-DSA-87.Sign(IK.ml_dsa_private,
                   CompositeRepresentative(Label, M), context = Label)
 || Ed25519.Sign(IK.ed25519_private,
                 CompositeRepresentative(Label, M))

BaseCompositeLabel = "AKE-COMPSIG-MLDSA87-Ed25519-SHA512"
Representative(M)  = CompositeRepresentative(BaseCompositeLabel, M)
CompositeSign(IK.private, M) =
    CompositeSignFor(IK.private, BaseCompositeLabel, M)
```

The outer composite context is empty. For the base handshake, prekey and
Envelope domains, verification parses and validates the complete public
identity, invokes both component verifiers on the same 131-byte
representative and accepts only when both succeed. Section 20's certificate
and statement labels produce 155-byte and 146-byte representatives.
Verification does not short-circuit one component because the other failed.
Production ML-DSA
signing is randomized; deterministic ML-DSA signing is used only to make the
known-answer vectors reproducible. No security property relies on one input
having one signature encoding.

Bounds:

- party id, context and `AppInfo`: 1 to 255 bytes; empty values are rejected;
- the application info a caller gives for an envelope: 1 to 239 bytes, and
  not beginning with the reserved prefix `"ake-envelope-v1/"` (section 9);
- each of those four is valid UTF-8 (section 2); one that is not is
  rejected;
- OTK id: exactly 32 lowercase hexadecimal ASCII characters;
- signed-prekey id: exactly 32 lowercase hexadecimal ASCII characters;
- OTK generation batch: at most 4096 records.

## 4. Signed prekey

B creates `SPK_B` and signs:

```text
SPKInput = LP("ake-spk-v1")
        || LP(Suite)
        || LP(Context)
        || LP(ID_B)
        || LP(IK_B.public)
        || uint64be(unix_seconds(Timestamp))
        || LP(SPK_B.public)

SPKSignature = CompositeSign(IK_B.private, SPKInput)

SPKID = lowerhex(
    SHA-384("ake-spk-id-v1" || SPKInput)[0:16]
)
```

Timestamp is canonicalized to a whole UTC second by floor: a fraction of a
second is dropped toward the earlier second, before 1970 as after it, and
never rounded. `unix_seconds(Timestamp)`
is the signed 64-bit number of seconds since 1970-01-01T00:00:00Z, and
`uint64be` of it is the two's-complement encoding of that number in eight
bytes, most significant first: a time before 1970 has the top bit set. One
number cannot be signed, -62135596800, the first second of the year 1: it
is the value an unset timestamp has. B MUST NOT sign it, and bundle
verification refuses a bundle that carries it as malformed
(`ErrInvalidMessage`) without checking its signature. A Bundle contains
`ID_B`, `IK_B.public`, `SPK_B.public`, `SPKSignature`, and Timestamp. B
MUST NOT sign a `Context` or an `ID_B` that is empty, longer than 255 bytes
or not valid UTF-8 (section 2).

B MUST NOT sign a Timestamp outside the years 1 to 9999 UTC: the signed
seconds run from -62135596799, 0001-01-01T00:00:01Z, to 253402300799,
9999-12-31T23:59:59Z. A deployment keeps Timestamp in its stored forms, and
the RFC 3339 text that JSON encoders write for a time has no year after
9999.
The implementation refuses such a Timestamp, after canonicalization, when
it signs a signed prekey and when it restores a signed prekey or a one-time
prekey from stored values (`ErrUsage`). Verification does not apply this
rule: a bundle that carries a second outside those years is judged by the
checks below and by its signature, as any other is.

The composite signing written here and in sections 5, 6 and 9 is the profile
defined in section 3. The vectors use its deterministic ML-DSA option to pin
`SPKSignature`, `OTKSignature` and `InitiatorSignature`; production signing
uses randomized ML-DSA and need not reproduce those witness bytes.

Bundle verification requires caller-supplied `Context`, expected `ID_B`, and
trusted `IK_B.public`. It MUST refuse a `Context` or an expected `ID_B` that
is not valid UTF-8, as it refuses an empty or overlong one, before it looks
at the bundle. It rejects party/identity mismatch, excessive age,
future timestamps outside the allowed skew, timestamps below a rollback floor,
invalid identity/X25519 encodings, and an invalid signature. Its result is an
immutable `VerifiedBundle`. The refusals come in this order, and the first
that applies decides the error. What the caller supplies wrongly, a
`Context` or an expected `ID_B` that is empty, too long or not valid UTF-8,
a trusted key that is not a valid identity key (section 17), no
verification time, a maximum age that is not positive or a negative skew,
is the caller's mistake (`ErrUsage`) and is reported before the bundle is
looked at. Then
come a party and then an identity that is not the expected one
(`ErrKeyMismatch`); the unset timestamp above and then a timestamp further
in the future than the allowed skew (`ErrInvalidMessage`); excessive age
and then a timestamp below the rollback floor (`ErrStaleBundle`); an
`SPK_B.public` that is not canonically encoded (`ErrInvalidKey`) or is of
small order (`ErrSmallOrderKey`, section 7); and an invalid signature,
a signature that is not 4691 bytes among them (`ErrInvalidSignature`). The
rollback floor is disabled by an unset
`MinTimestamp`, the instant whose number of seconds is -62135596800 and
whose fraction of a second is zero, in whatever time zone it is written. It
is not disabled by that second with a fraction, nor by the time
1970-01-01T00:00:00Z: each is a floor like any other. A
timestamp is compared as the signed 64-bit number of Unix seconds that is
signed and carried on the wire, over the whole range of that number, so
that no value an encoding can carry is taken for an earlier one. The age
and skew bounds are inclusive and exact to the nanosecond of the
verification time: a timestamp exactly the maximum age before that time, or
exactly the allowed skew after it, is accepted, and one nanosecond further
is refused. The rollback floor is compared in whole seconds, and a
timestamp equal to the floor is accepted. A `MinTimestamp` with a fraction
of a second is floored to its whole second, as Timestamp is: toward the
earlier second, before 1970 as after it. After a
successful verification, applications that require rollback protection MUST
persist `VerifiedBundle.Timestamp()` monotonically and use it as the next
floor.

## 5. Hybrid one-time prekey

For each OTK, B generates independent X25519 and ML-KEM-1024 key pairs and a
128-bit random identifier encoded as exactly 32 lowercase hexadecimal ASCII
characters. Implementations MUST reject every other OTK identifier form before
using it as a storage key. B signs:

```text
OTKInput = LP("ake-otk-v1")
        || LP(Suite)
        || LP(Context)
        || LP(ID_B)
        || LP(IK_B.public)
        || uint64be(unix_seconds(Timestamp))
        || LP(SPKID)
        || LP(SPK_B.public)
        || LP(OTKID)
        || LP(OTK_B.public)
        || LP(MLKEM_OTK_B.public)

OTKSignature = CompositeSign(IK_B.private, OTKInput)
```

The record is valid only for the identity, party, context, and SPK epoch named
by that input. Verification refuses, in this order, the first that applies
deciding the error: an `OTKID` or `SPKID` that is not canonical (section 3)
(`ErrInvalidMessage`); an `SPKID` that is not that of the verified bundle's
epoch (`ErrKeyMismatch`); an `OTK_B.public` that is not canonically encoded
(`ErrInvalidKey`) or is of small order (`ErrSmallOrderKey`, section 7); an
`MLKEM_OTK_B.public` that fails the input check FIPS 203 section 7.2
requires of an encapsulation key, its length and every coefficient below
`q` (`ErrInvalidKey`); and a composite signature that is not 4691 bytes or
does not verify (`ErrInvalidSignature`). Its result is
a `VerifiedOneTimePreKey` whose public contents are immutable and whose
initiation capability is single-use across copies. After a successful
initiation, network retry retransmits the same initial message and first record;
it does not derive a second handshake from that OTK. An OTK has no independent
timestamp: the `Timestamp` in its signed input is exactly its SPK epoch's
timestamp, and its `Context` and `ID_B` are those of the epoch, under the
same rule: B MUST NOT sign an OTK for a `Context` or an `ID_B` that is not
valid UTF-8, and an implementation that restores an SPK or an OTK from
stored values MUST refuse such a `Context` or `ID_B` (section 16).

The receiver store consumes a record by compare-and-swap (CAS): it is given
the digest of the record the receiver verified and consumes only a record
with that digest (section 16). The CAS digest is:

```text
SHA-384(AAD("ake-otk-v1", SPKID, OTKID,
               OTK_B.public, MLKEM_OTK_B.public, OTKSignature))
```

This digest reuses the label of `OTKInput`. The two cannot be confused: the
signature input uses `LP` framing with 2-byte lengths and the digest uses
`AAD` framing with 4-byte lengths, and the digest is a local store value that
is never signed or sent. A future suite should give it its own label.

## 6. Initiator handshake commitment

A generates `EK_A`, encapsulates to the selected one-time ML-KEM key, and
constructs:

```text
(KEM_SS, KEM_CT) = ML-KEM-1024.Encaps(MLKEM_OTK_B.public)

HC = AAD("ake-handshake-v1", Suite, Context, AppInfo,
         ID_A, ID_B,
         IK_A.public, IK_B.public,
         SPKID, SPK_B.public, OTKID,
         OTK_B.public, MLKEM_OTK_B.public,
         EK_A.public, KEM_CT)

InitiatorSignature = CompositeSign(IK_A.private, HC)
TH = SHA-384(AAD("ake-transcript-v1", HC))
```

The signature makes initiator authentication explicit and binds every `HC`
field and every key-agreement input. The 128-bit `SPKID` is only a locator: the
full SPK public value is also bound, so security does not rely on the
collision resistance of a truncated identifier. The signature is transferable
evidence and therefore does not provide deniability. An Envelope forms
`InitiatorSignature` and `TH` from the same `HC` in another way, so that its
signature also covers its one record (section 9).

## 7. Key agreement and KDF

Initiator computations:

```text
DH1 = X25519(IK_A.x25519_private, SPK_B.public)
DH2 = X25519(EK_A.private, IK_B.x25519_public)
DH3 = X25519(EK_A.private, SPK_B.public)
DH4 = X25519(EK_A.private, OTK_B.public)
```

Responder computations are the symmetric equivalents:

```text
DH1 = X25519(SPK_B.private, IK_A.x25519_public)
DH2 = X25519(IK_B.x25519_private, EK_A.public)
DH3 = X25519(SPK_B.private, EK_A.public)
DH4 = X25519(OTK_B.private, EK_A.public)
KEM_SS = ML-KEM-1024.Decaps(MLKEM_OTK_B.private, KEM_CT)
```

Derivation:

```text
IKM  = DH1 || DH2 || DH3 || DH4 || KEM_SS
Info = AAD("ake-kdf-v1", Suite, Context, AppInfo, TH)
SK   = HKDF-SHA384(IKM, salt=0^48, info=Info, length=48)
```

The extracted PRK and the session secret `SK` are each 48 bytes.
Every contribution is fixed at 32 bytes, so `IKM` is 160 bytes. `IKM` holds
the five shared secrets and nothing else; the labels that set this
derivation apart from any other are framed in `Info`. Both sides reject
non-canonical and small-order X25519 public values before secret DH work.

This ake-specific exchange combines four X25519 contributions and one
ML-KEM-1024 encapsulation with HKDF-SHA384. It is not a key exchange defined
by RFC 10073; this suite uses that RFC only for its composite signature. The
derivation has the form of the key combiner of NIST SP 800-227
[SP800-227] section 4.6.2, `K ← KDM((S1, …, St), other input)`. The
sentence that follows that section's equation (14) approves the use of that
combiner for any `t > 1` when at least one `S_j`, for some `j`, is the
shared secret of an approved KEM, so the approved one need not come first.
Here the shared secrets are `DH1` to `DH4` and `KEM_SS`, and `KEM_SS`, the
last, is that of ML-KEM-1024 (FIPS 203); the combiner is the two-step one,
whose extraction takes every shared secret as its input: HKDF-Extract over
`IKM`, with `Info` as the other input of HKDF-Expand. HKDF-SHA384 is
approved; X25519 is not, and is the combiner's non-approved component. The
session key is not the output of an approved service of Go's validated
cryptographic module: the FIPS 140-3 Implementation Guidance on key
encapsulation mechanisms counts a hybrid scheme as an approved service only
when the validated module itself implements the combiner, a predefined set
of hybrid schemes and the order of their shared secrets, and for this
handshake the implementation, not the module, concatenates the shared
secrets and computes the fixed-output HKDF layout over the module's
SHA-384, outside its validated HMAC and HKDF services.
ML-DSA-87 (FIPS 204), Ed25519 and SHA-512 are used by the composite
signature. The implementation runs each X25519 operation, the generation of
an X25519 key among them, and nothing else, outside the
enforcement of Go's FIPS 140-only mode
(`crypto/fips140.WithoutEnforcement`), so a handshake completes in a process
run with `GODEBUG=fips140=only` when the selected module provides ML-DSA.
Unless `GODEBUG=cryptocustomrand=1` is
set, every key it generates draws its randomness from the generator of Go's
cryptographic module, its SP 800-90A DRBG in FIPS mode; section 17 says
where each value is drawn. A process run with `GODEBUG=fips140=only` MUST
NOT also set `cryptocustomrand=1` (section 17). The frozen
`GOFIPS140=v1.0.0` module has no ML-DSA and the construction MUST fail closed
there, with no Ed25519-only fallback. An ML-DSA-capable module such as
`v1.26.0` can execute the construction in FIPS 140-only mode. Successful
execution establishes functionality, not that the particular module revision
or this protocol is validated; a deployment making a validation claim MUST
pin a Go patch release and module revision covered by the applicable
certificate. Through Go 1.27.4, `GOFIPS140=certified` selects v1.0.0, so the
construction fails closed there as well. CMVP certificate #5581 covers the Go
Cryptographic Module v1.26.0 built from `lib/fips140/v1.26.0-cd900eea.zip`,
which the released toolchains through Go 1.27.4 do not ship: their `v1.26.0`
is a different archive. A build that relies on that certificate MUST report
`GOFIPS140=v1.26.0-cd900eea` in `go version -m`.

An X25519 public value is canonical when its 32 bytes, read as a
little-endian number `u`, have bit 255 clear and `u < p`, where
`p = 2^255 - 19`. RFC 7748 has the party that receives a value mask bit
255 and reduce `u` modulo `p`; this construction refuses such a value instead
(`ErrInvalidKey`), because it signs and hashes the bytes of a public value,
and two encodings of one point would be two different inputs. That applies
to `SPK_B.public`, `OTK_B.public` and `EK_A.public`, and to the X25519
component of each `IK.public`, which is canonical by construction.

The small-order values are the canonical `u` of the points of order 1, 2, 4
and 8 on the curve and on its twist. There are five, and each is refused
(`ErrSmallOrderKey`):

```text
u = 0       00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
u = 1       01000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
u = p - 1   ecffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff7f
order 8     e0eb7a7c 3b41b8ae 1656e3fa f19fc46a da098deb 9c32b1fd 86620516 5f49b800
order 8     5f9c95bc a3508c24 b1d0b155 9c83ef5b 04445cc4 581c8e86 d8224edd d09f1157
```

Every other encoding of a small-order point is not canonical and is refused
as such. An X25519 result of all zero bytes is refused as well, which is
what any small-order input gives; with the inputs above already refused it
is a second check of the same thing.

The identity X25519 key is generated independently of both signing keys. Its
stored scalar is in canonical clamped form: its low three bits are clear,
bit 255 is clear and bit 254 is set. DH1 and DH2 select that independent
component directly. No signing secret is converted into a DH secret. The DH
set has the four positions familiar from X3DH [X3DH], and the ML-KEM
contribution follows the hybrid direction of PQXDH [PQXDH], but this is a
distinct construction and wire format.

## 8. InitialMessage and receiver processing

InitialMessage carries:

```text
ID_A, ID_B, AppInfo, IK_A.public, EK_A.public,
OTKID, SPKID, KEM_CT, InitiatorSignature
```

The initiator MUST NOT build a message from an `ID_A` or an `AppInfo` that is
empty, longer than 255 bytes or not valid UTF-8 (section 2); its `ID_B` is
that of the verified bundle.

The receiver obtains its expected `AppInfo` from routing or application state;
it MUST NOT authorize a channel merely because the initiator selected that
value. It MUST refuse an expected `ID_A` or `AppInfo` of its caller that is
not valid UTF-8, as it refuses an empty or overlong one, and MUST refuse a
message whose `ID_A`, `ID_B` or `AppInfo` is not valid UTF-8 as malformed,
before the comparisons of step 1. The receiver:

1. requires caller-supplied expected `ID_A`, trusted `IK_A.public`, and expected
   `AppInfo`, requires the message's `ID_B` to be the local party's
   identifier, the one its signed prekey was signed for, then rejects any
   mismatch before consuming an OTK;
2. validates canonical ids and fixed sizes;
3. calls `OneTimePreKeyStore.Lookup(OTKID)`, requires the returned record's id
   to equal `OTKID`, and reports definite absence, and a record of another
   signed-prekey epoch than the message's `SPKID`, only as
   `ErrAuthentication`;
4. reconstructs `HC` and verifies `InitiatorSignature` before the more
   expensive peer-controlled public-key checks;
5. requires the authenticated `SPKID` to name the candidate SPK, strictly
   validates `EK_A`, re-verifies the retained SPK signature, and
   validates the stored OTK's X25519 and ML-KEM keys and its signature,
   which binds it to the candidate SPK's epoch;
6. snapshots the still-live identity contribution, then calls
   `TakeAndTombstone(OTKID, OTKDigest)`;
7. requires the returned private pair to match the verified record;
8. decapsulates, computes DH1–DH4 and derives `SK` and `TH`;
9. zeroes/drops the consumed OTK state and returns `PendingSession`.

The caller's mistakes come first, as in section 4. An expected `ID_A` or
`AppInfo` that is empty, longer than 255 bytes or not valid UTF-8, a
trusted `IK_A.public` that is not a valid identity key (section 17), and a
candidate SPK signed by another identity key than the receiver's, are the
caller's mistake (`ErrUsage`) and are reported before anything the message
holds is looked at: what the message holds does not change that error. A
candidate SPK whose private scalar was scrubbed is the receiver's own
state, not the message's: the receiver copies the still-live scalar with
these checks and refuses a scrubbed one there, before anything the message
holds is looked at, as `ErrZeroed`. The errors of these steps: a mismatch
in step 1 is `ErrKeyMismatch`, and so is an `ID_A` or `ID_B` that is empty
or longer than 255 bytes in a message built in memory, which no decoder
returns: no expected value is either, so the message names another party
and is not refused as malformed. An `AppInfo` that is empty or longer than
255 bytes in a message built in memory is malformed, `ErrInvalidMessage`,
as one that is not valid UTF-8 is, and is refused before the comparisons of
step 1. In step 2 an `OTKID` or `SPKID` that is not canonical (section 3)
is malformed, `ErrInvalidMessage`, and a signature that is not 4691 bytes is
`ErrAuthentication`. In step 3 a record whose id is not `OTKID` is the
store's failure, `ErrStore`. In step 5 an `SPKID` that does not name the
candidate SPK is `ErrAuthentication`, an `EK_A` that is not canonically
encoded is `ErrInvalidKey` and one of small order `ErrSmallOrderKey`
(section 7), a retained SPK whose signature does not verify under the
receiver's identity key is inconsistent local state, `ErrInvalidSignature`,
which a candidate SPK signed by the receiver's identity key does not reach,
and a stored OTK that fails its checks is the store's failure, `ErrStore`.
A private pair that does not match the verified record in step 7 is
`ErrStore` as well.

Steps 1–5 and the snapshot in step 6 happen before `TakeAndTombstone`
consumes the OTK, so unauthenticated public corruption does not burn a key.
Store lookup and public framing are the only attacker-influenced work before
the initiator signature check; secret DH and ML-KEM work happen later. The
durable tombstone happens before private OTK use or a session result. A
store SHOULD return no private pair on error; if it returns one anyway, the
receiver assumes ownership and zeroes it before returning the error.

The ML-KEM ciphertext is covered by the initiator signature, so altering it in
an honestly generated message fails step 4 before one-time-prekey consumption
or decapsulation. Decapsulation is total for every correctly sized ciphertext
that reaches step 8, via implicit rejection. There is no deterministic claim
that an invalid ciphertext yields a distinct shared secret; absent accidental
key equality or an AEAD forgery, the first authenticated record instead fails
to open.

The recipient of an Envelope follows these steps with the signature input
and the `TH` of section 9, which bring the envelope's record under the
check of step 4.

## 9. Confirmation, session keys, and export

`Accept` has authenticated A's identity signature, but B has not yet confirmed
that the peer possesses `SK`. Therefore it returns `PendingSession`.
`PendingSession.Open` authenticates the first initiator record and promotes the
state to `Session`. `ExportUnconfirmed` is a consume-once integration seam for
an external confirming record layer; it is disabled after any failed `Open`.
An AEAD authentication failure is reported as the opaque `ErrAuthentication`.
A nonce that is not 12 bytes is a wire error (`ErrWire`), and a `CallerAAD`
longer than a field of `AAD` can be, 2^32 - 1 bytes (section 2), or on a
platform whose lengths are signed 32-bit integers longer than 2^31 - 57
bytes, so that `EffectiveAAD` (below) is a length there, is the caller's
mistake (`ErrUsage`): no record was tried under the key. Each of the three
is a failed `Open`. `Seal` refuses such a `CallerAAD` the same way, before
it counts the record among those the Session may seal (below). `Open`
checks the record before the `CallerAAD`: it reports the `CallerAAD` only
for a record whose nonce is 12 bytes and whose ciphertext is at most
2^36 - 16 bytes, the longest AES-GCM opens, or 2^31 - 13 bytes on a
platform whose lengths are signed 32-bit integers, and the record's error
otherwise. A record
that arrives malformed is as much a sign of interference as one that does
not authenticate, so an implementation MUST disable the unconfirmed path
after every failed `Open`, whatever made it fail: whoever alters a record
then cannot choose by it whether that path stays open.

Because `Accept` consumes the OTK first, a receiver that supports retransmission
MUST retain a failed `PendingSession` for a bounded lifetime and route the same
authenticated initial-message content back to it rather than calling `Accept`
again. The cache key MUST bind the complete canonical wire prefix through
`KEM_CT`, not only `OTKID`, and MUST exclude the final randomized composite
signature witness. SHA-384 over that prefix is such a key within one receiver
and authorization context. It does not include `Context`, the responder
identity or the reconstructed prekey public keys used in `HC`; a cache shared
across receivers or deployments MUST include and validate its receiver,
`Context`, and trust/prekey scope in its key or retained state. The digest is
a public routing token, not an authentication decision; the retained
`PendingSession` and the first record still decide authenticity.
The cache MUST be bounded by time and capacity. A failed open neither removes
an entry nor extends its lifetime, and because the pending state is not safe
for concurrent use, opens on one entry are serialized. Once that state is
discarded, the sender must initiate again with a fresh OTK. These
requirements on the cache bind the application that supports
retransmission: the library keeps no cache of failed pending sessions, so
nothing in it enforces them.

A retransmission can also arrive after the first record opened, when the
responder's reply was lost. `Accept` then fails with `ErrAuthentication`, as
for any consumed OTK: the lookup of step 3 in section 8 finds the key gone,
before the signature is checked. There is one other case. A copy whose
lookup still found the key and whose signature verified, and which then
loses the take of step 6, to another `Accept` of the same message running
at the same time or to the retirement of the key's epoch, fails with
`ErrOneTimePreKeyUnavailable`: the message was authentic and its key went
elsewhere. A responder MAY let the initiator recover without a new
handshake by remembering, for a bounded time, the digest of each confirmed
initial message together with a digest of the first record that confirmed
it, and resending its original sealed reply when both match. Matching both
identifies the exchange, so that the reply resent is the one that belongs to
that first record. It is not a defense against replay: the first record
travels the same path as the initial message and is as public, so anyone who
recorded the exchange can present both and draw the same ciphertext again,
which tells them nothing new. A responder that resends MUST therefore limit
the rate of such resends, for each initial message and overall. Resending a
reply is the application's own procedure, and this requirement binds the
application that implements it: the library keeps no reply and resends
none, so nothing in it enforces the limit. A different
first record under a confirmed initial message is traffic for the
established session, which authenticates it, and is not a forgery; the
stored reply is not resent for it.

An integration that confirms through `ExportUnconfirmed` uses its own domain
label. `"ake-record-root-v1"` is reserved for the `record` package described
below and is rejected by reusable and unconfirmed exports.
`"ake-record-rekey-input-v1"` is reserved for that package's rekey and is
rejected by every export.

One-shot messages. An Envelope is a handshake carrying exactly one record,
for a message that must not depend on the recipient being online or keeping
a session. Its signature covers that record, so the recipient can check the
whole of it before it consumes an OTK. The initiator computes `HC` as in
section 6 and the DH values and `KEM_SS` as in section 7, with

```text
AppInfo     = "ake-envelope-v1/" || CallerAppInfo
EnvelopeAAD = AAD("ake-envelope-v1", CallerAAD)
```

and in place of the `InitiatorSignature` and `TH` of section 6 computes

```text
TH = SHA-384(AAD("ake-envelope-transcript-v1", HC))

SK, I2R  as in section 7 and below, from this TH
Ciphertext = AES-256-GCM(I2R, Nonce, Plaintext,
                         EffectiveAAD = AAD(TH, EnvelopeAAD))

EnvelopeSignatureInput = AAD("ake-envelope-signature-v1", HC, Nonce,
                             SHA-384(EnvelopeAAD), SHA-384(Ciphertext))
InitiatorSignature = CompositeSign(IK_A.private, EnvelopeSignatureInput)
```

`Nonce` is 12 random bytes and `Ciphertext` includes the 16-byte tag. The
initiator then destroys its session. `Plaintext` is at most 2^32 - 17
bytes, so that `Ciphertext` fits the 32-bit length section 15 gives it, and
`CallerAAD` at most 2^32 - 24 bytes, so that `EnvelopeAAD`, 23 bytes
longer, fits a field of `AAD` (section 2) as the second field of
`EffectiveAAD`. On a platform whose lengths are signed 32-bit integers
the bounds are lower, 2^31 - 9827 and 2^31 - 80 bytes, so that the encoded
Envelope, `Ciphertext` with at most 9810 bytes of the rest of section 15's
encoding around it, and `EffectiveAAD` are lengths there. The initiator
refuses a longer `Plaintext` or `CallerAAD` from its caller before it does
any part of the handshake, and the recipient refuses a longer `CallerAAD`
from its caller before step 1 of section 8, each as the caller's mistake
(`ErrUsage`). `CallerAppInfo` is 1 to 239 bytes, so that the prefixed value
fits the `AppInfo` field. It MUST be valid UTF-8
(section 2): the initiator and the recipient each refuse one from their
caller that is not, and the prefixed `AppInfo` of a received envelope is
held to the rule like any other.

The order is forced. The signature covers the ciphertext, the ciphertext is
sealed under a key derived from `TH`, and an envelope's `TH` covers `HC`
alone, under its own label, as a session's content-only transcript does under
another label. The signature binds the record to `HC` instead, and
`HC` is bound into the key through `TH`.

The recipient runs section 8 expecting the same prefixed `AppInfo`, with two
differences. Before step 3 it refuses with `ErrAuthentication` a `Nonce` that
is not 12 bytes, a `Ciphertext` shorter than 16 bytes or longer than its 32-bit
wire length can hold, and an in-memory envelope whose complete canonical
encoding would not fit the recipient's `int`. In step 4 it
verifies `InitiatorSignature` over `EnvelopeSignatureInput`, built from the
reconstructed `HC`, the received `Nonce` and `Ciphertext`, and
`EnvelopeAAD` from the associated data its caller supplies; the early
OTK-state rejection of section 16 builds the same input around its
placeholder. In step 8 it derives `TH` as above. It then opens the record
with the same `EnvelopeAAD` and destroys the session.

The envelope's authenticated content is checked in step 4, before
`TakeAndTombstone` in step 6. An envelope whose handshake content, nonce or
ciphertext differs from what the holder of both signing components of `IK_A`
signed, or which is
offered with other associated data, is refused with the OTK unspent, and the
envelope the initiator sealed still opens afterwards. Another valid randomized
composite-signature witness over identical content is an equivalent delivery
and may consume the OTK first. This holds while at least one signing component
of every identity the recipient accepts envelopes from remains uncompromised,
including for `IK_A`: a party that can read an envelope but cannot make such a
composite signature may deliver an altered copy before the genuine one but
cannot spend the OTK with it. It rests on the composite verification rule of
section 17. A second sender that the recipient
accepts envelopes from is the exception, and section 17 states what it can
do and what it needs for it.

What the holder of both signing components of `IK_A` signs is consumed. An initiator that signs
a record which does not open under the key of its own handshake has the
recipient consume the OTK and return `ErrAuthentication`; it gains nothing
over sealing a message the recipient has no use for, and spends one OTK it
was given either way.

The prefix keeps the two uses of a handshake apart. An `AppInfo` that begins
with `"ake-envelope-v1/"` is reserved for envelopes: an implementation MUST
NOT produce or expect one for a handshake that is to become a session, and
MUST NOT accept one from its caller as `CallerAppInfo`. Because the
responder compares `AppInfo` with the value it expects before it consumes an
OTK (section 8), an envelope presented as an ordinary handshake, and an
ordinary handshake presented as an envelope, are both refused with the OTK
unspent, whatever application info the two uses share and whoever routed the
message. The signatures are separate as well: a session's is over `HC`,
whose first field is `"ake-handshake-v1"`, and an envelope's is over an
input whose first field is `"ake-envelope-signature-v1"`, so neither
verifies as the other even for equal `HC`. The transcript label and the
associated-data label separate the keys and the records.

An envelope has the properties of the handshake and its first record, and
the one above. The recipient authenticates the sender and the message. It
opens at most once, because the OTK it names is destroyed on first use, and
that protection is as durable as the recipient's tombstones (section 16).
Its plaintext is protected by the OTK's destruction like any first record.
The sender obtains no confirmation of receipt or of the recipient's key.
Each envelope consumes one OTK, which the sender has to obtain before
sealing, so the number of envelopes that can wait for an offline recipient
is the number of OTKs it had published. An envelope can be opened only while
the recipient retains the signed prekey it names, the current one or a
previous one kept for in-flight handshakes (section 16); after that it
cannot be opened at all. Until its OTK is consumed, an envelope in transit
or in a queue has no forward secrecy against full compromise of the
recipient's identity X25519 key and the named signed- and one-time-prekey
private state. Compromise of the prekeys alone removes the post-quantum
route but leaves `DH2` against a classical attacker unless the recipient
identity scalar or sender ephemeral scalar is compromised too.

The recipient keeps no state for an envelope and needs none. An early
structural rejection, including a signature, nonce or ciphertext of the wrong
length, needs neither an OTK lookup nor signature verification. A copy with a
well-formed but invalid composite signature costs a lookup, a hash of the
record and one signature verification, but leaves the OTK available. A genuine
or equivalently signed delivery opens if that OTK is still available, while
every identity the recipient accepts envelopes from has at least one
uncompromised signing component (section 17). A second copy of an envelope
that opened is refused in step 3,
its OTK being gone.

Directional keys:

```text
I2R = HKDF-Expand-SHA384(SK, "ake-dir-i2r-v1", 32)
R2I = HKDF-Expand-SHA384(SK, "ake-dir-r2i-v1", 32)
```

Every AEAD operation uses:

```text
EffectiveAAD = AAD(TH, CallerAAD)
```

`CallerAAD` may be empty, and an absent one is the empty one:
`EffectiveAAD` is then `AAD(TH, "")`, which is 56 bytes, `uint32be(48)`,
`TH` and `uint32be(0)`. The same holds for the `CallerAAD` of an envelope,
whose `EnvelopeAAD` is then `AAD("ake-envelope-v1", "")`.

Export:

```text
Export(label) = HKDF-Expand-SHA384(
    SK, AAD("ake-export-v1", Suite, TH, label), 32)
```

The API does not expose `SK` directly. Integrations derive purpose-separated
keys with `Export` or transfer one exported root with `ConsumeExport`; external
record constructions use their own non-empty, versioned label. Of a label an
implementation checks only that it is not empty, is not reserved as stated
here and below and is not too long: it is taken as its bytes, with no check
of its form, of its text encoding or of a version at its end, and it is as
long as a field of `AAD` can be, 2^32 - 1 bytes (section 2), or on a
platform whose lengths are signed 32-bit integers at most 2^31 - 170 bytes,
so that `AAD("ake-export-v1", Suite, TH, label)` is a length there. A longer
label is the caller's mistake (`ErrUsage`). The reusable, the consuming and
the unconfirmed export give the same 32 bytes for one label. The literal
`"ake-record-root-v1"` remains part of this specification for interoperability
with the built-in record construction, but is not a public Go API constant.

Three further labels are reserved for the per-peer procedure of section 13
("Link"): `"ake-record-channel-tag-v1"`, `"ake-record-link-refusal-v1"` and
`"ake-record-link-root-v1"`. An implementation MUST refuse them in every
export an application can call, reusable, consuming or unconfirmed, and
derives the three values itself in one step that closes the Session. The
channels of a Link are keyed from the third, so an application able to export
under it would hold the same keys.

`"ake-record-rekey-input-v1"` is reserved for a Channel's rekey (section 11).
An implementation MUST refuse it in every export an application can call,
reusable, consuming or unconfirmed, and the record layer takes it in one
step that closes the Session. A handshake consumed for a rekey and one
consumed for a channel then give unrelated keys, even when an application
confuses the two purposes.

Stable session binding:

```text
Binding = SHA-384(AAD("ake-session-binding-v1", Suite, Context, AppInfo,
                     ID_A, ID_B, IK_A.public, IK_B.public))
```

Binding is non-secret and deliberately excludes handshake-unique material so
a coordinated rekey reproduces it. It identifies a peer/application tuple,
not one channel instance. Parallel channels between the same peers MUST put a
distinct channel id in `AppInfo`.

AES-GCM nonces are random 96-bit values. A Session seals at most 2^32
records under its sending key, counted over the life of that Session, and
refuses every Seal after that; with random 96-bit nonces that is the number
of invocations NIST SP 800-38D allows one key. The count belongs to one
Session and does not see another Session that holds the same key, so
applications MUST also prevent state rollback and key re-derivation
(sections 16 and 17). Open provides neither ordering nor replay detection.

A Session record's plaintext is at most 2^36 - 32 bytes, the `2^32 - 2`
blocks of 16 bytes one AES-GCM encryption carries (section 10), and at most
2^31 - 29 bytes on a platform whose lengths are signed 32-bit integers, so
that the 12-byte nonce and the ciphertext, 16 bytes longer than the
plaintext, together are a length there. A Session refuses a longer plaintext
from its caller by its length, before it counts the record among those
2^32, as the caller's mistake (`ErrUsage`).

The nonce of a Session record is drawn by Go's cryptographic module (its SP
800-90A DRBG in FIPS mode, the operating system's generator otherwise),
never from `crypto/rand.Reader`: a Session seals with the AES-256-GCM of
`cipher.NewGCMWithRandomNonce`, which generates the nonce and puts it before
the ciphertext, and `Seal` returns the two apart, as the record carries
them; `Open` joins them again. The record on the wire is the one a GCM
given that nonce by its caller makes. FIPS 140-3 approves AES-GCM with IVs
that the module generates inside itself from its approved DRBG, which it
does in FIPS mode; an IV drawn from the operating system's generator,
outside FIPS mode, has no such approval. Go's FIPS 140-only mode refuses a
GCM whose nonce the caller supplies. This is not a FIPS 140-3 validation of
this construction (section 7).

## 10. Record layer: Channel

Sections 10 to 13 specify the optional record layer in four parts, each
built on the one before: the Channel, which seals and opens records under
keys taken from one Session (this section); the rekey, which moves a Channel
pair to new keys (section 11); the Driver, which carries a rekey out and
frames what it sends (section 12); and the Link, which keeps one Channel
pair toward a peer and replaces it when it is lost (section 13). Section 14
lists the fixed vectors for all four. An application that uses the handshake
alone needs none of them.

### Initial keys

The `record` package consumes one authenticated `Session` and provides
directional symmetric ratchets, sequence numbers, replay rejection and bounded
out-of-order delivery. It derives a consuming-only initial root and a separate
rekey-chain secret:

```text
EpochRoot_0 = ConsumeExport("ake-record-root-v1")

I2RChain_0 = HKDF-SHA384(
    EpochRoot_0, salt=0^48, info="ake-record-i2r-v1" || uint32be(0), length=32)

R2IChain_0 = HKDF-SHA384(
    EpochRoot_0, salt=0^48, info="ake-record-r2i-v1" || uint32be(0), length=32)

RekeySecret_0 = HKDF-SHA384(
    EpochRoot_0, salt=0^48, info=AAD("ake-record-rekey-chain-v1", SessionBinding, uint32be(0)),
    length=32)
```

`ConsumeExport` uses the same derivation as `Export` and then irreversibly
closes the Session; the label is reserved to this record construction.
`record.NewChannel` obtains the endpoint role from the authenticated Session.
The initiator sends with `I2RChain` and receives with `R2IChain`; the
responder uses the reverse assignment. Applications cannot select the
direction. Successful construction consumes and zeroes the Session so the
same root cannot be used to restart another channel at epoch and sequence
zero. `EpochRoot_0` is erased after deriving the two directional chains and
`RekeySecret_0`; retaining it would make erased epoch-0 message keys
derivable again. Before it is erased it also gives the admission key of
epoch 0 and the channel instance identifier, two values of the in-band
rekey, which section 11 defines ("In-band rekey").

The 32-byte record root is the input keying material. Extract computes a
48-byte PRK as HMAC-SHA384 under a 48-byte all-zero salt. All labels for
that root use that PRK. Expand evaluates HMAC-SHA384(PRK, info || 0x01)
and takes the leftmost 32 bytes.

Erased, in sections 10 to 13, means erased from the memory the
implementation holds. The record layer computes each 32-byte HKDF-SHA384 above with a zero-salt Extract and one Expand block, in fixed stack arrays that it clears. It then repeats the same non-inlined pass under an all-zero
public key and repeats the last derivations under a public zero root through
the caller frames that handled the secret. These overwrites change no
protocol output. They are measured best-effort erasure, not a guarantee
made by the Go language or compiler. Package ake makes the section 9 export
that gives `EpochRoot_0` with an owned SHA-384 object, which it overwrites
through a public computation before returning; section 17 states the
measured limit. The ratchet of "Records" clears the pads of its chain key
that it computes, and the package's tests find none on the heap after a
step, nor as the bytes of the pad on the stack below the step's caller.
After the two secret HMACs it runs the same non-inlined frame under a
public zero key; the tests find no copy of either output, the source chain
key or either pad of that key on the stack below the caller of Seal or Open
on amd64 and 386. Setting a Channel up takes its secrets the same way: the
export that gives `EpochRoot_0` is written into memory the implementation holds
and clears, and so is every key derived from it. The tests find no copy of
`EpochRoot_0`, as its bytes, on the stack below the caller of `NewChannel`.
Once the Channel is zeroed, heap tests find no record-layer HMAC pad block
or midstate under that root and no record-layer key derived from it. Section
17 states the stack surveys and their limits. Each Seal and each Open makes
an AES-256 cipher under the record's message key, and its key schedule,
which begins with that message key, stays in heap objects the Go package
cannot reach or clear until the runtime reclaims them. The rekey combiner
of section 11 computes its HMAC-SHA384 as the ratchet does, in the record
layer's own code, with a 48-byte field after the label in the four HMACs
under its two inputs.

`EpochRoot_0` depends on the handshake and on nothing else. A responder
that accepts one handshake and its first record a second time, which only a
rollback of its one-time-prekey store allows, builds the same Channel again
and seals from epoch 0 and sequence number 0 under message keys it has
already used, each record under an IV of its own ("Records"), and opens
again the records recorded from the first Channel; section 17 states what
that reveals. A Link salts the root of each of its channels against this
(section 13).

The responder can construct this state only after `PendingSession.Open` has
confirmed the initiator. The initiator MAY consume its Session into
`record.NewChannel` before authenticating a record from the responder, but
in that case the first successfully opened inbound record is its
key-confirmation event. It MUST NOT release peer-dependent secrets or
authority before that event.

### Records

For each sequence number, exactly one message key and next chain key are
derived:

```text
MessageKey = HMAC-SHA384(ChainKey, "ake-record-message-key-v1")[0:32]
NextChain  = HMAC-SHA384(ChainKey, "ake-record-next-chain-v1")[0:32]
```

The authenticated 14-byte header is:

```text
Header = 0x01 || Direction || uint32be(EpochWord) || uint64be(Sequence)

Direction = 0x00 for initiator-to-responder
Direction = 0x01 for responder-to-initiator
EpochWord = epoch | (uint32(Direction) << 31)
```

Epoch is limited to `[0, 2^31-1]`. The direction is present both as a
header byte and as the high bit of the epoch word, and the associated data
authenticates both. Sequence is limited to `[0, 2^64-2]`. The complete
record is:

```text
IV           = 12 bytes drawn at random for this record
EffectiveAAD = AAD("ake-record-aad-v1", Header, CallerAAD)
Record       = Header || IV || AES-256-GCM.Seal(MessageKey, IV,
                                               Plaintext, EffectiveAAD)
```

where `AES-256-GCM.Seal` returns the ciphertext followed by the 16-byte
tag. The IV is generated inside the cryptographic module that performs the
encryption: the Go package seals with `cipher.NewGCMWithRandomNonce`, whose
IV is drawn by Go's cryptographic module (its SP 800-90A DRBG in FIPS mode,
the operating system's generator otherwise), never from `crypto/rand.Reader`,
as a Session record's nonce is drawn; section 9 says which IVs are approved.
Open takes the IV from bytes 14 to 25 of the record. Nothing else in the
record depends on it. A live Channel derives one message key for each
sequence number and seals one record under it, so the IV does not have to
tell records apart; two message keys are equal only by a collision of
256-bit values. The IV is what keeps two encryptions under one key apart
where a key is used again, after a rollback ("Initial keys"): two IVs
drawn at random are equal with probability 2^-96.

A successful Seal erases the old sending chain and advances to `NextChain`.
Open rejects a record more than `MaxSkip` sequence numbers past the next
expected one, so it skips at most `MaxSkip` records and derives at most
`MaxSkip + 1` unauthenticated chain steps. It commits receive, replay and
skipped-key state only after GCM authentication succeeds. Every
successfully used message key is erased and cannot be accepted again. The
configured replay window bounds retained skipped keys and replay history.

`Plaintext` and `CallerAAD` may each be empty, so the shortest record is the
14-byte header, the 12-byte IV and the 16-byte tag, 42 bytes, and a record
is 42 bytes longer than its plaintext. One AES-GCM encryption carries at
most `2^32 - 2` blocks of 16 bytes (NIST SP 800-38D, section 5.2.1.1),
68,719,476,704 bytes, and the record and the frames built around it must
have a length that the implementation can represent. Seal therefore
refuses, as caller misuse and before it derives anything, a plaintext
longer than that bound or than a length the implementation can represent
less 42; the Go package's bound for a length is the largest `int`, so the
first bound applies on a 64-bit platform and the second on a 32-bit one.
A layer that adds bytes inside the plaintext or around the record (the
Driver's and the Link's, sections 12 and 13) refuses by the same two bounds,
counting what it adds. Open judges the header before it uses a
key, in this order, and the first that applies decides. A record shorter
than that, longer than the GCM plaintext bound plus its 42-byte overhead,
or whose first byte is not 0x01, is malformed. The length check
precedes key derivation and GCM opening. One whose
`Direction` byte is not that of the direction the endpoint receives in, the
endpoint's own sending direction included, is refused as of the wrong
direction. One whose epoch word is not the word of that direction at the
endpoint's receiving epoch, or at the epoch staged to follow it (section
11), is refused as of another epoch; an epoch word whose high bit disagrees
with the `Direction` byte is such a word. A record numbered `2^64-1` is
refused as exhausted, and Seal refuses in the same way once it has sealed
number `2^64-2`. None of these refusals changes any state.

`CallerAAD` is a field of `EffectiveAAD`, at most 2^32 - 1 bytes (section
2), and `EffectiveAAD` must be a length the implementation can represent,
which bounds `CallerAAD` at 2^31 - 44 bytes where lengths are signed 32-bit
integers. Seal refuses a longer `CallerAAD`, and Open one given with a
record, as caller misuse before either derives a key, and neither refusal
changes any state. A Driver and a Link frame their own associated data
into `CallerAAD` and refuse, when they are made, one too long for it
(sections 12 and 13).

The replay window is 64 sequence numbers when the application sets none, and
at most 4096. `MaxSkip` is the smaller of the replay window and 64 when the
application sets none, and is never larger than the replay window, so that
every record skipped in one step stays within the window and can still be
opened when it arrives. An implementation refuses to construct a Channel
whose options are outside these limits.

The window is counted from the highest sequence number opened in the epoch,
`h`. A record with a sequence number `s` below `h` that has not been opened
is opened when `h - s <= ReplayWindow` and refused as too old when
`h - s > ReplayWindow`: the record exactly `ReplayWindow` below the highest
one opened is still accepted, and the one before it is not. The window thus
covers `ReplayWindow + 1` sequence numbers, `h` and the `ReplayWindow`
below it. With a replay window of 1, once record 1 has opened, record 0
still opens; once record 2 has opened, record 0 is refused as too old. A
record that has already opened is refused as a replay while `h - s <=
ReplayWindow`, and as too old once `h - s > ReplayWindow`, as one that has
not opened is (`ErrReplay` and `ErrTooOld` in the Go package). The
bound on the other side is counted from the next expected sequence number,
`h + 1`: the record at `h + 1 + MaxSkip` is accepted and the one after it
is refused as too far ahead. Before a record has opened in an epoch there
is no `h`: the next expected sequence number is 0, so the record numbered
`MaxSkip` is accepted, the one after it is refused as too far ahead, and
none is too old. With `StrictOrder` neither applies: only the
next expected sequence number is accepted. A record numbered below it is
refused as a replay and one numbered above it as out of order (`ErrReplay`
and `ErrOutOfOrder` in the Go package), however far below or above: under
`StrictOrder` no record is refused as too old or as too far ahead.

### Gaps

The record layer neither retransmits nor buffers. When more than
`MaxSkip` consecutive records of one direction are lost, that direction
stops: every later record is refused as too far ahead, and records sealed
afterwards are further ahead still. The direction resumes only when missing
records are retransmitted unchanged, as sealed. Each one that opens lets the
receiver advance by up to `MaxSkip + 1` sequence numbers, so one record in
every such stretch suffices.

A record need not be lost on the path to count here. One that arrives more
than `MaxSkip` ahead of the next expected sequence number is refused, and
since nothing delivers it again it is lost to the receiver: a path that lets
more than `MaxSkip` records of a direction overtake earlier ones stops the
direction as a loss of that many does, once the earlier ones have opened.

A rekey also resumes a stopped direction, provided the confirmation and the
reply do not have to cross it as records of the old epoch: the new epoch
starts its sequence at zero, and the first record of it that authenticates
replaces the old receiving state. The Driver carries both values outside the
record sequence for this reason (see "Driver"). An application that carries
them in records of its own cannot rekey across a stopped direction. Resuming
is not recovery. The records lost in the old epoch stay lost, and a party on
the path can use this: it suppresses the rest of an epoch, far more than
`MaxSkip` records, and delivery picks up again at the next rekey. A Channel
does not report how many records an epoch lost. The Driver does: the record
that opens an epoch carries the sender's count of application records, and
the receiver reports the difference (see "Driver"). An application that uses
a Channel directly and for which a silent run of lost records is not
acceptable MUST detect it by its own means, such as its own count of
messages, or MUST rebuild the Channel pair when a direction stops and not
rekey across it.

An application whose transport can lose more than `MaxSkip` records in a row
MUST retransmit sealed records or rebuild the Channel pair from a fresh
handshake when a direction stops, or accept that the direction stays stopped
until the next rekey. It MUST NOT start a rekey because records were refused as
too far ahead: that refusal is decided on a header nobody has authenticated, and
each rekey costs work at both ends, a one-time prekey for a rekey from a
handshake and a signed exchange for an in-band one. With `StrictOrder`, one lost
record stops the direction until that exact record arrives, or until the next
rekey; `StrictOrder` is for transports that deliver every record in order, and
under it a rekey across a stopped direction passes over a hole that
`StrictOrder` would otherwise never pass.

## 11. Rekey and rebuilding

This section defines how a Channel pair moves to keys from a fresh
handshake: the derivation, the procedure and its rules, and what
distinguishes a rekey from building a new pair. It is the only normative
statement of the rekey procedure; the Go documentation describes the calls
that carry it out and refers here for the rules. "In-band rekey" defines a
second source of the rekey input, an exchange that the two endpoints sign
with their identity keys and carry themselves, under the same procedure.

### Rekey derivation

Rekey is a staged transition driven by a fresh authenticated AKE Session with
the same role and stable Session binding. Rekey handshakes MUST be initiated by
the channel's original initiator, one attempt at a time, and the application
carries out the steps in the order given under "Rekey procedure". An
in-band rekey has no such Session: an exchange of its own gives its
`RekeyInput`, and everything below `RekeyInput` in these formulas is the
same for it ("In-band rekey"). Each endpoint derives the next epoch from
the fresh Session, or for an in-band rekey from that exchange, as follows:

```text
RekeyInput = the export of FreshSession under "ake-record-rekey-input-v1",
             which the record layer takes in one step that closes the
             Session (section 9)

X   = SHA-384(AAD("ake-record-rekey-context-v1",
                  SessionBinding, uint32be(E+1)))

C_Q = HMAC-SHA384(RekeySecret_E, "ake-record-rekey-cq-v1" || X)
C_H = HMAC-SHA384(RekeyInput,    "ake-record-rekey-ch-v1" || X)
T_Q = HMAC-SHA384(RekeySecret_E, "ake-record-rekey-tq-v1" || C_H)
T_H = HMAC-SHA384(RekeyInput,    "ake-record-rekey-th-v1" || C_Q)
P   = T_Q XOR T_H

EpochRoot_(E+1)   = HMAC-SHA384(P, "ake-record-rekey-er-v1")[0:32]
RekeySecret_(E+1) = HMAC-SHA384(P, "ake-record-rekey-rs-v1")[0:32]

I2RChain_(E+1) = HKDF-SHA384(
    EpochRoot_(E+1), salt=0^48, info="ake-record-i2r-v1" || uint32be(E+1), length=32)

R2IChain_(E+1) = HKDF-SHA384(
    EpochRoot_(E+1), salt=0^48, info="ake-record-r2i-v1" || uint32be(E+1), length=32)

RekeyConfirmation_(E+1, N, D) = HKDF-SHA384(
    EpochRoot_(E+1), salt=0^48, info=AAD("ake-record-rekey-confirm-v1",
        SessionBinding, uint32be(E+1), uint32be(N), D),
    length=32)
```

`N` is the initiator's attempt number. The initiator numbers its rekey
attempts from 1, of both kinds from one count, in the order in which they
take their numbers, for the lifetime of its Channel: an attempt from a
handshake takes its number when it is staged, and an in-band offer when
its attempt is reserved, which it keeps taken if the call then fails
("In-band rekey"). The number is never reset by an abort, a completed
rekey or a new epoch, and when `2^32-1` has been used the initiator's
`StageRekey` fails with `ErrExhausted` without consuming the Session. `D`
is the one-byte record direction of the endpoint that sends the
confirmation: `0x00` for the channel initiator and `0x01` for the
responder. Each endpoint sends the value for its own direction and expects
the value for the other, so a confirmation reflected back to its sender
matches only with probability about 2^-256.
That figure, and each like it in this section, is for ideal outputs; for
HMAC-SHA384 the bound adds the advantages against the premises that keep
the epoch root hidden, HMAC-PRF and SHA-384 collision resistance among them,
the second a birthday-type term with about 2^192 classical work for a
collision, and against the PRF premise on confirmation tags that section 17
names. For a hidden uniform 32-byte epoch root the Extract step charges two
fixed SHA-384 compression assumptions before the separate expansion under the
resulting PRK. The responder's reply carries the attempt number of the
confirmation it answers. A confirmation is encoded in
40 bytes as `uint32be(E+1) || uint32be(N) || RekeyConfirmation`. The value is
an HKDF-Expand output under the 48-byte PRK extracted from the epoch root and is
domain-separated from the chain, rekey-chain and rekey-combiner
derivations. It authenticates the epoch and the attempt number: a
confirmation whose attempt field was altered in transit matches only with
probability about 2^-256.

The combiner keys each secret input only into HMACs of its own:
`RekeySecret_E` into the commitment `C_Q` and the share `T_Q`, `RekeyInput`
into the commitment `C_H` and the share `T_H`. Each share's message carries
the other input's commitment, so the two inputs are bound to each other: a
share under `RekeySecret_E` is computed at a point that depends on
`RekeyInput`, and no share is used again across the candidates or the
attempts of one epoch, each of which has its own `RekeyInput`. A combiner
that XORed two values each computed from one input alone would let the
outputs of one candidate and the rekey inputs of two give the outputs of the
other without `RekeySecret_E`. `X` is public: anyone computes it from the
binding and the epoch, and the framed context it hashes is 91 bytes. The
context label is 27 bytes and the seven other labels of the combiner 22
bytes each. The four labels under the two secret inputs are pairwise
distinct and of one length, so no message under one input equals another,
also where the two inputs are equal; each such message is 70 bytes, which
with the inner pad SHA-384 reads as two blocks. `C_Q`, `C_H`, `T_Q`, `T_H`,
and `P` are 48 bytes each. Each final output takes the leftmost 32 bytes. The
step rests on two premises of the computational argument [AKE-COMP]:
HMAC-PRF, that HMAC-SHA384 under a uniformly random key of the indicated
length (32 or 48 bytes) is a pseudorandom function, and HASH, the collision
resistance of SHA-384, whose classical collision work is about 2^192 hash
evaluations. Under them the outputs are indistinguishable from uniformly
random to an attacker who lacks one of the two secret inputs, whatever it
chooses for the other. No dual-PRF reading of HMAC is needed, and no premise
on a part of one block of the SHA-384 compression function. Two CryptoVerif
games, one for each hidden input, check this step for the next carried
rekey secret, and for the new epoch root through an expansion of it and a
record sealed under it, over many rekeys. That check of the new epoch root,
its expansion and its record, also uses the two compression steps of
section 17 to replace the 48-byte key extracted from the new root. The
combiner itself uses the HMAC and collision assumptions above. For a combiner
that XORs two shares each computed from one input alone, their checker
requires the proof with the carried secret hidden to fail (section 18).

The record layer evaluates the combiner in the order the formulas give:
`C_Q`, `C_H`, `T_Q`, `T_H`, then `P`, `EpochRoot_(E+1)` and, last of the
outputs, `RekeySecret_(E+1)`. It also computes two HMAC-SHA384 under the
public `X`, whose outputs are public and change nothing it derives: one of
`"ake-record-rekey-sx-v1" || X`, right after `T_H`, and one of the empty
string, right after `RekeySecret_(E+1)`. Their purpose is erasure: the
first runs through the stack frames of the four HMACs under `RekeySecret_E`
and `RekeyInput`, the second through those of the two under `P`, and each
overwrites what SHA-384 left there (section 17). Their outputs are erased
at once. `C_Q`, `C_H`, `T_Q` and `T_H` are erased once `P` is computed,
and `P` once both outputs are. `RekeyInput` is erased after the staged
chains and next rekey secret are derived. The
initiator erases `EpochRoot_(E+1)` at the same point, after deriving both
confirmations. Erased means what it means in section 10. The combiner
keeps no pseudorandom key: its HMACs are the record layer's own (section
10), computed in arrays that are cleared, with the pads of their keys,
before each returns, and section 17 states what SHA-384 leaves on the
stack below them. The expansions under `EpochRoot_(E+1)` use the record
layer’s zero-salt Extract, one-block Expand and public overwrites described
in section 10. `RekeyInput` is an export of section 9, an
HKDF-Expand under the fresh Session's 48-byte `SK`, which package ake makes with an
owned SHA-384 object it overwrites through a public computation before
returning (section 17). The responder cannot compute the tag
it expects before a confirmation tells it the attempt number, so it keeps
`EpochRoot_(E+1)` with the staged chains until it commits to that handshake
(step 2), when the expected confirmation and the reply have been computed, or
destroys it. This is the one place where an epoch root outlives the
derivation of its chains. Beyond those chains, which are kept beside it, a
retained root gives its holder two things: the admission key `AdmitKey_(E+1)`,
and the confirmation tags of epoch `E+1` for every attempt number and both
directions. An attacker who reads a candidate from the responder's memory could
therefore produce a valid confirmation or reply for that handshake, but the same
read already yields the staged chains and the next rekey secret stored with
them, so reading a candidate reveals no more than reading a staged transition
would. It does enable one thing a staged transition does not, when the candidate
is one the initiator has abandoned: whoever reads it can commit the responder to
that abandoned handshake with a confirmation of its own making. Where the
confirmation travels outside the record sequence, as the Driver sends it,
that takes no more than reaching the responder; where an application carries
it in records of the current epoch, it also takes the ability to seal one.
Because the tag can be computed for any attempt number, the forged
confirmation can carry a number above the committed one and supersede a
genuine commitment, including one the initiator has since activated, and it
can carry the highest number, after which no genuine confirmation for that
epoch is accepted. The argument that superseding is safe assumes that no
next-epoch material of the responder is known to the attacker. No record has
been sealed under a candidate's keys: they come from one handshake, and they
seal records only after the responder has committed to that handshake and
erased its root. A transition from another handshake may be active at the
same epoch number meanwhile; its keys are unrelated. Carrying only
`RekeySecret_E` forward preserves the forward secrecy of erased message
keys, as far as erasing reaches (section 10): it cannot rederive the
current epoch root or either current chain.

### Rekey procedure

The channel initiator alone decides whether a staged transition happens. The
responder never enters the staged epoch first and, once it has answered the
initiator, never withdraws on its own. Each step below names the role that
performs it; a call made on the other role's Channel fails with an error
wrapping `ake.ErrUsage`.

1. The initiator calls `StageRekey` and the responder calls
   `AddRekeyCandidate`. Each consumes the fresh Session and derives
   both chains for epoch `E+1` plus `RekeySecret_(E+1)`, but changes neither
   active direction. `StageRekey` takes the next attempt number `N`,
   retains the value expected from the peer, and returns
   `{E+1, N, RekeyConfirmation_(E+1, N, 0x00)}`, which the initiator MUST
   send to the responder. How the two confirmations travel is described
   after these steps.
   `AddRekeyCandidate` returns no confirmation and keeps the result as a
   *candidate*, apart from the active epoch and from any transition the
   responder is committed to, as described under "Responder candidates"
   below. A confirmation is public and MUST NOT be used as key material. The
   responder passes every rekey handshake to `AddRekeyCandidate` as it
   arrives.
2. The responder passes the initiator's confirmation to
   `AcceptRekeyConfirmation`, which applies the rules under "Accepting a
   confirmation" below. When the confirmation names a candidate, the
   responder commits to it and receives
   `{E+1, N, RekeyConfirmation_(E+1, N, 0x01)}`, the reply, which it sends
   back the same way. The responder MUST NOT send its
   confirmation before it has verified the initiator's; the API releases the
   value only then. Repeating the call with the same confirmation returns the
   same reply. The initiator MUST therefore send its confirmation again,
   unchanged, at intervals until the reply verifies or it aborts the attempt.
   Doing so recovers a lost confirmation, a lost reply, and a confirmation
   the responder did not keep because it arrived before its handshake.
   Accepting never authorizes the responder's own activation.
3. The initiator passes the reply to `VerifyRekeyConfirmation`. Success
   records a one-use local authorization for `ActivateRekey`.
4. The initiator calls `ActivateRekey`, which refuses with `ErrRekeyState`
   without that authorization and consumes it on success. It destroys the old
   sending chain, installs the staged sending chain, and restarts its sequence
   at zero. The initiator then MUST send a record on epoch `E+1`.
5. The responder's first authenticated record of epoch `E+1` promotes its
   receiving direction as described in step 6. Only then may the responder
   call `ActivateRekey`; before, it refuses with `ErrRekeyState`. Only a peer
   that derived the same `EpochRoot_(E+1)` can produce that record, and it
   shows that the initiator has entered the epoch and can no longer withdraw
   it. A staged-epoch record does not authorize the initiator, and before its
   own `ActivateRekey` the initiator does not accept one at all: `Open`
   refuses it with `ErrEpoch` and changes no state, so a responder that
   departs from this procedure cannot move the initiator into an epoch it may
   still withdraw. A responder that follows the procedure sends no such
   record before it has received the initiator's first one.
6. A receiving direction retains its old chain and replay state until the
   first staged-epoch record authenticates; on the initiator that is the
   first one after its own `ActivateRekey`. That successful open destroys the
   old receiving state and makes the staged state authoritative. Between
   step 1 and the local `ActivateRekey`, old-epoch records open without
   a count limit, so ordinary traffic does not use up an allowance that the
   confirmation exchange needs. Between
   the local `ActivateRekey` and that promotion, at most
   `RekeyGrace` further authenticated old-epoch records may open; the default
   is 64, and a Channel is not constructed with a `RekeyGrace` above 4096.
   After promotion, later old-epoch stragglers fail with
   `ErrEpoch` and must be resent under the new epoch.
7. When the first local direction enters epoch `E+1`, `RekeySecret_E` is
   erased and `RekeySecret_(E+1)` becomes authoritative. The other direction
   can still finish its already-derived transition, but another rekey remains
   prohibited until both directions have entered. An abort before either
   direction enters erases only the pending material. When the responder's
   receiving direction promotes, and again when its `ActivateRekey` completes
   the transition, every candidate it still holds is destroyed: they were
   staged for an epoch that is no longer next.

Matching epochs alone do not distinguish crossed handshakes: two crossed
independent handshakes propose the same next epoch, and their confirmation
tags are equal only with probability about 2^-256. A matching confirmation
can be computed only by a party that can compute `EpochRoot_(E+1)`, which
needs both rekey inputs. A party holding only current-epoch chain keys, or
only one rekey input, cannot compute one, and guesses one with probability
about 2^-256 per try. Both figures are for ideal outputs; for HMAC-SHA384
the advantage against the premises named under "Rekey derivation" is added.

How the confirmations travel. The confirmation and the reply are public
values, and each stands on its own: its tag is a function of
`EpochRoot_(E+1)`, the epoch, the attempt number and the direction, so one
altered in transit, one of another attempt or another Channel pair, and one
reflected back to its sender each match only with probability about 2^-256
for ideal outputs, plus the advantage named under "Rekey derivation". They
therefore need no protection from the record layer, and this document does
not require any.
They MAY travel outside the record sequence, unsealed, on any path that
reaches the peer, which is what the Driver does; or in records of the current
epoch, in a framing of the application's own. The steps above, the rules
below and the calls are the same either way. The analysis in `formal/proverif/`
covers the first and therefore both: `rekeyconfirm.pv` and
`rekeyprocedure.pv` put confirmations, replies and records on a channel the
attacker reads, drops, delays, reorders, replays and replaces at will, with
no record layer around them.

What that gives a party on the path, whether or not it holds any key: it can
read, suppress, replay and replace the values. It can keep a transition from
completing. It can replay a confirmation the initiator really issued, which
repeats what the responder already holds, or is stale, or, if the responder
has the candidate and is not committed or is committed to a lower attempt,
commits it to an attempt the initiator may since have withdrawn; the
initiator's next confirmation supersedes that commitment, and until then
the responder is where an attempt whose reply was lost would have left it.
It can see the attempt number, and so how many attempts an initiator has
made. It cannot raise a confirmation's attempt number, because the tag
covers it, so it cannot make a responder leave a transition the initiator
has not withdrawn, and it cannot make either endpoint enter an epoch. All
of that costs availability, not next-epoch secrecy. A responder SHOULD
limit how often it repeats a reply to a repeated confirmation, since a
repeat costs the sender nothing.

Carrying the values in records of the current epoch adds one thing and takes
one away. It adds a second layer: only a holder of the current-epoch chain
keys can then present a value at all. It takes away independence from the
record sequence. `MaxSkip`, the replay window and, where set, `StrictOrder`
apply to the records that carry the values. A confirmation resent as a new
record uses up the receiver's `MaxSkip` when earlier ones are lost; one
resent as the same record falls behind the replay window when other records
keep arriving; and a direction that a gap has stopped cannot carry one at
all, so no rekey crosses it. An application that chooses this carriage MUST
keep the loss of those records within what its options allow.

The first authenticated record of epoch `E+1` remains the key-confirmation
event, whichever way the confirmations traveled.

### Responder candidates

Each successful `AddRekeyCandidate` adds one
candidate: the staged epoch `E+1`, `EpochRoot_(E+1)`, both derived chains and
`RekeySecret_(E+1)`. Candidates do not touch the active epoch or the pending
transition, and a new candidate never displaces a committed transition or
another candidate, with one exception: the responder keeps at most 4, and
when a fifth is staged the oldest is destroyed. A confirmation that names a
destroyed candidate matches each held candidate only with probability about
2^-256 for ideal outputs, plus the advantage named under "Rekey
derivation", so in effect the initiator times out and tries again.
`AddRekeyCandidate` is allowed while the responder is committed; that
is what
makes superseding possible. It fails with `ErrRekeyState`, without consuming
the Session, while the previous transition is not complete in both of the
responder's directions: a responder whose receiving direction has promoted
(step 5) and that has not yet activated MUST call `ActivateRekey` first.
Every precondition, including the role and binding of the fresh Session and
epoch exhaustion, is checked before anything changes, so a refused
`AddRekeyCandidate` disturbs neither the candidates nor a committed
transition.
Because the confirmation, not the order of arrival, selects the candidate, a
delayed handshake of an older attempt does not displace the current one.
A responder can hold a candidate that no later message will name: the initiator
aborted the attempt and none of its confirmations arrived, or the handshake was
delayed past a completed rekey. Such a candidate displaces nothing, but until it
is destroyed, which happens at the latest when a transition completes, it stays
as sensitive as a staged transition (see the note on the retained epoch root
above). A responder therefore SHOULD NOT leave candidates unnamed indefinitely:
when it holds candidates, is not committed, and no confirmation has named one
within its own timeout, it SHOULD call `AbortRekey`, which destroys them. A
genuine attempt that this cuts short costs the initiator one timeout and a
retry. Every attempt from a handshake consumes one responder one-time prekey,
whether or not its candidate is used; an in-band attempt consumes none.
A responder whose `AddRekeyCandidate` is refused with `ErrRekeyState` still
holds the fresh Session, which was not consumed. It MAY offer that Session
again once the step that was missing has happened, which for a responder
is its own `ActivateRekey`, and otherwise MUST destroy it. After any other
failure it MUST destroy the fresh Session and MUST NOT retry with it. In
either case it reports nothing to the initiator, whose timeout covers the
attempt.

### Accepting a confirmation

Given a confirmation `{P, N, Tag}`, the responder's
`AcceptRekeyConfirmation` applies these rules in order:

1. If the confirmation equals the one the responder is committed to, it
   returns the stored reply and changes nothing. Equal means equal in all
   three fields, `P`, `N` and `Tag`, the tags compared in constant time: a
   value with the committed `P` and `N` and another `Tag` is not that
   confirmation, and rule 2 refuses it.
2. If `P` is not the epoch that follows the responder's current receiving
   epoch, or the responder is committed and `N` is not greater than the
   committed attempt number, the confirmation can never apply: the call
   fails with `ErrRekeyConfirmation` and the application discards the value.
   An epoch at or below the receiving epoch is stale. A later epoch than the
   next cannot come from an initiator that follows this procedure, because
   it stages one epoch ahead and only after both directions reached the
   current epoch, which requires the responder to have reached it first.
3. Otherwise it looks for a candidate at epoch `P` for which
   `RekeyConfirmation_(P, N, 0x00)` equals `Tag`, compared in constant time.
   If there is none the call fails with `ErrRekeyUnmatched`, which also
   matches `ErrRekeyState`. The handshake for this confirmation may not have
   arrived yet; see "Keeping an unmatched confirmation" below.
4. If a candidate matches and the responder is committed to another
   transition, that commitment is superseded and its staged material is
   destroyed. Neither local direction can have entered the committed
   transition at this point: once the receiving direction has entered it,
   the candidates are gone and rule 2 or rule 3 has already refused the
   confirmation.
5. The responder commits to the matching candidate: it becomes the pending
   transition, the responder records `N` and the expected confirmation,
   computes and stores the reply, erases the candidate's epoch root, and
   removes it from the candidates. The other handshake candidates stay; a
   later confirmation may name them. An in-band candidate stays only if its
   attempt number is greater than `N`.

Superseding is safe for the following reason. A confirmation for epoch `E+1`
is a function of `EpochRoot_(E+1)`, which needs `RekeySecret_E`. An initiator
that activated a transition has destroyed `RekeySecret_E` and moved to epoch
`E+1` (step 7), so every confirmation it can produce afterwards is for epoch
`E+2` and cannot match a candidate at `E+1`. An initiator has one staged
attempt at a time, so a valid confirmation at `E+1` with a higher attempt
number than the committed one proves that the initiator withdrew the
committed attempt without activating it. The attempt number is what stops a
delayed confirmation from an earlier, withdrawn attempt from doing the same:
its number is lower, so rule 2 discards it.

Neither endpoint aborts because of a value that does not match. This holds
for the initiator and for the responder, committed or not, and a mismatch
never revokes an authorization or a commitment already recorded. The
initiator drops a reply that `VerifyRekeyConfirmation` refuses with
`ErrRekeyConfirmation` (stale, foreign, reflected, or carrying another
attempt number) and keeps waiting.

### Keeping an unmatched confirmation

A confirmation can arrive before its
handshake, because the responder has to accept and open the handshake before
it can stage it. The responder cannot distinguish that case from a value that
will never match (one damaged before the call, or one whose handshake was
lost or whose candidate was evicted): verifying `Tag` needs the epoch root,
which needs the handshake. `ErrRekeyUnmatched` therefore covers both, and the
keeping rule is written so that a value that never matches costs a bounded
amount:

- The responder SHOULD keep a confirmation refused with `ErrRekeyUnmatched`
  and offer it again after each successful `AddRekeyCandidate`.
- It MUST NOT keep more than one. When a second value is refused with
  `ErrRekeyUnmatched`, it keeps the one with the higher attempt number and
  discards the other; when the numbers are equal it keeps the one it already
  holds. The initiator has one staged attempt at a time and has withdrawn
  every attempt below its latest, so a lower-numbered confirmation can no
  longer complete a rekey.
- It discards the kept value when it matches or when a call returns
  `ErrRekeyConfirmation` for it. Rule 2 guarantees the latter once the
  receiving epoch advances, so no value is kept across a completed
  transition.

A kept value that never matches thus costs 40 bytes and one failed call per
handshake until the next transition completes. It can occupy the slot in
place of a genuine early confirmation with a lower attempt number; the
initiator's resent confirmation, which matches directly once the handshake
is staged, or its next attempt then completes the rekey. Where confirmations
travel outside the record sequence, anyone who can reach the responder can
put such a value in the slot, with the highest attempt number if it likes, so
the slot is best effort against any party on the network and nothing may
depend on it. The kept value is not authenticated: one forged control frame
per rekey takes the slot from the initiator's early confirmation, and the
rekey then completes on the initiator's next resend, which the initiator
times from its last send of the confirmation, not from the staging of the
handshake: at most one `ResendInterval` later than it would have, if that
resend arrives, and one more for each resend lost.

Keeping is an optimization; resending is what the procedure relies on. If
the responder drops an unmatched value, or holds a never-matching one in its
place, the attempt completes when a resent confirmation arrives after the
handshake, which is why resending is a MUST in step 2. Keeping alone is not
enough: one value that never matches and carries a higher attempt number
occupies the slot until a transition completes. An application that neither
keeps early confirmations nor resends them loses every attempt in which the
confirmation arrives first: where the handshake path is consistently slower
than the path the confirmation takes, no rekey ever completes, and no call
reports an
error; the only symptom is the initiator's repeated timeouts. No other state
is affected, and the current epoch stays usable throughout.

### In-band rekey

An in-band rekey takes its `RekeyInput` from a fresh X25519 and ML-KEM-1024
exchange that the two endpoints carry in two messages, an *offer* and an
*answer*, each signed with its sender's identity key. It needs no bundle
and spends no one-time prekey. From `RekeyInput` on it is the rekey of this
section: the same combiner with `RekeySecret_E`, the same confirmation and
reply, and the same activation, grace, abort and erasure rules. A Channel
takes part in in-band rekeys if and only if it was given a signer for its
endpoint's identity key (`ChannelOptions.Signer`, "The signer" below). A
Channel without one rekeys by handshake only, and its three in-band calls
fail with an error wrapping `ake.ErrUsage`. Both endpoints of a pair have a
signer or neither.

Every epoch has an *admission key* and every Channel a *channel instance
identifier*:

```text
AdmitKey_E = HKDF-SHA384(
    EpochRoot_E, salt=0^48,
    info=AAD("ake-record-inband-admit-v1", SessionBinding, uint32be(E)),
    length=32)

CID = HKDF-SHA384(
    EpochRoot_0, salt=0^48,
    info=AAD("ake-record-channel-instance-v1", SessionBinding), length=32)
```

`AdmitKey_0` and `CID` are derived with the initial keys of section 10,
from the root the Channel is keyed with, which for a Link's channel is the
salted root of section 13. `AdmitKey_(E+1)` is derived with the chains of
epoch `E+1`, before `EpochRoot_(E+1)` is erased, and is held and erased
with `RekeySecret_(E+1)`: a responder's candidate holds it beside its
retained root, and when the first local direction enters epoch `E+1` (step
7), `AdmitKey_E` is erased and `AdmitKey_(E+1)` takes its place. An
admission key authenticates the two messages of an in-band rekey out of
its epoch and does nothing else: it protects no secret and is key material
for nothing. `CID` is public, stays the same for the whole life of the
Channel, and is never sent. It separates Channels that share a
`SessionBinding`, which is the same for every handshake of one pair in one
use: the Channels of later handshakes and, through the responder's salt,
those of two lives of a Link's responder that accept one handshake.

The two messages, for a Channel whose two directions are on epoch `E`:

```text
O = uint32be(E+1) || uint32be(N) || XPub_i(32) || EK_i(1568)    1608 bytes
A = uint32be(E+1) || uint32be(N) || XPub_r(32) || CT_r(1568)    1608 bytes

SigO = CompositeSignFor(IK_i.private, OfferLabel,
    AAD("ake-record-inband-offer-sig-v1", SessionBinding, CID, O))
SigA = CompositeSignFor(IK_r.private, AnswerLabel,
    AAD("ake-record-inband-answer-sig-v1", SessionBinding, CID, O, A))

OfferLabel  = "AKE-RECORD-INBAND-OFFER-V1-MLDSA87-Ed25519-SHA512"
AnswerLabel = "AKE-RECORD-INBAND-ANSWER-V1-MLDSA87-Ed25519-SHA512"

Offer  = O || SigO || AdmitTag_O                               6331 bytes
Answer = A || SigA || AdmitTag_A                               6331 bytes

AdmitTag_O = HMAC-SHA384(AdmitKey_E,
    "ake-record-inband-offer-v1"  || O || SigO)[0:32]
AdmitTag_A = HMAC-SHA384(AdmitKey_E,
    "ake-record-inband-answer-v1" || A || SigA)[0:32]
```

`N` is the initiator's attempt number, taken from the one count that
numbers its attempts of both kinds ("Rekey derivation"). `XPub_i` and
`XPub_r` are fresh X25519 public keys, `EK_i` a fresh ML-KEM-1024
encapsulation key and `CT_r` a ciphertext for it. `IK_i` and `IK_r` are the
identity keys of the channel initiator and the channel responder, as the
handshake the Channel was made from authenticated them. `O` and `A` are the
*cores* of the two messages; a signature is the 4691-byte composite
signature of section 3, so a core with its signature is 6299 bytes. Each
signature has a label of its own, which is also its ML-DSA context, and a
message label of its own; none of the four is used by the handshake, by
prekeys, by envelopes or by statements, and the statement keys of section
20 sign nothing here. The answer's signature covers the offer it answers,
which the initiator checks against the offer it sent. The two tags have
different labels, so an offer does not pass as an answer. Each message has
exactly one length. The admission tag covers the signature.

```text
ss_K = the ML-KEM-1024 shared secret of CT_r under EK_i
ss_X = X25519(x_i, XPub_r) = X25519(x_r, XPub_i)

T = SHA-384(AAD("ake-record-inband-transcript-v1", SessionBinding, CID,
        uint32be(E+1), uint32be(N), O, A))

RekeyInput = HKDF-SHA384(
    ikm = ss_K || ss_X, salt = T,
    info = "ake-record-inband-rekey-input-v1", length = 32)
```

`x_i` and `x_r` are the private scalars of `XPub_i` and `XPub_r`. `T` covers
the two cores and not the signatures, which are randomized, nor the tags.
`RekeyInput` is 32 bytes, as a handshake's is, so the combiner's inputs keep
one shape. The ML-KEM secret comes first, and the X25519 operations run
inside `crypto/fips140.WithoutEnforcement`, as the handshake's do (section
7), so the exchange runs under FIPS 140-only enforcement. The zero salt of
section 10 is that of derivations from a root: this is the one HKDF of the
record layer with another salt, the public `T`. The record layer computes
it as section 10 describes for the others, in arrays that it clears, and
repeats the pass with public zero inputs.

The exchange has three calls, and the rest is the procedure above:

1. The initiator's `OfferInbandRekey` takes the next attempt number, draws
   `x_i` and the ML-KEM key pair, has the signer sign `O`, and returns the
   offer. It is refused with `ErrRekeyState` wherever `StageRekey` is, and
   while an offer is outstanding: the initiator has one attempt at a time,
   of either kind. When the epoch counter stands at `2^31-1` or the attempt
   numbers are used up it fails with `ErrExhausted` before it draws
   anything. The initiator MUST send the offer again, the same bytes, at
   intervals, until an answer completes it or it withdraws the attempt
   with `AbortRekey`, which releases the offer's secrets. A successful
   `StageRekey` withdraws an outstanding offer in the same way.
2. The responder's `AnswerInbandRekey` checks the offer, encapsulates to
   `EK_i`, draws `x_r`, derives `RekeyInput` and from it the next epoch
   exactly as `AddRekeyCandidate` does, has the signer sign `A`, and
   returns the answer. It keeps the result as its *in-band candidate*, one
   candidate beside the handshake candidates of "Responder candidates" and
   under the same rules, with the attempt number `N` of the offer; while
   an answer is being made, what it has derived is held as one more, which
   everything that destroys the candidates destroys. An exact
   repeat of the offer that the in-band candidate answered gets the same
   answer, byte for byte, with no new work, which is how a lost answer is
   recovered.
3. The initiator's `CompleteInbandRekey` checks the answer, decapsulates
   `CT_r`, derives `RekeyInput`, and stages the next epoch exactly as
   `StageRekey` does, under the attempt number of its offer. It returns the
   initiator's confirmation, and the procedure goes on at step 2 of "Rekey
   procedure".

Order of checks. A receiver MUST make its checks in this order, each before
the work that follows it, and a check that fails changes nothing of the
Channel (a signature that fails counts toward the caller's limit):

1. the length of the message, 6331 bytes;
2. the local role and state: an offer is for a responder and an answer
   for an initiator (`ErrUsage` on the other role, as for a Channel without
   a signer); the responder's two directions are on one epoch
   (`ErrRekeyState` otherwise) and its epoch counter is not used up
   (`ErrExhausted`); the initiator has an offer outstanding
   (`ErrRekeyState`);
3. the admission tag under `AdmitKey_E`, compared in constant time
   (`ErrAuthentication`);
4. the epoch and the attempt number (`ErrRekeyConfirmation`): an offer
   names epoch `E+1` and an `N` that is not 0 and is greater than the
   attempt number of a transition the responder is committed to; an answer
   names the epoch and the attempt number of the outstanding offer;
5. for an offer, whether it is an exact repeat of the one the in-band
   candidate answered, which gets that answer; any other offer whose `N`
   is not greater than that candidate's is refused
   (`ErrRekeyConfirmation`), and one that passes while another answer is
   being made is refused for the moment (`ErrRekeyState`);
6. the limit on signatures that fail verification, which the caller keeps
   and which can refuse a message here, before its verification ("What the
   caller bounds" below, and section 12);
7. the signature, against the peer identity key that the Channel's
   founding handshake authenticated, in the role it had there, and never
   against a key the message carries (`ErrInbandSignature`, which also
   matches `ErrAuthentication`);
8. the X25519 public key, as section 7 checks one before any secret DH
   work: canonical, and not of small order; a message whose signature
   verifies and whose public key is refused here has cost a verification
   and no encapsulation, decapsulation or signature;
9. the ML-KEM and X25519 operations;
10. and only then the change of state: the responder's candidate and the
    signing of its answer, or the initiator's staged transition.

The initiator verifies the answer's signature over the offer it holds
before it decapsulates and before it releases the offer. A message that
fails a check is dropped, and the attempt it claimed to belong to stays as
it was: no refusal is a reason to abort, and a forged message does not use
up the genuine one. An ML-KEM encapsulation key that does not parse is
refused (`ake.ErrInvalidKey`). An ML-KEM ciphertext has one length and no
other check that can be made before decapsulation: one that is no
encapsulation under `EK_i` gives the initiator a staged transition that no
candidate of the responder matches, its confirmation is refused with
`ErrRekeyUnmatched`, and the initiator aborts the attempt on its timeout.

The attempt number orders both kinds of rekey alike. An in-band candidate
is named only by a confirmation that carries the attempt number of its
offer, which the initiator signed. What "Rekey derivation" says of a
retained epoch root is therefore narrower for it: the responder knows the
attempt number from the offer, it holds the root until it commits or
destroys the candidate all the same, and a party that read the candidate
can commit the responder to it at that one number and at no higher one.
Rules 1 to 5 of "Accepting a confirmation" apply to it as to a handshake
candidate: a confirmation that names it, with an attempt number greater
than the committed one, supersedes a commitment of either kind, and a
commitment keeps it only if its attempt number is greater than the
committed one (rule 5). An offer whose attempt number is not greater than
the committed one is stale, as check 4 says, and an offer with a greater
attempt number than the in-band candidate's replaces that candidate. The
responder holds one in-band candidate, and it keeps no record of attempt
numbers beyond that candidate and its commitment. After `AbortRekey` or
`DiscardRekeyCandidates` has destroyed the candidate, a repeat of the same
offer is therefore answered anew, at the cost of one more verification,
encapsulation and signature, which the limit of section 12 on new answers
bounds. After a commitment to that attempt or a later one, the offer is
stale (check 4). Once a local direction has entered the next epoch, check
2 refuses it, for the responder's state until both directions have
entered and for the used-up counter where that epoch is the last, and
otherwise its tag fails under the new admission key.

`AbortRekey` on an uncommitted responder destroys the in-band candidate
with the others. `DiscardRekeyCandidates` is for a responder that is
committed, where `AbortRekey` is refused: it destroys every candidate the
responder has not committed to, of both kinds, and keeps the commitment.
An unnamed in-band candidate is as sensitive as any other, and it makes
every offer at or below its attempt number stale; a responder SHOULD
destroy candidates that have gone unnamed for longer than its timeout,
committed or not. Discarding does not end a commitment: a responder
committed to an attempt that its initiator withdrew leaves it when the
confirmation of a later attempt supersedes it ("Abort rules").

The signer. A Channel signs through a seam that signs the two messages
above and nothing else (`ake.InbandSigner`). The signer is given the
binding, `CID` and the cores, builds the message under the labels above
itself, and so can produce an in-band offer or answer and no other
signature: it offers no operation that signs bytes a caller chose. An
`ake.Identity` is such a signer. It refuses a core or a `CID` of another
length, an answer core whose epoch and attempt number are not its offer
core's, and an all-zero binding or `CID`. A Channel is not made with a
signer whose public identity is not the local identity of the Session it
is made from (`ErrUsage`), and it verifies the peer's messages against the
peer identity of that Session. The signer is not part of the Channel's
keys: a copy of a Channel's secret state holds no signing key. A signer
may hold its key elsewhere and may block. The Channel therefore calls the
signer without its locks, and verifies the peer's signatures, draws the
initiator's keys, does the responder's encapsulation and X25519
operations and writes the public values of a core without them as well.
It holds its locks for these steps: the checks before the signature and
the reservation of the attempt or of the offer, with which the initiator
writes the epoch and the attempt number of its offer; the derivation of
the next epoch, which on the initiator includes the decapsulation; and
the installing of each result, the keys drawn as well as the signed
message, after checking its state again. So sealing and opening records
never wait for a signer. The signer is given the context its caller
passed, which bounds its wait only where that context ends: a Driver gives
one that does (section 12), and a caller of the Channel chooses its own. A
step that was withdrawn meanwhile installs nothing. An `OfferInbandRekey`
that fails once its attempt is reserved keeps the attempt number taken. A
responder makes one answer at a time: while one is being verified or
signed, another offer that passes checks 1 to 5 is refused with
`ErrRekeyState` and can be offered again. Of what a signer returns the
Channel checks the length, 4691 bytes, and nothing else: a signature that
is not valid is refused by the peer.

Erasure. The initiator holds `x_i` and the ML-KEM decapsulation key from
its offer until `CompleteInbandRekey` has used them, or until the offer is
withdrawn, and releases them as soon as the decapsulation and the X25519
operation are done, before `RekeyInput` is derived. The responder clears
`ss_K`, `ss_X` and `x_r` before its answer is signed. Each endpoint clears
`RekeyInput` when the next epoch is derived. Erased means what it means in
section 10; the standard library keeps copies of an X25519 scalar and of an
ML-KEM decapsulation key that the implementation cannot clear, and section
17 states that limit for these values.

What the caller bounds. An offer or an answer that passes checks 1 to 5,
is not a repeat with a cached answer and is not held back by the caller's
limit costs a signature verification. An offer that verifies and whose
public values are accepted costs an encapsulation and the responder's
X25519 operations. The signer is called where the next epoch was then
derived into the reservation: a failure of an X25519 operation after the
encapsulation, or a reservation that ended before that derivation, ends
the call before any signature is asked for. Once the epoch is derived the
signer is called, also where the reservation ends meanwhile, and the
answer it signs is then not kept; a signer whose context has ended
returns none. A party without `AdmitKey_E` cannot make a message that
passes the tag; it can repeat a genuine one. A party that holds the key,
which is channel state, can make one, and so an endpoint MUST bound how
many signatures it verifies that turn out not to be its peer's, and how
often it makes a new answer. The Driver does both (section 12).

An application that calls `AnswerInbandRekey` and `CompleteInbandRekey`
itself keeps the two limits itself. It can act only before or after a
whole call, so it applies both limits before each in-band call, makes
those calls one at a time on a Channel, so that the result of each is
counted before the next is admitted, and counts over a window of one
resend interval that slides with the time. While a limit is full it makes
no in-band call that the limit covers, an exact repeat of an answered
offer included, which is stricter than the Driver, whose check 5 answers
a repeat first; the order of checks is otherwise as above.

- *Verifications.* It counts the calls of either kind that return
  `ErrInbandSignature`, which neither a failed admission tag nor an error
  of the endpoint's own signer matches, and makes no in-band call while as
  many as its limit lie within the window.
- *Answers.* It makes no call of `AnswerInbandRekey` while one charged
  with an encapsulation lies within the window. It charges a call for
  three results: an answer that is not, byte for byte, the last answer the
  Channel returned, since a repeat is answered with the same bytes and an
  answer made anew holds a new encapsulation; an error that matches
  `ErrInbandEncapsulated`, which every error returned after the
  encapsulation matches and none returned before it, whatever an error of
  the signer wraps; and every abnormal exit from `AnswerInbandRekey`,
  whatever `recover` returns. A panic of the signer, or of a method of the
  error it returned, leaves that call after the encapsulation and returns
  nothing to tell it by; an exit before the encapsulation, as on a panic of
  the caller's context, looks the same.

The limits hold against every party: at most one encapsulation is counted per
window, and no more failed verifications than the limit. What a party can do
within them is a residual. A party without the admission key that makes its own
messages draws the tag's refusal, which counts toward neither limit. A party
that repeats genuine messages draws, for most of them, a refusal of the epoch,
the attempt number or the state, or the answer already made, which count toward
neither; but it draws an answer made anew for each genuine offer of the epoch
whose attempt number is above the candidate the responder holds: after an abort
or a discard that is every genuine offer above the commitment, and after an
answer that a local failure ended, the same offer once more. Each such answer
fills the window. A local failure ends an answer after the encapsulation and
before the responder installs it: a failure of the signer, or another failure
after the encapsulation, which in practice is a key that could not be drawn.
What that failure itself removes is the answer's reservation and nothing else:
the candidate the responder held before stays, unless something else ended it
meanwhile, a commitment to its attempt number or a higher one, either direction
entering the next epoch, or `Zero`; and the same offer draws another answer made
anew and fills another window, once for each such failure. Where an abort, a
discard, or a commitment to the answer's attempt number or a higher one ends the
answer, it ends the candidate held before with it. While the responder keeps the
candidates it made, each distinct genuine offer draws at most one answer made
anew that is kept, so the party can delay the answer to the newest genuine offer
by as many windows as it has distinct offers other than the newest, and by one
more for each answer that was not kept, each failure on the same offer counted.
That count holds only for as long as they are kept: its in-band candidate is all
the record the responder has of the offers it answered. Once an abort or a
discard, as the one its timeout makes, has destroyed that candidate, the same
offers each draw an answer made anew again, and each of these fills a window as
well. Two more repeats cost a verification each. An offer that the peer signed
and whose public value is refused costs one each time a repeat of it reaches the
verification, and matches neither error, so neither limit bounds it; it takes a
peer that misbehaves, or the peer's identity key or the use of its signer, to
make one. A Driver drops a repeat before its verification while another in-band
message is being signed or verified, and, where the repeat would need its
verification, while one of its limits is full; such a repeat costs nothing. An
exact repeat of the offer the in-band candidate answered needs none: it draws
that answer from the cache as section 12 says, a limit full or not. A message
that failed its verification fails it again, and is counted, each time it
reaches the verification, which the limit on failed verifications bounds.

### Between rekeys

Before another rekey begins, each endpoint MUST have authenticated at least one
current-epoch record sent by its peer, so both receive directions have completed
step 6. The rekey confirmation and its reply are not such records, even where
an application carries them in records: they belong to the old epoch. An
application that sends data in one direction only MUST therefore have the
silent endpoint seal one record of the new epoch after each rekey; the
Driver's epoch opener is that record. Each endpoint's calls check only its
own state. The initiator's `StageRekey` fails with `ErrRekeyState`, and
does not consume the fresh Session, after each rekey until the initiator
has authenticated a record of the new epoch; a responder that follows the
procedure seals one only after its own receiving direction has promoted,
so both have then completed step 6. The responder's `AddRekeyCandidate`
fails that way only between the promotion of its receiving direction and
its own `ActivateRekey` ("Responder candidates"). It can therefore take a
handshake for the next epoch before the initiator has authenticated a
record of the new one; the handshake is kept as a candidate, and no
confirmation names it until the initiator stages its next attempt. The
initiator's `StageRekey` also fails with `ErrRekeyState` while it has a
transition staged: the initiator ends an attempt by `ActivateRekey` or
`AbortRekey`, never by staging over it.

### Abort rules

The initiator MAY call `AbortRekey` at any time before its own
`ActivateRekey`, including on a local timeout and after a successful
`VerifyRekeyConfirmation`; nothing the responder sends can take that choice
away (step 5). The call destroys its staged state. The initiator sends
nothing about the abort and keeps nothing. Its attempt number is not reused:
the next `StageRekey` takes the next number, as the next in-band offer
does where that comes first. A responder that staged the withdrawn attempt
keeps a candidate nothing will name. A responder that committed to it
stays committed, with the old epoch working in both directions, until the
confirmation of the initiator's next attempt supersedes the commitment.
This also covers an initiator that vanishes after the responder committed
and returns later: no rebuild is needed.

The responder MAY call `AbortRekey` only while it is not committed, for
example on a timeout of its own; the call destroys all of its candidates and
fails with `ErrRekeyState` if it has none. It SHOULD do so when candidates
have gone unnamed for longer than its timeout, for the reason given under
"Responder candidates"; the procedure completes without it.
Once `AcceptRekeyConfirmation` has succeeded the call fails with
`ErrRekeyCommitted`, and the responder leaves the transition only by step 5
or by being superseded.

### Grace and liveness

After its `ActivateRekey`, an initiator that has opened `RekeyGrace`
authenticated old-epoch records without any record of epoch `E+1` receives
`ErrRekeyStalled` for further old-epoch records. The error also matches
`ErrEpoch`. It reports only that old-epoch records were refused because the
grace was used up. It is not a liveness signal: a responder that sends
nothing never causes it, and a responder that had more than `RekeyGrace`
old-epoch records in flight when the initiator activated causes it for a
while although it is following. On `ErrRekeyStalled` the initiator keeps
retransmitting its first record of epoch `E+1` (see the liveness check
below), since that record lets the responder follow; records refused this
way are lost and the responder resends them
under the new epoch if the application needs them. `ErrEpoch`, including
`ErrRekeyStalled`, is decided from the unauthenticated header of the refused
record and MUST NOT itself trigger `StageRekey` or `ActivateRekey`.

The liveness check is separate. The package has no clock and cannot detect
silence. An
application MUST run its own timer after the initiator's `ActivateRekey`.
The transition has completed for the initiator when its receiving epoch
equals its sending epoch (`ReceiveEpoch() == Epoch()`). Two records carry it
there, one in each direction, and each endpoint is responsible for its own:

- The responder follows on the first record of epoch `E+1` that it can open.
  The initiator SHOULD keep the bytes of the first record it seals on epoch
  `E+1` and retransmit them unchanged, at intervals, until its two epochs
  are equal. On a responder that has not yet followed, that record opens
  whatever else was lost. Sealing further records is not a substitute: if
  more than `MaxSkip` of the first records of the epoch are lost, every
  later one is refused as too far ahead and the responder never follows,
  however many are sent.
- The initiator follows on the first record of epoch `E+1` from the
  responder that it can open. The responder's own two epochs are equal from
  the moment it activates, so it has no such test, and nothing tells it
  that the initiator has followed. It SHOULD keep the bytes of the first
  record it seals on epoch `E+1`. Once the responder has followed, a
  retransmission of the initiator's first record is refused there with
  `ErrReplay`, or with `ErrTooOld` once the replay window has passed it.
  Either result for a record of the current epoch, while the responder
  still holds those bytes, may mean the initiator is still waiting: the
  refused header is not authenticated. The responder SHOULD answer it by
  retransmitting them unchanged, at most once per resend interval. It MAY stop
  keeping them after a period with no such result that is longer than the
  initiator's timeout. A responder that sends application records anyway
  needs this only if more than `MaxSkip` of its first records of the epoch
  can be lost.

A retransmitted record that arrives at an endpoint which has already
followed is refused in the same way and changes nothing. Both results are
decided from the unauthenticated header, so a network attacker can cause
them by replaying a recorded record; each then costs the responder one
retransmission, which the application bounds by rate.

If the initiator's two epochs still differ when its timeout ends, either the
responder never followed or none of its records of epoch `E+1` arrived, and
the Channel pair MUST be rebuilt from a fresh handshake. Apart from an
exhausted epoch or attempt counter, that is the only outcome of a rekey that
requires a rebuild. That is the procedure of this section. A Driver whose
Channel has an in-band signer adds a rule of its own: its third aborted
attempt in a row, of either kind, also requires a rebuild, and where a
Link owns that Driver the Link seeks a new channel beside the current one
at that point and the pair goes on (sections 12 and 13). A direction
stopped by a gap needs one only where the confirmations travel in records
or the application does not want to rekey across the gap, as described
under "Gaps" above.

### Rebuilding

A rebuild is a fresh handshake from which both endpoints make a
new Channel and discard the old one. The handshake for a rebuild and the
handshake for a rekey of the same logical channel are indistinguishable to
the record layer: they have the same roles and the same Session binding, and
the responder's old Channel accepts either as a rekey candidate. If the
initiator has rebuilt and the responder has not, the initiator's records
never open on the responder's old Channel. The application MUST therefore
say which of the two a handshake is for, in the first record of that
handshake, where the handshake authenticates it. On a handshake marked as a
rekey the responder adds a candidate. A restart of either endpoint always
needs a new Channel: a Channel exists only in memory, so an endpoint that
restarts has none, records sealed for it before the restart can never be
opened, and its peer is not told.

Saying what a handshake is for does not make it safe to act on. A responder
that destroyed its Channel on reading "new channel" would let a handshake
that was delayed, or recorded and sent again, destroy a working pair: a
handshake proves who made it, not when. And two endpoints that each started
a handshake, as both do after both restarted, each hold a Channel the other
may or may not keep, with nothing to tell them which. An implementation
MUST NOT destroy a working Channel because a handshake arrived. It builds
the new Channel beside the old one and retires the old one only on a record
that its peer could not have sealed without holding the new one. The
procedure of section 13 does this, decides between crossed handshakes,
and covers the endpoint that restarted and cannot start a handshake; an
application SHOULD use it and not a procedure of its own.

### What the application provides

A Channel defines the confirmation values and the order of the rekey steps
above, and transmits nothing itself: whoever uses it carries the handshake
and both confirmations, decides when to rekey, and runs every timer. An
application either does that itself, with a framing of its own that tells
the confirmations from its data, or uses the Driver of section 12, which
does it with the framing defined there, or the Link of section 13, which
owns the Drivers of one peer and also replaces a lost Channel pair. A
Channel never rekeys by itself, in-band or otherwise; a Driver whose
Channel has an in-band signer starts in-band rekeys on a schedule of its
own (section 12). The three levels do not interoperate: both endpoints use
the same one. The package keeps no durable replay state. After a process
restart, endpoints establish a fresh AKE Session and Channel.

## 12. Driver

The Driver is an optional layer over one Channel that carries out the procedure
of section 11 for its endpoint. It performs no I/O and reads no clock: the
application passes it each frame that arrives, the Sessions of rekey handshakes,
and the current time, and sends the frames it returns. The one exception is the
bound on a call to an in-band signer, whichever signer it is: the context the
signer is given ends at most `RekeyTimeout` of real time after the Driver makes
it, inside the step that has the message signed ("The signer and the time"
below). Both endpoints of a pair use it or neither does. A Driver starts on a
Channel that is at epoch 0 in both directions with no rekey under way: nothing
staged or committed, and no candidate held. Records sealed and opened at epoch 0
before that, and attempts aborted before it, do not matter, except that the
Driver's records of epoch 0 continue the Channel's sequence numbers. The
implementation refuses any other live Channel as the caller's mistake
(`ErrUsage`): a Driver could not finish a rekey the Channel began without it,
and it expects an epoch opener (below) in every epoch after 0.

Everything a Driver emits and accepts is a frame, which starts with a kind
byte:

```text
Frame = Kind(1) || Body

Kind 0x00  record         Body = one Channel record (section 10, "Records")
Kind 0x01  control frame  Body = Direction(1) || RekeyConfirmation(40)
                          Direction 0x00 = confirmation, from the initiator
                          Direction 0x01 = reply, from the responder
Kind 0x04  in-band offer  Body = Offer(6331)   (section 11, "In-band rekey")
Kind 0x05  in-band answer Body = Answer(6331)
```

Kinds 0x02 and 0x03 belong to the Link (section 13), which puts a channel
tag before the kind; a Driver that no Link owns treats them as unknown.
Kinds 0x04 and 0x05 are those of a Driver whose Channel has an in-band
signer ("In-band rekeys" below); any other Driver treats them as unknown.
An in-band frame is 6332 bytes and, like a control frame, is not sealed
and uses no sequence number. Kinds 0x06 to 0xFF are reserved. A control
frame is 42 bytes and is not sealed: it carries the confirmation or the
reply outside the record sequence, as "How the confirmations travel"
allows. It uses no sequence number, and `MaxSkip`, the replay window and
`StrictOrder` do not apply to it. A frame is not a Channel record, and a
Channel record is not a frame: a Driver and an application using a Channel
directly do not interoperate.

Every record a Driver seals has this plaintext and associated data, where
`ChannelAAD` is a value both endpoints configure, possibly empty:

```text
Plaintext = Type(1) || Payload
AAD       = AAD("ake-record-driver-v1", ChannelAAD)

Type 0x00  application data   Payload = the application's plaintext
Type 0x03  epoch opener       Payload = uint64be(Count)
```

`Count` is the number of application records (type 0x00) the sender has
sealed on this Channel pair before the epoch the record opens, over the whole
life of the pair and not only in the epoch it leaves. `AAD` is the
`CallerAAD` of section 10 ("Records") for every record of the Driver, the
whole of it and the same for each: a Driver seals and opens on its Channel
with this value and gives the application no associated data of its own
for a record. `ChannelAAD` is at most 2^32 - 29 bytes, so that `AAD`, 28
bytes longer, is a `CallerAAD` section 10 accepts; on a platform whose
lengths are signed 32-bit integers the bound is 2^31 - 72 bytes. A Driver
is not made with a longer `ChannelAAD`, which the implementation refuses as
the caller's mistake (`ErrUsage`), so every Driver it makes can seal its
records.

Types 0x04 to 0x07 belong to the Link, and a Driver that no Link owns treats
them as unknown. Types 0x01, 0x02 and 0x08 to 0xFF are reserved. A record
that authenticates but has no type byte or an unknown type is not a Driver
record: its content is ignored and the receiver reports it
(`ErrDriverRecord`), which is distinct
from the malformed encoding of a record that never authenticated. It is still
a record of its epoch. It takes its place in the replay window, and if it is
the first record to open on the next epoch the responder follows on it as on
any other. An epoch opener whose payload is not 8 bytes is accepted as a
record and its payload is ignored: it is not read as the opener of its
epoch, and the first one of that epoch whose payload is 8 bytes still is.

A receiver can tell a frame the peer sealed from one that anyone could have
sent. The Go package reports it as `Opened`: a record frame that
authenticated, whatever its type and whether or not its content was then
used. A control frame is never one, since it is not sealed, and neither is a
record that did not open, which includes every repeat of a record already
taken. That a record opened shows that the peer sealed it on this Channel
pair and not when: a record held back on the path opens for as long as the
replay window admits its position.

A frame that is empty or of an unknown kind, a control frame that is not 42
bytes or has another direction byte, a confirmation received by the
initiator and a reply received by the responder are malformed
(`ErrMalformed`) and change nothing. So is nothing else about a control
frame: one that is well formed is passed to `AcceptRekeyConfirmation` or
`VerifyRekeyConfirmation`, and a value that can never apply is reported with
that call's error (`ErrRekeyConfirmation`). A reply that arrives when the
initiator awaits none is ignored: it changes nothing and nothing is
reported for it.

The Driver reports a frame it does not accept as part of the result of
receiving it, together with whatever that frame caused, and not as a failure
of the call. A record that does not open can still draw a retransmission, as
described below, so an application acts on the rest of the result either
way. A call fails only when the Driver cannot be used: it was destroyed, or
it has reported that the pair must be rebuilt.

The Driver's behavior is the procedure of section 11 with every SHOULD
taken:

- The initiator sends its confirmation as a control frame when the rekey
  starts and retransmits the same frame every resend interval, until the
  reply verifies. Here and wherever a Driver or a Link (section 13) sends
  something again every resend interval, the interval is counted from the
  moment it last sent that thing, and is judged when the application runs
  the timers and at no other moment: timers that run one resend interval
  after that moment, or any time later, send it once, and the next
  interval is counted from those timers. If the reply has not verified
  after the rekey timeout, the initiator aborts the attempt and reports
  that (`DriverRekeyAborted`, which a Link passes on as
  `LinkRekeyAborted`).
- The responder answers a confirmation that `AcceptRekeyConfirmation`
  accepts with the reply as a control frame, always the same one for the
  same confirmation. A repeat of the confirmation it last answered draws
  the reply again at most once per resend interval, counted from when it
  last sent the reply, because anyone who saw that confirmation can repeat
  it. It keeps one confirmation refused with `ErrRekeyUnmatched`, by the
  rule under "Keeping an unmatched confirmation", and offers it again after
  each handshake.
- The initiator activates when the reply verifies, and the responder when the
  first record of the next epoch opens on it, each in the step that takes that
  frame. On activating, each endpoint seals an epoch opener as the first record
  of the new epoch and keeps its bytes. The initiator retransmits them every
  resend interval until its receiving epoch equals its sending epoch, and
  reports that a rebuild is required if that has not happened one rekey timeout
  after it activated. The responder retransmits its own, at most once per resend
  interval, when a record is refused with `ErrReplay` or `ErrTooOld` while it
  keeps them, and stops keeping them one rekey timeout after it activated, or
  earlier where it activates a later epoch, whose opener then takes their place.
  Such a refusal is decided on a header that is not authenticated, so it never
  extends that time. The initiator has given up by then, having activated
  earlier, provided both endpoints use the same rekey timeout, which they
  SHOULD. A Driver does not check it. A Link does: the timeout is part of the
  options its two endpoints are required to share, and a handshake between two
  that differ is refused (section 13).
- The responder calls `AbortRekey` when it holds candidates, is not committed,
  and one rekey timeout has passed since the last handshake it was given. It
  reports nothing for that. That is a Driver without an in-band signer. With
  one, each handshake it is given sets the time to one rekey timeout after it,
  whatever time stood; an in-band answer that it makes anew moves the time to
  one rekey timeout after that answer, and a step whose rekey timeout the timers
  find passed moves it to that timeout ("The signer and the time" below), each
  where that is later, and an answer sent again from the cache moves nothing.
  The time runs while the responder is committed as well, and the call is then
  `DiscardRekeyCandidates`, which keeps the commitment ("In-band rekeys" below).
  While an in-band answer is being made and the timers have not found its step's
  rekey timeout passed, the call waits.
- Each endpoint counts the application records it has opened. When its
  receiving direction enters a new epoch, the count of the epochs before it
  is closed: no record of them opens afterwards. When the opener of that
  epoch opens, the endpoint reports as lost the records the peer sealed and
  it did not open, since the last opener it read:
  `(Count - Count') - (Opened - Opened')`, where the primed values are those
  at that last opener and zero before the first. If the first difference
  is lower than the second, the peer stating fewer records sealed since
  that opener than the endpoint opened, or `Count` is lower than `Count'`,
  it reports an anomaly and no number. Epoch 0 has no opener, and no loss
  is reported as unknown for it. Only the first opener of an epoch whose
  payload is 8 bytes is read. If the opener has not opened one rekey
  timeout after the endpoint entered the epoch, it reports once that the
  loss is unknown. The number follows later: the opener reports it if it
  still opens, and otherwise, because both counts are cumulative, the
  opener of the next epoch reports what this one would have. The count is
  sealed under the new epoch's keys, so only the peer can state it; a party
  on the path can delay a report by suppressing an opener and cannot alter
  one.
- Each direction permits at most `2^64-1` application seals and deliveries
  over one Driver's lifetime. A further application seal MUST fail before
  reserving a sequence number. A further authenticated application record
  occupies its replay position and may promote the receiving epoch, but
  MUST deliver no plaintext and MUST leave the count unchanged. The Go
  Driver reports the latter with `Opened` true and `Dropped` matching
  `ErrExhausted`. Rekey preserves these totals. More application data in
  the exhausted direction requires a fresh Driver pair from a new handshake.

Three things follow from the procedure that an application using the Driver
needs to know:

- A record of the old epoch that arrives after the receiver has followed is
  refused with `ErrEpoch` and can never open, so retransmitting it is
  useless. The sender is not told. An application that needs the message
  delivered seals its plaintext again on the new epoch.
- With `StrictOrder`, record frames MUST be transmitted and delivered in the
  order they were sealed, counting those the Driver returns from its other
  calls with those the application asked for. An epoch opener overtaken on
  the wire by a data record sealed just after it stops the direction until
  that record is sent again or the next rekey. Control frames are not
  records, and their order does not matter.
- A responder committed to an attempt whose initiator then goes silent stays
  committed, with no timer, until it follows or the initiator's next attempt
  supersedes the commitment ("Abort rules"). The same holds for an attempt the
  initiator has aborted by the time its handshake arrives: the responder commits
  to it on the confirmation it kept, and stays committed until the initiator's
  next attempt supersedes it. The current epoch keeps working in both directions
  meanwhile, and nothing needs to be rebuilt. It is the commitment that has no
  timer. With an in-band signer the time of the candidates (above) runs on
  beside it, by itself, and destroys the candidates that no confirmation has
  named, with `DiscardRekeyCandidates`; it does not end the commitment.

In-band rekeys. A Driver whose Channel has an in-band signer runs the
in-band rekey of section 11 by itself, with the Channel's three in-band
calls, and no other Driver does: a signer is what turns them on, and
nothing turns them off. Both endpoints of a pair MUST have a signer or
neither. A Driver does not check that. One without a signer drops its
peer's offers as frames of an unknown kind, so the peer's attempts abort,
and the bound on aborts below ends the pair. A Link does check it (section
13). `r` is the resend interval and `T` the rekey timeout.

- *Schedule.* Only the channel initiator starts an in-band rekey; the responder
  answers. The initiator counts the application records (type 0x00) it has
  sealed and opened since the last rekey of either kind that it completed, up to
  `RekeyAfterRecords`, and no other record or frame. It keeps the time of a
  *check*: one `RekeyInterval` after that rekey completed or, before the first,
  after the first step that gave the Driver the time, and later where an idle
  run of the timers has moved it, as below. An in-band rekey is *due* when the
  count has reached `RekeyAfterRecords`, or when it is not zero and the time of
  the check has come. A `RekeyInterval` of 0 means 2 minutes and a
  `RekeyAfterRecords` of 0 means 2^20; a Driver is not made with a negative
  `RekeyInterval` (`ErrUsage`), and no value turns the schedule off. The
  initiator starts a rekey that is due when it is idle, with no attempt in
  progress, at the first of two moments: when the timers run, or when an
  application record opens, in which case the result that delivers the record
  holds the offer, or, where that attempt ends in the same step, as when its
  offer's keys cannot be drawn or its signer fails, the end of that attempt.
  Where a `StartRekey`, or a run of the timers that finds the attempt's deadline
  passed, ends the attempt while that result waits for the signer, the result
  holds neither the offer nor that end, and still delivers the record; that run
  of the timers reports the end of the attempt in its own result, and a
  `StartRekey` reports none (below). A result that already reports the end of a
  rekey when the record has opened starts none, so that it reports that end and
  no other: a rekey that came due while that result was made, as a record sealed
  at that moment can make one, starts when the timers next run, which is due at
  once, or when an application record opens before that. Sealing a record never
  starts one, and a record sealed can make one due, at once or, after an aborted
  in-band attempt, one `RekeyInterval` after that abort: an application reads
  the time of the next run of the timers after sealing as after any other step,
  or leaves it to the check the schedule already has. Records sealed meanwhile
  go out under the current keys; nothing waits for the rekey. Timers that run
  when the time of the check has come and the count is zero put the check one
  `RekeyInterval` after that run and send nothing, so an idle pair costs one run
  of the timers per interval and no frame, and the first records after an idle
  spell are followed by a rekey at the moved check. The initiator of such a
  Driver has a timer from the start: before it has been given the time, its
  first check is due at once. When a rekey is due and no epoch or attempt number
  is left for it, the schedule stops and nothing is reported: the Driver starts
  no further in-band rekey, and only a new Channel pair rekeys again.
- *An attempt.* The initiator sends its offer as a frame of kind 0x04 and
  retransmits the same frame every `r` until an answer verifies. It then sends
  its confirmation and goes on as for a rekey from a handshake. One deadline
  covers the whole attempt up to the reply: if the reply has not verified `T`
  after the attempt started, the initiator aborts it and reports that
  (`DriverInbandRekeyAborted`, which is not the event of a rekey from a
  handshake, and asks nothing of the application). The deadline is judged when
  the timers run and at no other moment: an answer or a reply that arrives after
  it, before the timers have next run, is taken, here as for a rekey from a
  handshake. An attempt whose offer's keys cannot be drawn (a key-draw abort),
  or whose signer fails or does not return in time, is aborted in the same way,
  and its attempt number stays used. After an in-band abort the next in-band
  rekey is due no sooner than one whole `RekeyInterval` later, so that a party
  that drops frames does not keep an attempt in flight without end. An aborted
  rekey from a handshake puts no such wait on the schedule. A rekey of either
  kind that completes starts the schedule again from that moment, and ends that
  wait; an in-band one is reported as `DriverInbandRekeyCompleted`.
- *A rekey from a handshake.* Starting one (`StartRekey`) withdraws an
  in-band attempt that has not activated and takes its place. The
  withdrawn attempt is not reported and is not counted as aborted. After an
  in-band attempt has activated, a rekey from a handshake is refused
  (`ErrRekeyState`), as it is while any rekey has not completed in both
  directions.
- *The responder.* It answers an offer that passes the checks of section 11 with
  a frame of kind 0x05. A repeat of the offer it answered draws the same answer
  again at most once per `r`, counted from when it last sent that answer,
  because anyone who saw the offer can repeat it. When the time of the
  candidates has come (above: it moves on a handshake, an in-band answer made
  anew, or a step that expires, and not on an answer sent again from the cache),
  it destroys the candidates that no confirmation has named, with
  `DiscardRekeyCandidates`, also while it is committed; the commitment stays. It
  reports nothing for that. The rekey it completes is of the kind of the
  candidate that its commitment installed, as `AcceptRekeyConfirmation` matched
  it: an in-band rekey only where the confirmation named its in-band candidate,
  and a rekey from a handshake where it named a handshake candidate, whatever
  attempt number it carries, since a handshake candidate's epoch root gives a
  confirmation for every attempt number. The epoch and attempt number of the
  confirmation do not decide the kind, and neither does the order in which the
  responder took its answer and the confirmation.
- *Limits.* A Driver takes an in-band frame in this order. First its
  length and direction: a frame of another length than 6332 bytes, an
  offer received by the initiator and an answer received by the responder
  are malformed (`ErrMalformed`). Then whether another in-band message is
  being signed or verified, of which a Driver has one at a time: the
  responder drops an offer that arrives meanwhile (`ErrRekeyState`), and
  the initiator ignores, with nothing reported, an answer that arrives
  when it awaits none, which includes the time in which its own offer is
  being signed. Then checks 1 to 5 of section 11; an answer that passes
  the first four while another answer is being verified is dropped
  (`ErrRekeyState`). Then the two limits. Each endpoint verifies at most 4
  signatures within any `r` that turn out not to be its peer's, and the
  responder makes a new answer, with its encapsulation, at most once per
  `r`, counting every answer that got as far as the encapsulation whatever
  became of it. A frame beyond either limit is dropped without
  verification. Each such frame is reported as part of the result of
  receiving it, like any frame that is not accepted.
- *Aborts in a row.* With a signer, the initiator counts the attempts of
  either kind that it aborted since it last completed a rekey. At the
  third, the Driver reports that a rebuild is required
  (`DriverRebuildRequired`), in place of the report of that abort, and
  cannot be used further: rekeys that keep failing are taken as a sign
  that the two ends do not hold the same keys. An in-band rekey after
  whose activation the initiator has opened no record of the new epoch for
  `T`, because the responder did not follow or none of its records
  arrived, ends in the same report, as a rekey from a handshake does. A
  Driver that a Link owns stays usable at the third abort and counts again
  from zero, and the Link acts on it (section 13). A Driver without a
  signer does not count aborts.
- *The signer and the time.* The signer is called without the Driver holding
  anything that sealing or the receiving of a record waits for. The context it
  is given ends when the Driver is destroyed, when the timers first find the
  rekey timeout of its step passed, and at most `T` of real time after the
  Driver made that context, whichever comes first. The Driver makes it inside
  the call, when it begins the step that has the message signed, so the time the
  call waited before that step is not part of the `T`, and the bound holds for
  every signer, an identity held in the process included. It is the one place a
  Driver reads a clock: an application whose timers run on the thread the signer
  holds up has no other way to end it. A signer that does not return when its
  context ends is not stopped, and the call that waits for it lasts as long as
  it does. The deadlines of a step are counted from the time its call was given,
  so a slow signer uses up part of them. While a step whose attempt has ended
  has not returned from its signer, no second step starts. On the initiator each
  due time that passes meanwhile counts as an aborted attempt, one for each run
  of the timers that finds one or more passed, so that a signer that never
  returns ends in the report above. On the responder the timers that find the
  step's deadline passed destroy what the step had reserved, and the unnamed
  candidates with it, unless a handshake candidate's deadline is later, which is
  then the moment. An answer that is finished after its step's deadline is not
  sent, and a repeat of its offer draws nothing while its candidate lasts. The
  call that has an offer signed for an application record it has just opened
  returns that record when the signer has returned, and not before. Where the
  signer panics, the record has taken its place in the replay window and its
  plaintext is not returned.

The limit on failed verifications counts the signatures that fail. It bounds the
work that frames with such signatures can cost once they pass the admission tag,
and it is a limit on the genuine frames too. A frame whose signature is the
peer's and whose public value is then refused costs a verification and counts
toward neither limit: it takes a peer that misbehaves, or the peer's identity
key or the use of its signer, to make one (section 11, "What the caller
bounds"). A party that holds the current epoch's admission key, which is channel
state, and that can add frames to the path can keep the limit used up with
forged signatures, 4 frames per `r`, so that the genuine offers or answers are
dropped and the attempts abort. The Channel pair goes on under its current keys
until the third abort. A pair of Drivers used by themselves then has to be
rebuilt; a Link seeks a new channel beside the one in use, which goes on working
(section 13). Such a party delays a rekey and cannot complete one, since it
holds no identity key (section 17). Every limit of this part is counted on the
times the application passes, so a clock that steps backwards lengthens them.

The Driver does not retransmit application data and does not perform
handshakes. It also does not decide what a handshake is for. The rule under
"Rebuilding" is met by the first record of the handshake itself, sealed
under the handshake's session key before any record-layer use of it:

```text
Plaintext = Purpose(1)       0x01 new channel, 0x02 rekey
CallerAAD = "ake-record-handshake-purpose-v1"
```

The responder opens it as the handshake's key-confirming first record
(section 9). A record that opens there but is not exactly one known purpose
byte is malformed, and the session it confirmed is destroyed. A Link uses a
longer record under a label of its own, given in section 13; neither opens
as the other.

## 13. Link

A Link is an optional layer that keeps one Channel pair between two
identities and replaces it when it is lost: after a restart of either
endpoint, when a rekey leaves the pair unusable, or when a direction stops.
An endpoint runs one Link for each peer identity key. A Link owns one Driver
for each channel it holds and carries out the procedure of this section
between them. This section is the only normative statement of that
procedure. It performs no I/O and reads no clock. Both endpoints of a
pair use a Link or neither does. A Link with an in-band signer has the one
exception of its Drivers (section 12): the bound of real time on a call to
the signer.

A Link is bound to two identity keys, its endpoint's and its peer's. It MUST
refuse every Session whose authenticated identities are not exactly these
two, in that order, and it MUST do so before it takes anything from the
Session: for a handshake it receives, before it opens the first record. A
handshake with another party belongs to another Link or to none. A peer
that returns with a different identity key is a different peer. The two
keys differ, and neither is the all-zero value, which is what an unset key
holds and which no Session authenticates: an implementation refuses to
create a Link otherwise, because such a Link would request handshakes
without end and refuse the Session of each. Those two refusals, of an
all-zero key and of two equal keys, are all that can be checked of the
keys when a Link without an in-band signer is created. A Link configured
with any other key that is not its endpoint's or not its peer's is
created, and does what that sentence says: it requests handshakes without
end, refuses the Session of each and of every handshake it receives, and
never holds a channel. One more case can be checked for a Link with an
in-band signer: it is not created where its own key is not the signer's
public identity.

The application gives a Link two paths to the peer: a *record path* for the
frames defined here, and a *handshake path* for each `InitialMessage` with
its first record. Neither has to be reliable: a Link sends again everything
it waits for. Neither has to keep order, within the limit every Channel has
on the record path: a record that arrives more than the replay window
behind, or more than `MaxSkip` ahead, is refused ("Records", "Gaps"), and
for application data that is a loss. Both paths MUST let the application
tell which peer a frame or a handshake came from, because that, and never
the channel tag, selects the Link. This document does not define how an
`InitialMessage` and its first record's nonce and ciphertext are encoded
together on the handshake path, nor how a hint is encoded; the two
endpoints MUST agree on that separately. The application performs the
handshakes when the Link asks, and it passes the Link the time.

A Link checks the two identity keys of a Session and nothing else of its
binding. The application chooses the `AppInfo`, the party identifiers and
the `Context` of the handshakes it gives a Link, as for any handshake, and
MUST accept only those it expects (section 8). A rekey handshake has the
binding of the channel it is for: section 11 derives the next epoch from
that binding and refuses a Session with another ("Rekey derivation",
"Responder candidates"). Nothing ties a new-channel handshake to the
binding of the channel it replaces. An application that wants
separate channels toward one peer for separate purposes runs one Link for
each and routes handshakes to them by `AppInfo` itself.

Terms used in this section. `r` is the Driver's resend interval and `T`
its rekey timeout. L and H are the endpoints with the lower and the higher
complete hybrid identity, the two 2656-byte public values compared as byte
strings.
A *channel attempt* is a new-channel handshake that an endpoint started; a
*channel candidate* is one that it received and answered. To *adopt* a
channel is to make it the endpoint's current one. An endpoint is *seeking*
while it wants a new channel. A record *opens on* a channel when the frame's
tag names that channel, its kind is 0x00, or 0x02 for the answer, and `Open`
accepts the record; a control frame never counts. In this section, to
*retransmit* is to send the same bytes again and to *resend* is to seal
anew: an echo that is resent carries the nonce of the first one, in a
record with a sequence number of its own, and no nonce is drawn for a
resend. Elsewhere in this document "resend" has its ordinary sense and says
which is meant. A *confirmation* is the check an endpoint runs on
a channel it has just adopted, and a *probe* the same check on a channel it
has held for a while; neither is a rekey confirmation.

Options. Both endpoints MUST configure the same `r`, `T`, `MaxSkip`, replay
window and Driver associated data (`ChannelAAD`). `r > 0`,
`16 r <= T <= 32 r`,
`ceil(T / r) <= floor(MaxSkip / 2)` and
`ceil(T / (2 r)) <= floor(MaxSkip / 4)` MUST hold, that is, `T / r` and
`T / (2 r)` each with a part of a resend interval counted as one more,
and `MaxSkip / 2` and `MaxSkip / 4` rounded down (the second implies the
first, so an implementation checks the second); wherever this section
divides a duration, as in `T / 2` and `T / 4`, the result is a whole number
of nanoseconds, rounded down. The replay window,
`MaxSkip` and the rekey grace MUST be values a Channel accepts (a replay
window and a rekey grace of at most 4096, and `MaxSkip` no larger than the
replay window), `StrictOrder` MUST NOT be set, and the two identity keys
MUST differ; an implementation refuses to construct a Link otherwise, so
that no Link exists that would spend a one-time prekey on every handshake
and never hold a channel. The Go implementation also refuses, as a limit
of its own, a `T` longer than a sixteenth of the longest `time.Duration`,
so that the longest delay it computes, `16 T`, twice the ceiling of the
request step, does not overflow. A new channel takes four one-way trips, which
MUST fit in `T` with margin: `r` is chosen above the round-trip time of the
path. A confirmation and a probe last `T / 2` and resend once
per `r`, so `T / r` is twice the number of tries each gets; below 16, loss
alone makes them fail on working channels too often, and each such failure
replaces a channel. An echo is a record and uses up a sequence number, and
the peer accepts a record at most `MaxSkip` past the next one it expects
(section 10, "Records"). The
bound on `ceil(T / r)` keeps the echoes of one attempt, which are resent for
at most `T`, within half of `MaxSkip`. The bound on `ceil(T / (2 r))`
keeps the echoes of one confirmation or probe, which are resent for
`T / 2`, within the quarter of `MaxSkip` that rule 12 allows resends, so
that no single test runs out of them.

```text
OptionsDigest = SHA-384("ake-record-link-options-v1" ||
                        uint64be(r) || uint64be(T) ||
                        uint64be(MaxSkip) || uint64be(ReplayWindow) ||
                        uint64be(len(ChannelAAD)) || ChannelAAD)
```

The durations are in nanoseconds, and `MaxSkip` and the replay window are
the values in effect after defaults: a replay window of 0 means 64, and a
`MaxSkip` of 0 means the smaller of the replay window and 64. The rekey
grace is local and is not part of the digest. An endpoint with an in-band
signer ("In-band rekeys, the identity check and the key age limit" below)
hashes one more byte, 0x01, after `ChannelAAD`, and one without a signer
hashes nothing there; the length before `ChannelAAD` keeps that byte apart
from it. Both endpoints MUST have a signer or neither, and since their
digests differ otherwise, a handshake between two that differ is refused
like any other difference of options. The schedule of rekeys and checks,
`RekeyInterval`, `RekeyAfterRecords`, `IdentityInterval` and `MaxKeyAge`,
is each endpoint's own and is not part of the digest.

Derivations. A Link takes three values from the Session of each new-channel
handshake, under the three labels reserved in section 9, in one step that
closes the Session:

```text
ChannelTag  = Export("ake-record-channel-tag-v1")[0:8]
RefusalKey  = Export("ake-record-link-refusal-v1")
LinkRoot    = Export("ake-record-link-root-v1")

EpochRoot_0 = HKDF-SHA384(
    LinkRoot, salt=0^48, info=AAD("ake-record-link-salted-root-v1", Salt), length=32)
RefusalMAC  = HMAC-SHA384(
    RefusalKey, "ake-record-link-refusal-options-v1")[0:16]
```

`Salt` is 16 bytes that the responder draws for each new-channel handshake
it answers. The chains and the rekey secret follow from `EpochRoot_0` as
under "Initial keys"; the plain record root `"ake-record-root-v1"` is not
used for a Link's initial keys. A rekey handshake (rule 14) is given to the
Driver of the channel it names, and its Session yields `RekeyInput` under
`"ake-record-rekey-input-v1"` as in section 11. The salt MUST come from the
system's random generator. Two lives of a responder that accept one
handshake then draw the same salt with probability 2^-128, and some two of
`n` such lives with probability at most `n(n-1)/2` times that. Here `n`
counts every independent honest salt draw in the experiment horizon,
including draws for candidates later discarded or interrupted. The salt
need be neither secret nor unpredictable. A reader the application supplies
is not a source for it. The implementation reads the generator through the
reader its package took when it was initialised (section 17): a reader
assigned in the generator's place before that is followed and one assigned
later is not, and a system generator that was replaced or weakened for the
whole process is outside what section 17 claims. Its purpose is that a
responder whose one-time-prekey store was rolled back, and which therefore
accepts a recorded handshake a second time, derives other keys in its
second life, except where the two lives draw the same salt or, with
negligible probability, different salts derive the same keys. For different
salts, section 17 gives a selected-target bound for a post-salt epoch-zero
Channel record presented to the receiving life after it is bound to the
second salt. It excludes the replayed pre-salt Session purpose record and the
answer frame that carries the salt; it is not a statement that every byte
recorded in the first life is refused in the second. The 16-byte salt is
length-framed inside the expansion info. Extract uses
48 zero bytes as its salt and the 32-byte LinkRoot as input keying material.

The channel tag names a channel on the record path. It is derived from the
session secret, so by its value it does not link the record stream to the
handshake or to the identities. Nothing else about it hides that link. The
tag is the same for the whole life of the channel, across rekeys; the answer
and refusal frames carry it straight after a handshake whose identifiers and
initiator identity key are in clear (section 8); and each rekey handshake
shows them again. An observer of both paths links a record stream to the
two identities by timing and by those frames. It is unique only among the
channels of one Link: tags of
different peers can be equal, and an implementation MUST NOT use a tag to
choose the Link a frame belongs to. A handshake whose tag is all zero, or
equal to that of a channel, attempt or candidate the Link holds, MUST be
refused. An initiator refuses to start an attempt from it and keeps its
Session; a responder that has accepted it makes no candidate and remembers
its digest, and the initiator's attempt ends at its deadline (rule 3). With
8-byte tags and at most ten held at once, a handshake's tag is all zero or
equal to a held one with probability at most 11 times 2^-64 for ideal
outputs. That bound is per handshake: of the `n` distinct handshakes a Link
checks in its lifetime, any is refused this way with probability at most
`n` times 11 times 2^-64. For the real derivation the advantage against the
premises of section 17 is added. A Link with an in-band signer also holds
the tags of the channels it keeps for receiving, at most 8, so for it the
figures are eighteen held, 19 times 2^-64 for one handshake and `n` times
19 times 2^-64 for the `n` of a lifetime. Such a handshake is refused as
above (`ErrTagInUse`), which costs that handshake and nothing more: a
collision costs availability, not authentication, since no peer-origin
conclusion rests on the tag.

Every record a Link's Driver seals has the associated data

```text
AAD("ake-record-driver-v1",
    AAD("ake-record-link-options-v1", ChannelAAD, OptionsDigest))
```

so two endpoints whose options differ share no record even if a channel
came about between them. The inner value is the Driver's `ChannelAAD`
(section 12), 86 bytes longer than the Link's, so a Link's `ChannelAAD` is
at most 2^32 - 115 bytes, and 2^31 - 158 on a platform whose lengths are
signed 32-bit integers. A Link is not made with a longer one, which the
implementation refuses as the caller's mistake (`ErrUsage`): no channel of
such a Link could be built, and it would spend a one-time prekey on every
handshake.

Frames. Every frame on the record path is

```text
Frame = ChannelTag(8) || Kind(1) || Body

Kind 0x00  record   Body = one Channel record, typed as for a Driver
Kind 0x01  control  Body = Direction(1) || RekeyConfirmation(40)
Kind 0x02  answer   Body = Salt(16) || one Channel record
Kind 0x03  refusal  Body = RefusalMAC(16)
Kind 0x04  in-band offer   Body = Offer(6331), as for a Driver
Kind 0x05  in-band answer  Body = Answer(6331), as for a Driver
```

Kinds 0x04 and 0x05 are those of a Link with an in-band signer, whose
frame of either kind is 6340 bytes; a Link without one treats them as
unknown. They are passed, without the tag, to the Driver of the current
channel when the tag names it, and are dropped as malformed, with nothing
checked, under the tag of an attempt or of a candidate: only the channel
in use rekeys. Kinds 0x06 to 0xFF are reserved. A frame shorter than 9
bytes is malformed.
A frame whose tag names nothing the endpoint holds is dropped and changes
nothing, apart from rule 12. Kinds 0x00 and 0x01 are passed, without the
tag, to the Driver of the channel the tag names: the current channel, a
candidate, or an attempt whose answer has opened. A control frame under a
candidate's tag therefore goes to that candidate's Driver. With an in-band
signer a frame under the tag of a replaced channel that is kept for
receiving goes to that channel's Driver, which takes kind 0x00 only. Under
the tag of an attempt whose answer has not opened only kinds 0x02 and 0x03
are considered (rule 6). Kinds 0x02 and 0x03 under the tag of the current
channel or of a candidate are dropped and change nothing. A Link's Driver
seals four record types beside the Driver's two:

```text
Type 0x04  answer     Payload = empty
Type 0x05  echo       Payload = Nonce(16)
Type 0x06  ready      Payload = Nonce(16), that of the echo it answers
Type 0x07  abandoned  Payload = empty
```

Nonces come from the system's random generator. A receiver acts on an echo
or a ready only if its payload is exactly 16 bytes. One of another length
opens and is neither: on a candidate or an attempt it is dropped and
adopts nothing (rules 7 and 8), and on the current channel it draws no
ready, confirms nothing and passes no probe, and counts for the rest as
any record of the peer's that opened there (rule 12). It ignores the
payload of an answer and of an abandoned record. An answer record that
opens on the current channel is ignored, with nothing reported, and counts
for the rest as any record of the peer's that opened there. A refusal frame
is accepted only at exactly 16 bytes of body, and an answer frame needs
more than 16.

The first record of a handshake toward a Link, sealed under the handshake's
session key like the Driver's purpose record, is always 57 bytes:

```text
Plaintext = Purpose(1) || ChannelTag(8) || OptionsDigest(48)
CallerAAD = "ake-record-link-purpose-v1"
```

The sealed first record adds a 12-byte nonce and a 16-byte GCM tag,
for 85 bytes. Together with the shortest section 15 InitialMessage (9026
bytes), the two parts need at least 9111 bytes before application framing.

`Purpose` is 0x01 for a new channel, with a tag of eight zero bytes, and
0x02 for a rekey, with the tag of the channel the rekey is for. The length
does not show the purpose. A record that opens there and is not of this
form, one with another purpose or a new-channel purpose with another tag
included, is malformed, and the session it confirmed is destroyed.

State. A Link holds at most one *current* channel, at most one channel
attempt, and at most 8 channel candidates, and it MAY hold all of them at
once. It holds at most 8 accepted handshakes whose purpose record has not
opened (rule 5). Among the state the rules read, each where it uses it, it
keeps whether it is seeking, whether a request of its own for a handshake
stands unanswered (rule 3) and whether that request is charged (rule 2),
the delay its last request drew and the time of its next request (rule
2), three delays that double (the *request step*, the *confirmation step*
and the *probe step* of rule 12), when it last gave a channel up (rule 9)
and the end of the delay that the channel last given up put on its next
request, when its last attempt was destroyed unadopted (rules 2 and 12),
when it began to seek, when a hint or a record refused as too far ahead
was last let bring a request forward, and when one was last let do so
beside a channel (rule 13), when its last probe started and when one last
failed, the end of the delay that the last failed probe put on its next
probe (rule 12), which the time of that failure and the probe step do not
give, since at the step's ceiling two failures in a row leave the same step
after delays of different lengths, a remembered request for a probe, a delay
of failed probes that a record of the peer's set aside, when the count of
records refused as too far ahead began, the two numbers of its echoes
that the peer has not answered and whether a record of the peer's has
opened since its last first echo (rule 12), whether a confirmation or a
probe is running, whether the probe that runs has made the resend that a
record of the peer's draws (rule 12), and the digests of handshakes it
has taken, for `T` after the candidate or channel made from each is gone,
counted from the step that finds it gone, the timers or something that
arrives (rule 3), and not from the deadline it passed; for one it held
unopened and that made neither, after it gave the handshake up or its
record opened; and otherwise after the handshake was taken. It remembers
at most 64 digests and forgets the oldest first, which is safe because a
forgotten handshake is refused at its spent one-time prekey (section 16).
Until the answer opens, an attempt holds `LinkRoot`, `RefusalKey` and the
tag, and not the Session; from then on it holds the channel and the first
two are erased. A responder derives the channel when it makes a candidate
and erases the rest at once. With an in-band signer a Link also holds at
most 8 replaced channels, each for `T` (longer on a clock before the zero time,
below), the time of its next identity check, the time at which its channel's
keys reach the key age limit, and its reports not given out ("In-band rekeys,
the identity check and the key age limit" below).

Rules. An implementation of a Link MUST behave as follows.

1. *Seeking.* An endpoint is seeking from the start; when the Driver of its
   current channel reports that a rebuild is required, upon which that
   channel is destroyed; when a probe fails; when a confirmation fails; when
   the peer's abandoned record opens; when the application asks; and
   whenever an attempt is destroyed without having been adopted, with or
   without a current channel. Adoption ends it, and nothing else does but
   a probe that passes on the channel a failed probe left it with (rule 12).
   Seeking destroys nothing by itself: an endpoint that seeks because the
   application asked, or because a probe failed, keeps its current channel,
   and seals and opens on it, until it adopts another (rule 9). An
   endpoint that holds no channel seals nothing for the application, whose
   record it refuses (`ErrNoChannel`), and one whose confirmation runs
   seals on the channel it confirms. An endpoint with an in-band signer
   has three more reasons to seek, beside its channel, and one more end of
   a seek ("In-band rekeys, the identity check and the key age limit"
   below).
2. *Asking for a handshake.* While seeking and holding no attempt, the
   endpoint asks the application for a new-channel handshake when the time
   of the next request has come, whether or not it holds candidates. Each
   request draws one unsigned 64-bit number and sets the delay to the step
   plus that number modulo one more than half the step in nanoseconds, with
   the half rounded down. The delay is therefore from 1 to 1.5 times the
   step, both ends included; every delay these rules draw from a step is
   drawn so. A time has come at that
   moment and at every later one. A request *stands* from when
   it is made until an attempt answers it or it ends unanswered (rule 3),
   and it is *charged* once: the step doubles, up to `8 T`, when an attempt
   answers it, or when the application says that it cannot produce a
   handshake for it (rule 13), whichever comes first, and not a second
   time for that request. When the time of the next request has come and a
   request stands that is not charged, the endpoint asks for that request
   again, a *repeat*: it draws no delay, puts the next request the delay
   of that request ahead, leaves the step as it is, and admits no attempt
   beyond the one the request admits (rule 3). That holds whatever made
   the time come, a hint or a record refused as too far ahead included
   (rule 13). When the time has come and the request that stands is
   charged, the endpoint makes another request, which takes its place. The
   endpoint tells the application which request it asks for: a repeat as
   the request it repeats, and each request it makes as one it did not ask
   for before, so that an application which prepares a handshake slowly
   prepares one for a request however often that request is repeated (the
   implementation's `LinkOutput.Request`). The Go Link numbers distinct
   requests it emits from 1 through `2^64-1`, inclusive. It may repeat
   the last request. When it would emit a new request after that, `Tick`
   closes and zeroes the Link and returns `ErrExhausted`, with a result
   that holds nothing but the events and the loss count that no result had
   given out yet.
   Discard preparations for that Link and construct a new Link. Request
   identifiers belong to one Link lifetime. A
   request that ends unanswered and uncharged leaves the step as it found
   it. So the step counts the handshakes started and the times the
   application could produce none, and not how often the endpoint asked:
   an application that is slow to answer finds the step, and the delay to
   the request after its attempt, where one that answers at once would.
   The step starts at `r` for L and `2 r` for H, so that two ends that
   failed together do not ask together again. After an attempt is destroyed
   unadopted, the next request comes no earlier than the delay that the
   last request drew, counted from the destruction, also when a
   confirmation succeeded while the attempt was pending. A channel given
   up after that, under rule 9 or
   10, sets the time of the next request in place of this one.

   An endpoint that begins to seek asks at once, with the request step as
   it stands: the time of its next request is the moment the seek begins.
   An endpoint that seeks from the start has been given no time at that
   moment: it asks when its timers first run, and a start that the
   application makes before then is accepted and is that request (rule 3).
   The first sentence holds for every cause
   in rule 1 except these: where the seek begins on a failed confirmation
   or on the peer's abandoned record, rules 9 and 10 put the first request
   later, and where it begins on a failed probe soon after a hint or a
   record refused as too far ahead was let bring a request forward beside
   a channel, rule 13 does. Only an
   endpoint that was not seeking begins a seek. A cause that
   finds it seeking already changes neither the request step nor the time
   of the next request, apart from the waits that this rule and rules 6 and
   8 impose, the time that rules 9 and 10 set in place of the one that
   stood, earlier or later, and the request that a hint or a record refused
   as too far ahead brings forward (rule 13);
   that includes a probe that fails and the application asking for a new
   channel (rule 12 says what each of those two does change).

   Nothing that happens returns the request step to its start: not an
   adoption, not a confirmation that succeeds, not a probe that passes, and
   not the Driver requiring a rebuild. Time alone brings it down. Whenever
   an endpoint begins to seek, and whenever it destroys its current channel
   on a failed confirmation or on the peer's abandoned record (rules 9 and
   10), it first halves the step, down to its start, once for every whole
   `8 T` that has passed since the time of its next request as these rules
   last set it: by a request, by a wait they impose, by a hint or a record
   refused as too far ahead (rule 13), by the application as below, or at
   the start of the seek before. One step that does both, destroying the
   current channel and so beginning to seek, halves the step for that
   time once and not twice. An endpoint that has never been given such a
   time halves nothing. While an endpoint goes on asking, that time is
   never `8 T` in the past, so the step comes down only over a spell in
   which it had nothing to ask for.

   The application MAY start the request step over when it learns, from a
   source it trusts, that conditions changed, for instance that the peer
   published prekeys again: the step returns to its start, no delay drawn
   before applies any more, and an endpoint that is seeking makes its next
   request at once, or, while it holds an attempt, when that attempt has
   ended. Where a request stands, the one then made is another request and
   not a repeat: it draws its delay from the step at its start and takes the
   place of the one that stood. A start that the application makes after
   starting the step over and before the timers have run answers the
   request that stood (rule 3) and charges it, so that the step doubles
   from its start, unless the application's word charged that request
   already; no delay is drawn for it, and the request after that attempt
   is made as soon as the attempt has ended. Where no request stood, such a
   start is the request whose time the application's word made come (rule
   3): it draws its delay from the step at its start and charges itself, so
   that the step doubles from its start and the next request comes that
   delay after the start. This holds during any seek,
   also where rule 6, 8, 9 or 10 had made the request wait. A hint is not
   such a source (rule 13). The step starts over likewise when the
   application asks for a new channel (rule 1) while the endpoint is not
   seeking, which is the application's own decision; asked while it seeks,
   the step is kept.
3. *Starting an attempt.* An endpoint starts an attempt only while seeking
   and holding none, and only in answer to a request of rule 2. Each
   request admits one attempt, however long after it the application
   starts the handshake, for as long as the seek lasts in which it was
   made and the endpoint gives no channel up in it (rules 9 and 10). The
   attempt charges the request it answers, unless the application's word
   that it could produce no handshake has (rule 2); the repeats of a
   request are that request, and one attempt answers them all. A
   request that no attempt has answered when the seek ends admits none.
   Neither does one that stands when the endpoint destroys its current
   channel on a failed confirmation or on the peer's abandoned record: the
   delay that rule 9 or 10 then puts on the next request holds for every
   start, and the endpoint asks again when it has passed. An application
   that starts a handshake while no request stands is
   refused before the time of the next request. At or after that time its
   start is that request: the endpoint draws the delay and doubles the step
   as rule 2 says, and asks for nothing more beside the attempt. A start
   is refused for one of three reasons, decided in this order, and each
   has a result of its own, so that an application can tell them apart:
   an attempt is pending; the endpoint is not seeking; or it is seeking,
   no request stands and the time of the next one has not come. The
   implementation returns `ErrAttemptPending`, `ErrNotSeeking` and
   `ErrStartEarly`, each of which matches `ErrLinkState` and none of
   which matches another. An
   implementation MUST refuse the earlier start and MUST leave the
   handshake's session with the application, so that an application which
   starts handshakes whenever the endpoint is seeking causes no more of
   them than one which waits to be asked: the bounds this section states
   on handshakes, and with them on the peer's one-time prekeys, count
   requests, each once. Every attempt is charged once, by itself, in
   answering a request or in being one, or by the application's word
   before it (rule 13), and a repeat admits none. So nothing gains a
   handshake by having the endpoint ask more often: not a peer that sends
   hints, and not a party on the path that forges hints or records too far
   ahead (rule 13). Where such an input makes the time of the next request
   come while a request stands uncharged, the endpoint repeats that
   request, and the one attempt it admits is all that follows; where none
   stands, the request it brings forward is charged when it is answered.
   The handshakes of an endpoint are therefore at most those of an
   application that answers every request at once, which is what "Limits"
   states and what was measured for it. Starting destroys nothing. The
   endpoint retransmits the handshake every `r` until the answer opens: it
   keeps the bytes that the application gave it for the handshake path
   when the attempt started, which it does not read, and hands those same
   bytes back to be sent, at the start and at each retransmission. It does
   not ask the application to make them again, and it keeps them no longer
   than the attempt. An attempt that has not been
   adopted `T` after it started is destroyed, whichever comes first at or
   after that moment, the timers or something that arrives: a record that
   would have adopted it finds no attempt. The same holds for a candidate
   and for a held handshake (rule 5): each is gone for whatever arrives
   exactly `T` after it began, or later. What arrives is a frame, of any
   length, one too short to be a frame and dropped as malformed included,
   a handshake or a hint, and four acts of the application count with them:
   starting an attempt, saying that it cannot start one (rule 13), asking
   for a probe (rule 12) and starting a rekey (rule 14). Its other acts
   destroy nothing: sealing a record, starting the request step over (rule
   2), asking for a new channel (rule 1) and reading the endpoint's state;
   with an in-band signer, those of them that are given the time destroy
   the replaced channels whose time has come, and nothing else.
   A state read after a deadline therefore can still show the attempt, the
   candidate or the held handshake that has passed it, until the timers
   next run or something arrives. The current channel is kept. If
   its answer had opened and the endpoint is L, every candidate is
   destroyed with it; H keeps its candidates. The same holds wherever these
   rules destroy an attempt as unadopted (rules 6 and 8).
4. *A handshake arrives.* Before accepting it (section 8), the endpoint
   computes its *digest* as SHA-384 over the canonical `InitialMessage`
   encoding from the two header bytes through `KEM_CT` (section 15).
   This excludes the final composite signature and the separate first
   record. Alternative witnesses and first records for identical signed
   content therefore route to the same state. The checks that follow are
   made in the order given, and the first that applies decides. If a candidate was made
   from it, the endpoint retransmits that candidate's answer, at most once
   per `r` counted from when it last sent that answer, the first time
   included, and does not accept. If the current channel was made from it,
   or the digest is remembered, it does not accept. If it holds the
   handshake because an earlier copy's purpose record did not open (rule
   5), it does not accept again: it tries this copy's purpose record on what
   it holds, a record of another size than a purpose record's counting as
   one that does not open (rule 5), and goes on as in rule 5 if the record
   opens, except while it holds 8 candidates of which the oldest is younger
   than `T / 4`, when it drops the copy and keeps holding the handshake,
   because opening the record uses up what it holds and there would be no
   room for the candidate. If it holds 8 candidates and the oldest is
   younger than `T / 4`, or if it has taken 8 handshakes within the last
   `T / 4`, it does not accept, so that the one-time prekey stays unspent
   and a retransmission can be taken later. A candidate made, or a
   handshake taken, exactly `T / 4` ago is not within either limit. The
   second limit counts every handshake the endpoint accepted (rule 5), once,
   at the moment it was accepted, a copy tried later on a handshake it holds
   not being counted again, whatever it was for and whatever became of it:
   a rekey handshake, one whose options differ and one whose purpose record
   is damaged make no candidate, and without it nothing would bound them.
   Otherwise it accepts. The digest is not authenticated, and nothing in
   this rule changes what the endpoint holds unless a purpose record opens.
   Neither endpoint refuses a handshake because of its own attempt, and
   neither gives its attempt up because a handshake arrived.
5. *An accepted handshake.* From the moment a handshake between the two
   identity keys is accepted (section 8) it counts toward the limit of
   rule 4, and the endpoint knows it by its digest whatever becomes of it:
   its one-time prekey is spent, so no later copy can be accepted. The
   endpoint then opens the purpose record. A first record whose nonce is
   not 12 bytes or whose ciphertext is not 73 bytes, the 57 of a purpose
   record and the 16 of its authentication tag, is treated as one that does
   not open, and no decryption is tried on it: a held handshake is offered
   records by anyone who knows its digest. If the record does not open, the
   endpoint MUST keep the handshake's pending state for `T` from the moment
   the handshake was accepted, neither longer nor shorter, so that a later
   copy whose record is intact can still be taken (rule 4) and a copy with
   a damaged record gains nothing. It holds at most 8 such handshakes and
   gives up the oldest for a ninth; one given up is remembered by its
   digest. A record that opens and is not a purpose record ends the
   handshake: no mismatch is reported and no refusal is sent. A record
   whose purpose byte is neither of the two, or one for a new channel whose
   channel-tag field is not zero, is not a purpose record, whatever its
   options digest holds. If the options digest differs from the endpoint's
   own, it makes no candidate, reports the mismatch (`LinkOptionsMismatch`,
   as the initiator does on a refusal under rule 6), and, for a new-channel
   handshake, sends one refusal frame under the handshake's channel tag. The
   options are compared before the channel tag is looked at, and a
   handshake refused for its channel tag ("Derivations") draws no frame: one
   whose options differ and whose channel tag is in use is reported as a
   mismatch and draws no refusal. An endpoint that refuses a handshake for
   its options while it holds a current channel and no attempt starts a
   probe of that channel, as a hint does (rule 13), within rule 12, and
   destroys nothing for the refusal. The handshake is the peer's, and
   options other than those the channel was made under show a process of
   the peer's that may not hold the channel; without the probe an endpoint
   left on a channel to the peer's earlier process would hold it for as
   long as nothing else tested it. A flood of such handshakes starts no more
   probes than as many hints. Unlike a hint, such a handshake brings no
   request forward: the process that sent it has options that the endpoint
   refuses, and a handshake toward it would be refused in turn. A rekey
   handshake is passed to the Driver of the current channel if the channel
   tag in its purpose record names that channel, the endpoint is that
   channel's responder and no channel attempt is pending, and is dropped
   otherwise; one that names a channel the endpoint itself started is one
   the peer had no call to send (rule 14). For a new-channel handshake the
   endpoint draws a salt, derives the channel, seals an answer as the
   channel's first record, and keeps the answer frame. Only then, so that a
   handshake refused on the way costs the table nothing, if it already holds
   8 candidates it destroys the oldest, which rule 4 has found to be at
   least `T / 4` old, before keeping the new one. The answer is the only
   record it seals on a candidate, and it retransmits it as the same bytes.
   A candidate is destroyed `T` after it was made; nothing extends that.
6. *An attempt before its answer.* Only an answer frame and a refusal frame
   are considered; any other frame under the attempt's tag is dropped and
   changes nothing. Once the answer has opened, these two kinds are dropped
   in their turn. An answer whose record header is not epoch 0 and sequence
   number 0 in the responder's direction is dropped before anything is
   derived from its salt. Otherwise the endpoint derives the channel from
   the salt, and the record must open as type 0x04; if it does not, the
   attempt is unchanged. When it opens, `LinkRoot` and `RefusalKey` are
   erased, and the endpoint draws a nonce and seals an echo carrying it on
   the new channel, at once and then anew every `r`. It keeps sealing
   application data on its current channel. A refusal whose `RefusalMAC`
   verifies destroys the attempt, reports the mismatch, and puts the
   request step at `8 T` and the next request `8 T` after that moment, with
   no draw; a later time that stood is kept. Two times can stand later: the
   one that the request which the attempt answered drew, up to `12 T` after
   that request or, where the application answered it late and the request
   was repeated meanwhile (rule 2), after its last repeat; and the end of a
   delay that a channel given up while the attempt was pending put on the
   request (rules 9 and 10). The wait of rule 2 after an attempt destroyed
   unadopted is `8 T` here, in place of the delay that the last request
   drew. Two endpoints
   whose options differ therefore each ask every `8 T` to `12 T`, and each
   request that is answered spends one OTK of the other: with `T` of thirty
   seconds about twelve an hour of each, and no fewer than ten nor more
   than sixteen in any hour. The lower figure holds where every refusal
   arrives. An attempt whose refusal is lost runs to its deadline, and the
   next request waits the delay that the last request drew, from that
   moment (rule 2): it can come `13 T` after that handshake was started.
   The upper figure holds where the other endpoint can start a handshake,
   or where its hints do not arrive. Where it cannot and its hints arrive,
   each hint that finds the allowance of rule 13 whole brings the request
   forward and cuts the wait of `8 T` short, so the endpoint asks up to
   twice in each `8 T` to `12 T`. Measured with `T` of thirty seconds in
   the Go package's simulation, over six hours in each of four jitter
   streams and counting hours two to six, the endpoint spent a mean of
   18.15 OTKs of the other an hour and at most 23 in any one hour where it
   held no channel, and 18.25 and at most 22 where it held a channel to the
   other's earlier process.
7. *The endpoint with the lower key decides.* When an echo opens on a
   candidate, L ignores it if its own attempt has had its answer open and
   still exists; the echo has opened all the same, and a copy of it is
   refused as a replay. In every other case the endpoint adopts the
   candidate, whether or not it is seeking, seals a ready carrying the
   echo's nonce and then the echo of its own confirmation (rule 9), in that
   order, so that the ready is the second record of its direction and the
   echo the third. Any other record that opens on a candidate is dropped,
   and an application record there is neither delivered nor counted as
   received. This rule replaces any choice by time: when both endpoints
   started a channel, L sees either the answer to its own attempt first,
   after which only L's channel can complete, or H's echo first, after
   which only H's can, and H follows whichever L chose.
8. *Adoption by an initiator.* After the answer, each of the following,
   when it opens on the attempt, adopts it: a ready carrying the attempt's
   nonce; an echo, which the endpoint answers with a ready on the adopted
   channel, sealed before the echo of its own confirmation as in rule 7;
   and an application record, which is delivered. A responder that
   follows these rules seals all three only on its current channel, that
   is, after adopting. An endpoint that adopted on an echo or on an
   application record, and not on a ready carrying its own nonce, confirms
   the channel (rule 9), because a responder that does not follow the rules
   could have sealed either on a candidate. Any other record that opens on
   the attempt is dropped and adopts nothing. An abandoned record that opens
   on the attempt destroys it as unadopted, and the next request comes no
   earlier than a delay drawn from the confirmation step, counted from that
   moment; a later time that stood is kept, the wait of rule 2 after an
   attempt destroyed unadopted among them. The confirmation step is halved
   for the time passed before the draw and then doubles (rule 9); the
   request step is left as it is.
9. *Adoption and confirmation.* Adoption destroys the previous current
   channel, the attempt and every candidate, and ends seeking. The
   endpoint reports every adoption, at the moment of it and before the
   confirmation: as a channel where it had none (`LinkUp`), or as one that
   took the place of another (`LinkReplaced`). An endpoint that destroys
   its current channel and adopts none in the same step, under rule 1 on
   its Driver's word, under this rule on a failed confirmation or under
   rule 10, reports that it has no channel (`LinkDown`). An attempt or a
   candidate that is destroyed is not reported. Adoption seals
   nothing on the channel it destroys, and an attempt it destroys is not
   one destroyed unadopted (rule 3). An endpoint with an in-band signer
   keeps the previous current channel for a time, for receiving only, in
   place of destroying it at once ("In-band rekeys, the identity check and
   the key age limit" below). It leaves
   the request step as it is (rule 2). An endpoint
   that adopted without a ready carrying its own nonce, as every responder
   does, sends an echo with a fresh nonce on the adopted channel and resends
   it every `r`, within the limit on echoes of rule 12. It is confirmed by a
   ready carrying that nonce; a responder is also confirmed by any
   record of application data, of type 0x00, that opens on the channel, and
   by a record of no other type; an initiator is not.
   Confirmed, the request step and the confirmation step both stay as they
   are. The deadline of `T / 2` is judged when the timers run and at no
   other moment: a record that confirms and opens after `T / 2`, before
   the timers have next run, still confirms, unlike the deadline of an
   attempt (rule 3). Not confirmed within `T / 2`, the endpoint seals one
   abandoned record on the channel and sends it once, when the channel can
   still seal one, then destroys the channel and seeks; the time of its
   next request is set to that moment plus a delay drawn by the request's
   modulo calculation from 1 to 1.5 times the confirmation step, whatever the
   request step holds and also when a later time stood, and the
   confirmation step then doubles, up to `8 T`. A request that stood
   unanswered at that moment is over (rule 3). The later time that
   this replaces can be the wait after a refusal: rule 6 keeps a time that
   stood when the refusal came, and a confirmation that fails after the
   refusal, as it can where the application asked for another channel
   while the confirmation ran, puts the request at its own delay and not
   `8 T` after the refusal. Timers that run exactly `T / 2` after the
   confirmation began find it failed. The moment a confirmation or a probe
   fails is that of the timers that find it failed, however long after its
   deadline they run, and not the deadline: every delay that this rule and
   rule 12 count from a failure runs from those timers.

   The confirmation step starts at `r`. A channel is *given up* when a
   confirmation fails as above or when the peer's abandoned record opens,
   on the current channel (rule 10) or on an attempt (rule 8); each of
   these draws from the confirmation step. Before each draw the step is
   halved once for every whole `8 T` that has passed since the channel
   given up before this one, down to `r`. Giving the current channel up
   destroys neither the candidates nor an attempt that is pending; if that
   attempt is later destroyed unadopted, the next request comes at the
   later of the time set here and the one rule 2 sets then, and if it is
   refused, at the later of the time set here and the one rule 6 sets.
   Nothing else
   brings the step back: no
   confirmation that succeeds, at either end, and no length of time for
   which a channel was held. A party on the path can let one end's
   confirmation pass and the other's fail, or hold an abandoned record back
   for as long as it likes, and if either brought the step back it would be
   charged nothing for the channels it makes the pair give up. No input
   that is not authenticated starts, stops, delays or limits a
   confirmation, and no probe is started while one runs.
10. *An abandoned record on the current channel.* The peer has destroyed the
    channel. The endpoint destroys it and seeks. The time of its next
    request is set to that moment plus a delay drawn from its own
    confirmation step, also when a later time stood; the step is first
    halved for the time passed and then doubles, as in rule 9, and a
    request that stood unanswered is over (rule 3).
11. *An echo on the current channel.* An endpoint of either role that opens
    an echo on its current channel sends a ready carrying the same nonce.
    The ready is not counted among its own echoes (rule 12).
12. *Probe.* A probe is one echo with a fresh nonce on the current channel,
    resent every `r`, within the limit on echoes below. It is passed by a
    ready carrying that nonce, and fails when none has opened within
    `T / 2`, upon which the endpoint reports that the channel is stalled
    (`LinkStalled`), whatever started the probe, seeks, and keeps the
    channel until it adopts another. As for a confirmation (rule 9), that
    deadline is judged when the timers run and at no other moment: a ready
    that opens after `T / 2`, before the timers have next run, still passes
    the probe. A probe is started by a hint (rule 13); by records of the
    current channel having been refused as too far ahead for `T`; by a
    frame whose tag names nothing the endpoint holds, while it holds a
    channel; by a handshake of the peer's refused for its options, while
    the endpoint holds a channel and no attempt (rule 5); and by the
    application, which may ask at any time whether the peer still holds
    the channel. A probe that a hint, such a frame, such a handshake or the
    application starts is started in the step that takes the hint, the
    frame, the handshake or the request, and its first echo is sealed in
    that step; the probe of the count that follows, and one that was
    remembered, are started when the timers run. The count of the second
    begins at the first such refusal after a record last opened on the
    channel, and any record that opens ends it. When it has run for `T` the
    endpoint starts a probe and the count begins again at that moment,
    without waiting for another refusal, so that a probe is tried every `T`
    for as long as no record opens. The count begins again there also when
    the limits below refuse that probe. The first three are
    unauthenticated, and a probe of any origin that fails ends in a new
    handshake, which a party on the path can bring about by dropping the
    answers. So one limit holds for all five: at most one probe is started
    per `T`, none while the endpoint has an attempt pending or runs a
    confirmation or another probe, and a failed probe delays the next by
    the *probe step*, which starts at `2 r` and doubles on each failure, up
    to `8 T`. The `T` runs from the start of the last probe, whichever
    channel that probe was of, and a probe exactly `T` after that start is
    allowed; a confirmation is not a probe and does not count. The probe
    step runs from the moment the probe failed, and is not drawn: the delay
    is the step itself, and a probe at its exact end is allowed. Timers that
    run exactly `T / 2` after a probe started find it failed. A probe that
    is running when an attempt is started goes on, and passes or fails like
    any other. A frame with an unknown tag that these limits refuse is
    dropped and no request for a probe is remembered for it. When a probe
    fails, the step is first halved, down to its start, once for every
    whole `8 T` that has passed since the probe that failed before it; the
    next probe is delayed by the step as that leaves it, and then the step
    doubles. Nothing else brings it down: no probe that passes, no hint, no
    adoption, and not the application starting the request step over (rule
    2). The step is kept when the channel is replaced. A frame with an
    unknown tag starts a probe, and a party on the path decides which
    probes pass and can forge a hint: if either took anything off the step,
    the probes it lets pass and the hints it sends would pay for the probes
    it makes fail, and for the handshake each of those ends in. The time
    since the last failure is what it cannot arrange to be shorter, and a
    failure long after the last is not part of a run of failures. The
    halving applies to the delay of the failure that finds it, and a delay
    already in force is not shortened by it. A hint that arrives while a
    confirmation or a probe runs
    starts no probe and is not remembered: the test that runs answers it.
    A hint that only the limit of one per `T` or the delay of a failed
    probe refuses is remembered, and its probe starts when both allow. A
    handshake refused for its options (rule 5) that only the limit of one
    per `T` or the delay of a failed probe refuses is remembered as a hint
    is. A remembered request for a probe is forgotten when a probe starts,
    whatever started it, since that probe answers the request; when
    the limit on echoes below refuses the first echo of the probe it asked
    for; when a channel is adopted; and when the timers run while the
    endpoint holds no channel or has an attempt pending. A hint that
    arrives once both limits allow, while an earlier request is remembered,
    and whose probe the limit on echoes refuses, leaves the earlier request
    remembered: the probe refused is not the one that request asked for.
    None is remembered while a probe runs, so a probe that passes has none
    to forget.

    The application's request is answered in one of four ways where no
    probe starts for it, decided in this order, and each has a result of
    its own. An endpoint that holds no channel refuses it (`ErrNoChannel`).
    One that has an attempt pending refuses it (`ErrAttemptPending`). One
    that runs a confirmation or another probe does not refuse it and
    starts nothing: the test that runs answers the same question, so the
    request succeeds with nothing to send and no result that says a limit
    was met. And where the limit of one probe per `T`, or the delay of a
    failed probe, stands in the way, the request is refused
    (`ErrProbeLimited`), which tells the application nothing about the
    peer. Only a request that passes all four comes to the limit on echoes
    below, whose refusal is a fifth result. A probe that passes is not
    announced, except as below when it
    ends a seek. A probe does not hold up a rekey.

    An echo is a record. It uses up a sequence number of its sender's
    direction, and a peer that opens none of them falls one further behind
    with each. An endpoint therefore keeps two numbers for its current
    channel and its current sending epoch. The *count* is the number of
    echoes it has sealed for confirmations and probes since a ready last
    answered one of those tests. The *remainder* is what the test answered
    last left behind: when a ready carrying the nonce of the running
    confirmation or probe opens, the remainder becomes the number of echoes
    that test sealed, less one, and the count returns to zero. Such a ready
    shows that the peer opened one echo of the test, and so that it is past
    every echo sealed before the test. It does not show which echo of the
    test that was, and the first is the only one that is certain: the
    resends sealed after it may all be unopened still, when the ready was
    slow to arrive. The *unanswered echoes* are the remainder and the count
    together, and the endpoint spends at most half of `MaxSkip` on them, in
    three steps. At the resend times of a running confirmation or probe it
    resends the test's echo only while the count is below
    `floor(MaxSkip / 4)` and the unanswered echoes are below
    `floor(MaxSkip / 2)`. The remainder is left out of the first of these
    two bounds, so that a test answered late takes no resend from the next
    one: the tries of a test are what keeps loss from failing it on a
    working channel ("Options"). The second never cuts a test short. Apart
    from the resend that a record of the peer's draws (below), a remainder
    is at most `ceil(T / (2 r)) - 1` and the echoes of one test at most
    `ceil(T / (2 r))`, which "Options" keeps within `floor(MaxSkip / 4)`; a
    test that rule 15 gives one further `r` seals one echo more where the
    first bound leaves room for it, and the remainder it leaves is one more
    likewise. That resend is sealed only once the count has reached the
    first bound, and every other resend below it. A test whose first echo
    is sealed below the first bound has at most `floor(MaxSkip / 4)` echoes
    when that resend is made; a probe whose first echo is sealed at or past
    it (below) has that echo and the resend, both past the bound. Either way
    a test leaves a remainder of at most `floor(MaxSkip / 4)`; with the
    count of the next test below that bound, its unanswered echoes are below
    twice `floor(MaxSkip / 4)`, which is at most `floor(MaxSkip / 2)`. It
    seals the first echo of a probe while the unanswered echoes are below
    `3 floor(MaxSkip / 8)`, so that once the count has reached the first
    bound each probe gets one echo and no resend at its resend times. A
    probe that runs when a record of the peer's opens on the current
    channel, while the count is at or past `floor(MaxSkip / 4)` and the
    unanswered echoes are below `floor(MaxSkip / 2)`, resends its echo once
    more in the step that takes that record, after the ready where the
    record is an echo of the peer's, and at most once in its life. Its
    resends stopped at the first bound, and where its echoes went out in an
    outage that has just ended they may all have been lost: without this
    resend the peer, heard again, would never be asked for the answer, and
    the probe would fail on a channel that works. At or past
    `3 floor(MaxSkip / 8)` it seals the first echo of a probe only if a
    record of the peer's has opened on the current channel since the last
    first echo it sealed, and never once the unanswered echoes have reached
    `floor(MaxSkip / 2)`. The three bounds are whole
    numbers, computed exactly so: `MaxSkip` divided by 4, by 2 and by 8,
    each quotient rounded down, and the last of them then multiplied by
    three. Where this document says a quarter, a half and three eighths of
    `MaxSkip`, it means these. They are 16, 32 and 24 for a `MaxSkip` of
    64, and 9, 19 and 12 for one of 39, where three eighths of `MaxSkip`
    rounded down would be 14; "Options" admits every `MaxSkip` from
    `4 ceil(T / (2 r))` to the replay window, a multiple of 8 or not. The
    first echo of a
    confirmation is a first echo in this count, and the ready that answers
    a test is such a record of the peer's. So an endpoint that spent its
    share in an outage can test the channel again when the peer is heard,
    one probe for each time it is heard, up to the half. A probe
    whose first echo is not sealed, for this reason or because the channel
    cannot seal a record, is not started: it does not count toward the
    limit of one per `T`, and the application's request is refused with a
    result that differs from the refusal of that limit.

    Nothing gives room back except a ready that answers a test. A ready
    carrying the nonce of
    the running confirmation or probe leaves that test's remainder as the
    unanswered echoes, as above. The count and the remainder both return to
    zero when a channel is adopted, and when the endpoint's sending
    direction enters a new epoch, whose sequence numbers begin at zero. A
    ready that carries any other nonce, that of a test already answered or
    failed included, changes neither. A record of the peer's that opens, an
    echo of the peer's included, takes nothing off them. The limit is hard
    for this reason: a party on the path can hold the peer's records back
    and deliver them when it chooses, so anything that gave room back for a
    record of the peer's, without a cap, could be drawn on at will. With
    both endpoints following this rule, an endpoint never has more than
    half of `MaxSkip` of the echoes of its confirmations and probes past
    the last record the peer opened of its direction. The echoes of an
    attempt (rule 6) are not among them: they are sealed before the
    channel is adopted, and the count begins at the adoption. They come on
    top for as long as the peer's confirmation of that channel runs,
    `T / 2` at most. An initiator that adopted on an echo, and therefore
    confirms, can for that time have the attempt's echoes, up to
    `ceil(T / r) - 1` past the one the peer adopted on, and those of its
    own confirmation, up to `ceil(T / (2 r))`, past the last record the
    peer opened: fewer than three quarters of `MaxSkip` by "Options", and
    44 with `MaxSkip` of 64 and `T = 30 r`. The peer's confirmation ends
    it either way: what confirms the peer is a record the endpoint sealed
    after every echo of the attempt, and a peer that is not confirmed
    gives the channel up. The echo that rule 15 adds to the endpoint's
    own confirmation does not come on top of the 44: it is sealed more
    than `T` after that confirmation's deadline, when the peer's
    confirmation is long over. Counting the attempt's echoes would take resends
    from the initiator's confirmation, whose tries are what keeps loss
    from failing it. An endpoint that seeks keeps its channel,
    through an outage of any length and as many probes as the limit on
    probes admits, and without this bound its own echoes would carry its
    direction further ahead than the peer accepts, so that the channel it
    kept would be stopped ("Gaps") when the path came back.

    The readies an endpoint seals for the peer's echoes (rule 11) are not
    counted, and this rule sets no share for them. Their number is the
    number of the peer's echoes that open. The peer's limit does not bound
    that number: its count starts over each time one of its tests is
    answered, while echoes of earlier tests can still be on the path, and
    each draws a ready when it opens. A party on the path can hold echoes
    back and release them when it chooses, for as long as the replay
    window admits them. The readies and the application's records
    therefore come on top of the endpoint's own echoes, and where its
    records do not arrive while the peer's do, together they can carry its
    direction further ahead than the peer accepts. Such an
    endpoint is found by what follows from that: the peer refuses its
    records as too far ahead, the probe the peer then starts fails,
    because the ready that would answer it is refused too, and the channel
    is replaced ("Limits", a direction stopped by a gap).

    An endpoint that seeks because a probe failed still holds the channel,
    and the failure may have been the path's. So a record of the peer's that
    opens on that channel while the endpoint seeks for that reason, has no
    attempt pending and runs no probe when it opens (the ready that passes
    a running probe is not such a record) asks for another probe. The request
    is remembered as a hint's is, whether or not the limit refuses it at
    that moment, and the probe starts when the timers next run and the
    limit allows. Such a record also lifts the delay that failed probes had
    put on the next probe, which then waits only for the limit of one per
    `T`: it starts no earlier than `T` after the start of the last probe.
    That delay is for probes that inputs nobody authenticated may have
    started; this record the peer sealed, so the probe it asks for does
    not wait a probe step. Where that probe ends the seek, an outage that
    has ended is found out by it, and not a probe step later. Where it
    does not, because it started less than `T` after an attempt of the
    endpoint was destroyed unadopted (below), the seek lasts until a later
    probe passes. Nothing starts that later probe by itself: it is started
    by one of the causes named above, or asked for by another record of the
    peer's. Where another record of the peer's opens after the first probe
    has ended, it asks for the later probe and sets the delay aside for it
    as well, so that probe starts `T` after the start of the one before.
    Where none opens, the later probe waits for the delay, and for
    something to ask for it: a hint, which is remembered through the
    delay, or, once the delay has ended, a frame with an unknown tag,
    records refused as too far ahead for `T`, or the application
    ("Limits", a direction stopped by a gap, gives a measurement of that
    case). The delay
    is set aside for one probe at a time and not forgotten: when the probe
    starts, the next one is held back again to where the delay stood, if
    that is later than `T` after this start. Otherwise a party on the path
    that holds the peer's records back, and lets one through whenever it
    wants a probe to pass, would be rid of the delay for the probes it
    makes fail as well. The delay then holds until a record of the peer's
    next opens while the endpoint seeks for that reason, has no attempt
    pending and runs no probe when it opens: every such record sets it
    aside, so it holds a probe back only where nothing of the peer's opens
    between the end of one probe and the next. The one probe is a probe of
    the channel the record opened on. When the endpoint adopts another
    channel, or destroys this one, before that probe has started, the delay
    holds again from that
    moment, and the first probe of the next channel waits for all of it.
    Otherwise the probe would go to whatever asks first on the new channel,
    a frame with an unknown tag included, and a party on the path that
    makes a probe fail, lets one record through while the handshake is
    being prepared and then lets the handshake succeed would have a probe
    to fail on every new channel `T` after the last, and one handshake for
    each. The probe step itself is unchanged. A probe that
    passes while the endpoint seeks
    for that reason and has no attempt pending ends the seek, upon which
    the endpoint reports that the channel answers again
    (`LinkRecovered`). The record alone
    does not end it: it shows one direction only and may have been held
    back. A probe that started less
    than `T` after an attempt of the endpoint was destroyed unadopted does
    not end it either, whenever its answer arrives: for that long the peer
    may still hold the attempt's candidate and adopt it on an echo that was
    held back, so the answer does not show which channel the peer will be
    on. A probe that was running when the attempt was destroyed is one of
    these, and a probe that started exactly `T` after the destruction is
    not. A seek that the application asked for is not ended this way, and
    nothing is reported for it. The application asking for a new channel
    while the endpoint already seeks, for whatever reason, changes one
    thing and nothing else: from then on a probe that passes does not end
    that seek, and a record of the peer's asks for no probe. Every probe
    that fails is reported, also while the endpoint already seeks.

    A failed probe that begins a seek has the endpoint ask at once (rule
    2), or when the wait of rule 13 is over where that rule sets one. Only
    that one does: a probe that fails while the endpoint already
    seeks is reported and changes neither the request step nor the time of
    the next request. A seek that a passing probe ended leaves the request
    step where its requests took it, as an adoption does, and the next seek
    goes on from there, less what time has taken off (rule 2). Otherwise a
    party on the path that makes probes fail and pass in turn, or that lets
    one handshake in several succeed, would be given the whole run of short
    delays again each time; this way each seek it causes gets it one
    request at once, which the limit on probes already allows for, and the
    next at the step that was reached. The halving of rule 2 keeps an
    outage long past from slowing the next recovery.
13. *Hints, and records refused as too far ahead.* An application that is
    asked for a handshake and cannot produce one, for whatever reason,
    sends the peer a *hint*: a message
    that carries nothing and is not authenticated. Saying so charges the
    request (rule 2), once however often the application says it of one
    request, and the endpoint asks again when the delay of that request
    has passed, with another request drawn from the doubled step: the
    hints of an application that cannot produce a handshake come at
    delays that double. That delay runs from the request or its last
    repeat, as rule 2 set the time of the next request; the application's
    word does not move it. Said while no request stands, the word charges
    nothing, and the hint is sent all the same while the endpoint seeks
    and holds no attempt; an endpoint that does not seek, or that holds an
    attempt, has none sent. The request that was charged still admits its
    one attempt (rule 3). Until the application has started a handshake or
    said that it cannot, the endpoint sends nothing for the request: no
    hint is sent on the endpoint's own account. An endpoint that receives
    a hint while it holds a channel and no attempt starts a probe, within
    rule 12; it MUST NOT destroy or replace a channel on a hint. Where it
    seeks beside that channel as well, the hint can also bring its next
    request forward, under the conditions of the next two paragraphs. One
    that receives a hint while it holds no channel brings its next request
    forward, once: to that moment, where that is earlier than the time the
    request held, so that the endpoint asks when its timers next run,
    where what it was waiting out is the delay drawn at the last request,
    which follows an attempt destroyed unadopted (rule 2), or the wait
    after a refusal (rule 6); and to no earlier than the end of a delay
    that a channel given up put on the request (rules 8, 9 and 10). The
    delay drawn at the last request and the wait after a refusal are the
    waits of an endpoint whose peer could not be reached, which a peer
    that has restarted ends with its hint where the hint
    arrives and the allowance below is whole; where a hint or a record was
    let bring a request forward less than `8 T` before, the wait runs to
    its end. The delay of a channel given up is what that channel is
    charged with (rule 9), and a hint is not authenticated: if it cut that
    delay short, anyone on the path who makes confirmations fail would be
    rid of the charge by forging one. That delay holds until the endpoint
    next begins a seek or the application starts the request step over
    (rule 2). The seek that begins in the step that gives the channel up is
    not that next seek: the delay is set as it begins and holds through
    it, and a seek that begins later, after an adoption or a probe that
    passed has ended this one, is what ends it. The two waits named first
    are not the only ones a hint cuts short: it cuts short every wait that
    the time of the next request stands at, whatever set it, the delay of
    a request the application answered by saying that it cannot among
    them, and only the end of a delay that a channel given up put on the
    request holds. A hint brings a request forward at most once per `8 T`,
    counted from the last hint, or record as below, that was let do so,
    whether or not the request then came any earlier, since anyone on the
    path can cut the other waits short with one. A hint or record that arrives
    exactly `8 T` after that one is let do so. A hint that reaches an
    endpoint without a channel before its timers have first run, when it
    has been given no time for a request (rule 2), is let do so as well and
    moves nothing: it uses the allowance, and the endpoint asks when its
    timers first run, as it would have. That request is charged like any
    other: it draws its delay from the request step, and doubles it when it
    is answered. Where a request stands uncharged, what the hint brings
    forward is a repeat of it (rule 2), which admits no attempt beyond the
    one that request admits. A hint never returns the request step to its
    start, and it takes nothing off the probe step (rule 12). A hint is
    ignored while a channel attempt is pending.

    A record of the current channel that is refused as too far ahead
    ("Gaps") is evidence of the same kind as a hint and of the same
    weight: the header that makes it so is not authenticated, and anyone
    on the path can forge one. After a cut in which a direction ran more
    than `MaxSkip` ahead, such records are all that arrives on the
    channel. Nothing of the peer's opens there, so no probe can pass (rule
    12) and nothing tells an endpoint that seeks that the path is back,
    while the request step that the cut raised keeps it from asking for up
    to `12 T`. A hint to an endpoint that seeks beside its channel is in
    the same case. Where its probe failed, the channel may be one that the
    peer's current process does not hold, as after the peer restarted with
    options that the endpoint refused (rule 5); a peer that then restarts
    with corrected options and cannot start a handshake has only its hint
    to send, and the probe that the hint starts fails, because the peer
    holds no channel. So an endpoint that seeks, holds a channel and no
    attempt, and began that seek `8 T` ago or more lets a hint, and a frame
    that carries its current channel's tag and is refused as too far ahead,
    do what a hint does for an endpoint that holds no channel: bring its
    next request forward, once, to that moment, where that is earlier than
    the time the request held, so that the endpoint asks when its timers
    next run, and to no earlier than the end of a delay that a channel
    given up put on the request. The hint starts its probe all the same.
    Hints and such records share one allowance: a request is brought
    forward at most once per `8 T`, counted from the last hint or record
    that was let do so, whether or not the request then came any earlier.
    A hint to an endpoint that holds a channel and does not seek, and a
    hint or a record that comes in a seek younger than `8 T`, use none of
    it. The request is charged like any other. Such a hint or record never
    returns the request step to its start and takes nothing off the probe
    step, and it brings nothing forward while a channel attempt is pending.
    Rule 12 counts such a record toward a probe all the same.

    Two conditions keep what a party on the path draws with such a hint or
    record to the allowance, one request in `8 T`. The first is the age of
    the seek: beside a channel, a hint or record counts only in a seek that
    has lasted `8 T`. A seek
    that a failed probe began asked once at its start
    (rule 2), and a party that makes probes fail would otherwise have a
    second request from each failure. A younger seek goes without them
    until it is that old. Where its request step was at its start,
    its requests come at short delays meanwhile. Where earlier trouble
    left the step high, the request after its first attempt can be as far
    off as the hint or record that counts: `8 T` after the seek began,
    which is `7 T` after that attempt ended. The second is that a seek
    that a failed probe begins less than `8 T` after such a hint or record
    was last let bring a request forward MUST NOT ask at once: its first
    request comes `8 T` after that hint or record, or earlier or later
    where another rule says so (rule 2), as where the peer's abandoned
    record gives the channel up meanwhile and rule 10 sets the time in
    place of this one. Otherwise the party would forge one, end the seek by
    letting that handshake succeed or a probe pass, and have a failed
    probe begin another seek that asks at once. With both, a hint or record
    forged beside a channel adds what a hint forged at an endpoint without
    one adds and no more: the one request per `8 T`, on top of the first
    requests of the seeks that failed probes begin and of what the request
    step admits. It does add that. A party that makes every probe fail and
    loses every other handshake, so that each seek lasts long enough for a
    hint or record to count, draws more with them than without ("Limits",
    a party on the path). The application
    starting the request step over (rule 2) ends that wait, the one of a
    seek that a failed probe begins, like any other; the allowance of one
    request per `8 T` is kept.
14. *Rekey.* A rekey of the current channel is started by its initiator
    while no channel attempt is pending, whether or not the endpoint seeks
    beside that channel. The handshake's purpose record
    carries the channel's tag, and the endpoint retransmits the handshake
    every `r` while its Driver awaits the reply to its rekey confirmation.
    A rekey in flight does not hold up a channel attempt: an endpoint that
    seeks starts one beside it (rule 3), the rekey goes on meanwhile, the
    handshake's retransmissions with it, and it ends unreported with the
    channel if another channel is adopted first (rule 9).
15. *Overdue deadlines.* An implementation that finds the deadline of a
    confirmation or a probe more than `T` in the past, as after a pause of
    the process, gives it one further `r` from the moment it finds that,
    once for each confirmation and each probe, and does not fail it for
    that reason: frames that arrived meanwhile may not have been processed
    yet. The run of the timers that finds it resends the echo of that test
    where one is due (rule 12). An application passes the frames it has
    queued before it runs the timers.

In-band rekeys, the identity check and the key age limit. A Link MAY be
given an in-band signer for its endpoint's identity key
(`LinkOptions.Signer`). An implementation refuses to make a Link with a
signer whose public identity is not the Link's own identity key, and the
options digest keeps a Link with a signer and one without from sharing a
channel ("Options"). A Link without a signer follows the rules above and
nothing of this part: it runs no in-band rekey, makes no identity check,
has no key age limit and keeps no channel it replaced. A Link with one
MUST also do the following.

- *In-band rekeys.* Every channel the Link builds has the signer, and
  verifies the peer's in-band messages against the peer identity key the
  Link is bound to. The Driver of the current channel runs in-band rekeys
  as section 12 says, on its own schedule; they cannot be turned off. It
  does so whether or not a channel attempt is pending: the condition of
  rule 14 is for a rekey from a handshake. An attempt's Driver starts none
  before its answer has opened, and a candidate's starts none at all. The
  Link reports each in-band rekey that this endpoint completes
  (`LinkInbandRekeyCompleted`) and each attempt it aborts
  (`LinkInbandRekeyAborted`); neither asks anything of the application.
- *Rekeys that abort in a row.* At the third rekey in a row that the
  current channel's initiator aborts, of either kind, that endpoint seeks
  a new channel beside the current one, which stays in use until another
  is adopted (rule 9), and the count starts again. A reply that does not
  verify changes nothing by itself: the rekey goes on waiting, and aborts
  at its timeout where no reply verifies.
- *A rekey the peer does not follow.* An in-band rekey after whose
  activation the initiator has opened no record of the new epoch for `T`
  ends the channel as a rekey from a handshake does: the Driver reports
  that a rebuild is required, and rule 1 applies.
- *The identity check.* While it holds a channel, an endpoint seeks a new
  one beside it at intervals, so that a handshake, which authenticates
  both identity keys anew, replaces the channel. The new channel is built
  and adopted by the rules above, and the current one is given up only
  when the new one is adopted. L seeks one `IdentityInterval` after it
  adopted its current channel. H seeks 1.25 times `IdentityInterval` after
  it adopted its own, that is, the interval and a quarter of it more,
  rounded down to a whole nanosecond and at least one, and no more than
  the longest duration, and only if the channel has not been replaced by
  then, as when L cannot start a handshake; it then seeks only while it
  holds no attempt and no candidate, looking again `T` later while it
  holds one, and where it has taken a new-channel handshake of the peer's
  since the adoption it leaves the new channel to that handshake, and
  seeks `T` after the last candidate from the peer is gone unadopted. Each
  end counts from its own adoption, not from the other's check. So the two
  endpoints do not start crossed handshakes at every interval. An
  `IdentityInterval` of 0 means 1 hour, and a negative one turns the check
  off. The check itself spends nothing: the handshake that answers its
  request spends one one-time prekey of the peer, as every new-channel
  handshake does.
- *The key age limit.* The keys of the current channel are new when the
  channel is adopted and whenever this endpoint completes a rekey of it,
  of either kind: each authenticates the peer's identity key, a handshake
  by itself and an in-band rekey by the peer's signature. From the moment
  their age equals `MaxKeyAge`, judged at the latest time the endpoint was
  given, the endpoint seals no application data (`ErrKeyAge`) and seeks a
  new channel beside the current one, which goes on opening records. A
  rekey that completes, or an adoption, gives the keys a new age and ends
  the refusal, and a completed rekey ends that seek where nothing else
  asked for it. An attempt in flight for a seek that ends so goes on, and
  where it is then destroyed unadopted the endpoint does not seek for it,
  which is the one exception to rule 1. A `MaxKeyAge` of 0 means 2 hours,
  and a negative one turns the limit off. The limit is reached whenever
  neither a rekey has completed nor a channel has been adopted for
  `MaxKeyAge`; every rekey this endpoint completes gives the keys a new
  age, one that the count of records made due as much as one the interval
  did. In-band rekeys run only while the channel carries application
  records, a run of the timers applies the limit before the Driver's
  timers start a rekey that is due, and each end's identity check runs
  from its own adoption and, at H, waits while an attempt or a candidate
  is held. So a pair that is idle for `MaxKeyAge` with the identity check
  off reaches the limit, and one whose `RekeyInterval`, or whose identity
  check as timed above, is not shorter than `MaxKeyAge` can reach it,
  where neither the other nor the count of records brings a rekey or a
  channel first. Sealing is then refused until a rekey completes or a
  channel is adopted.
- *A seek beside the channel.* A seek that one of the three parts above
  begins is one that a probe which passes does not end (rule 12), like a
  seek the application asked for. It destroys nothing (rule 1), and its
  requests follow rule 2.
- *A replaced channel.* When an adoption replaces the current channel, the
  endpoint keeps the replaced one for receiving only, since its peer replaces
  the channel at a moment of its own and may seal on it until then. It keeps it
  until `T` after the latest time after the zero time (the start of the year 1
  UTC) that it was given, or after the zero time where it was given none after
  it, and compares that deadline with the latest such time it is given from then
  on. A channel replaced on a clock that is still before the zero time is
  therefore kept until `T` after the zero time, even where the clock then runs
  on across the zero time as usual: one replaced `T` before the zero time is
  kept for `2 T`, and one replaced earlier for longer. On a clock that never
  reaches the zero time, the window does not end through time at all: such a
  channel is kept until a ninth displaces it or the Link is destroyed. It keeps
  at most 8 such channels: where a ninth would be kept, the one whose time comes
  first is destroyed, and of several with that time the one replaced first, so
  never the one just replaced. A replaced channel whose Driver cannot be used is
  destroyed at once. A channel kept this way sends nothing, seals nothing and
  starts or answers no rekey. A kept channel that had committed to a rekey as
  responder, or had activated one as initiator, still enters that epoch in its
  receiving direction when a record of it opens, and seals nothing in it. A
  frame under its tag is passed to its Driver, which takes records only: it
  opens them, delivers application data and makes its loss reports, and the Link
  passes both on. A record that opens there and is of one of a Link's own types
  (0x04 to 0x07) is dropped (`ErrNoChannel`). Records that arrive after the
  channel is destroyed open nowhere and are counted in no report.
- *The signer.* The Link calls the signer without holding anything that
  another step of the Link waits for, and makes every change to itself,
  its Drivers and their Channels in steps that exclude one another. What
  the signer signed is used only where nothing ended its rekey meanwhile:
  a channel that was replaced, given up or destroyed while the signer ran
  gets no frame of that step.
- *Reports.* The events and the loss counts of a Link are kept in one
  queue, in the order of the changes they report, and every output the
  Link makes takes all that the queue holds: each event and each count
  is in exactly one output, the first made after its change, whichever
  step made the change. A step that returns an error and no output leaves
  the queue as it is, but for the one of rule 2 that closes the Link,
  which gives the queue out; destroying the Link empties it. The sum of
  the loss counts stops at the largest number a 64-bit count holds. The
  loss count of an output is the sum of the counts reported since the
  output before it, those of replaced channels included. While the queue
  holds anything, as after a step that ended without an output because its
  signer panicked, the timers are due.

One run of the timers. When the application runs the timers, an
implementation MUST do what is due in the order that follows, each part
finding the endpoint as the parts before it left it. First come the timers
of the current channel's Driver (section 12), and with them, where the
Driver reports that a rebuild is required, the destruction of that channel
and the start of the seek (rule 1). Second, the attempt, the candidates and
the held handshakes whose time has passed are destroyed (rules 3 and 5),
digests remembered long enough are forgotten, and so are the times of the
handshakes taken `T / 4` ago or more, which the limit of rule 4 counts.
Third, an attempt that remains has its handshake retransmitted or its echo
resent (rules 3 and 6). Fourth, the handshake of a rekey is retransmitted
while the Driver awaits the reply to its confirmation, and forgotten once
the Driver awaits none (rule 14). Fifth comes the probe that records
refused as too far ahead for `T` ask for, with which the count of those
`T` begins again at that run, whether or not the probe starts (rule 12),
and sixth the probe that a remembered request asks for, or the
forgetting of that request. Seventh, the confirmation is found failed or
its echo is resent (rule 9). Eighth, the probe is found failed or its echo
is resent (rule 12). The request for a handshake is last (rule 2). What
one run gives the application to send is in this order on each path, the
Driver's frames first. An endpoint with an in-band signer adds three
parts: before the first, the replaced channels whose time has come are
destroyed and the key age limit is applied; within the first, where the
Driver's timers aborted a rekey from a handshake, they run once more, so
that an in-band rekey that came due meanwhile starts in the same run; and
after the eighth, before the request, comes the identity check.

The order decides what one run does. An attempt at its deadline is
destroyed and is not retransmitted in that run, and a request whose time
has come is made in the run that destroyed the attempt. A seek that begins
in a run, on the Driver's word or on a failed probe, has its first request
made in that run, where no rule makes it wait. A probe asked for in the run
that finds the running test failed is not started in that run: the fifth
and sixth parts come while the test still runs, and what the failure
leaves, no channel or the limit on probes, would refuse it afterwards as
well.

What each endpoint knows. A responder that adopts on an echo (rule 7) knows
that a holder of the session key derived keys from the salt this responder
life drew and sealed a record under them. When its confirmation succeeds it
knows that the initiator held this channel as its attempt or as its current
channel when it sealed the ready, or as its current channel when it sealed
the data; in both cases the initiator has adopted. An initiator that adopts
on a ready carrying its own nonce knows that the responder had adopted when
it sealed that record. Neither knows that the other still holds the channel
afterwards. A peer that holds the channel's keys can make either endpoint
adopt or confirm at will, and affects only its own pair.

Two endpoints that each adopted, as responder, a channel the other does not
hold are each, at that moment, running a confirmation the other cannot
answer. Where the application runs the timers when they are due, both fail
within `T / 2`, both seek, and the pair converges as from a start; a
confirmation found more than `T` overdue gets one further `r` (rule 15).
No frame from a party without the keys is needed for that, and none can
prevent it: the probe that an unknown tag starts only shortens it. Other
splits have no such bound. After a copy of a lost frame (section 17), one
endpoint can hold a channel the other has given up, with a confirmation
running at one end only or at neither, and the handshake that gives the
pair one channel again can come much later. Section 17 says which of these
statements a model checks and which rest on tests.

Limits. The procedure does not provide the following, and an application
that needs them provides them itself.

- *An endpoint that cannot start a handshake.* An endpoint that restarted,
  and whose peer publishes no prekeys, is noticed by a peer that holds a
  channel only through a hint, or, with an in-band signer, when that
  peer's own identity check, its key age limit or its third aborted rekey
  in a row has it seek. The hint is not authenticated; the sealed
  probe it starts is what decides. If every hint is lost, a peer without
  an in-band signer never learns that the other end is gone, and one with
  a signer asks for a new channel when one of those three has it seek,
  without learning it either. Where the probe fails, that peer
  begins to seek and asks at once, or when the wait of rule 13 is over
  where that rule sets one (rule 12). A peer that seeks beside the
  channel already when the hint arrives, because an earlier probe failed,
  has the hint bring its next request forward only where that seek has
  lasted `8 T` and the allowance of rule 13 is whole; otherwise it asks at
  its next request. The hint follows the application's word that it
  cannot produce a handshake (rule 13), and nothing is sent before that
  word: an endpoint whose application is slow to answer a request, and has
  not said so, is as silent toward such a peer as one whose hints are all
  lost, for as long as the application takes. Where that peer holds no
  channel and waits out the delay of a channel given up, the hint does not
  bring its request to before the end of that delay (rule 13), since a
  forged hint would do the same, and the endpoint that restarted waits for
  it. The delay is drawn from 1 to 1.5 times the peer's confirmation step
  and runs from the moment the channel was given up: with `r` of one
  second and `T` of thirty, 16 to 24 seconds where that step stood at 16
  seconds, and 4 to 6 minutes where it stood at `8 T`.
- *A peer that is silent.* A Link tests a channel when it adopts it, and
  afterwards only when rule 12 starts a probe. While nothing arrives and
  nothing is refused, an endpoint whose peer is gone, or whose path is cut,
  keeps its channel and goes on sealing into it; a rekey that its initiator
  starts then aborts, and the responder sees nothing at all. With an
  in-band signer that holds only until the keys of the channel reach
  `MaxKeyAge`: from then on the endpoint seals no application data and
  seeks a new channel, and before that the third aborted rekey in a row
  has the channel's initiator seek beside it. An application
  that must notice watches for records of the peer that open on the channel
  and, when none has for too long, starts a probe (rule 12), at most once
  per `T`. Asking for a rebuild (rule 1) replaces the channel without asking
  the peer first.
- *A direction stopped by a gap.* When more than `MaxSkip` consecutive
  records of one direction are lost, as in a partition, that direction
  stays stopped ("Gaps"): a Link does not retransmit application records.
  The receiver's count of rule 12 runs for `T` from the first record it
  refuses as too far ahead. The probe it then starts cannot pass, because
  the ready that would answer it travels in the stopped direction and is
  refused like every other record there, and it fails `T / 2` later. The
  pair therefore begins to replace the channel about `1.5 T` after the
  first refusal, and later if the limit of rule 12 holds the probe back.
  Until the new channel is adopted the endpoints keep the old one, the
  other direction keeps delivering, and what is sealed in the stopped
  direction opens nowhere and is counted in no loss report. A rekey that
  completes within that time resumes the direction instead ("Gaps"). An
  endpoint that seeks already when the first such record arrives, because
  probes of its own failed while the path was cut, does not wait for that
  probe: where its seek is `8 T` old the record brings its next request
  forward (rule 13), and a younger seek waits for its next request or
  for that age, whichever comes first, up to `7 T` after its first
  attempt ended where earlier trouble left the request step high. Such a
  pair is back sooner than one whose applications
  did not probe if the handshake of that request succeeds, and later if
  it does not: the request is charged to a request step that the cut left
  at its ceiling, so the next one comes `8 T` to `12 T` after the attempt
  has ended, and a record brings it forward again only when the allowance
  of rule 13 is whole, `8 T` after the first; a request that falls after
  the handshake path is back, made on the delays the endpoint drew
  before, is answered at once. With `r` of one second, `T` of
  thirty and one record a second sealed each way, after a cut of an hour
  whose handshake path comes back 35 seconds after its record path, the
  pair whose applications probed has records flowing both ways again
  after 4 minutes 1 second where no request falls after the handshake path
  is back and after 36 seconds where one does, and the pair whose
  applications did not after 46 seconds, the same as with both paths back
  together. Over the sixteen jitter streams of the implementation's tests,
  a request fell after the handshake path was back on 4 for a cut of both
  directions and on 2 for a cut of one. An application
  that seals nothing new while its endpoint
  reports the channel stalled keeps its direction from running ahead in
  the first place, where the cut is of both directions and what it sealed
  before the first probe failed leaves room. Until its endpoint reports
  that the channel answers again, is replaced or is down, it sends one
  record that it had already sealed again, as the same bytes, at the
  interval at which it would have sealed a new one; that takes no
  sequence number, and a record sent only once is lost in the cut, so
  that nothing of the application's then arrives that the peer could open
  when the path is back. After that
  report it seals what it kept at a pace that the record path keeps in
  order within `MaxSkip`: sealed in one go, the backlog reaches a path
  that reorders as one burst, the records that arrive more than `MaxSkip`
  ahead are refused and lost, and a run of such refusals can stop the
  direction and cost the channel. The first record that opens
  when the path is back asks for a probe, or has a probe that runs then
  resend its echo where the first bound on echoes held its resends back,
  the probe passes, and the
  channel is kept (rule 12), unless a channel attempt of either endpoint
  was in flight when the path came back or starts before the probes have
  passed; and where such an attempt was destroyed unadopted less than `T`
  before an endpoint's probe started, the channel is kept and that
  endpoint's seek ends only with a later probe, as the end of this item
  says. Both endpoints go on asking for handshakes through the cut. An
  attempt that is in flight at that moment, or that starts before the
  probes have passed, reaches the peer and replaces the channel, or ends
  unadopted and holds the probe back meanwhile (rule 12). The requests
  come at delays that double from `r`, so for the first `8 T` or so
  after the first probe failed one attempt follows another within less
  than the `T` a probe can wait for its turn, and a path that comes back
  then is found by an attempt: the channel is seldom kept through a cut
  that short. Later an attempt lasts `T` of the eleven or so between two
  requests. So the channel is kept wherever no attempt of either endpoint
  is in flight when the path comes back and none starts before the
  probes have passed; the exception is the attempt of this item, in
  flight then or started before the probes pass. With the same options,
  where the application that holds sends its record again once a second
  and the path loses nothing once it is back, each schedule below was run
  on 16 jitter streams, each its own sequence of the delays drawn, and on
  every one the channel was kept, with no probe failing and no handshake
  started after the path came back, wherever no attempt was in flight when
  the path came back and none started before the probes had passed: none
  that an endpoint started on its own request delays before any probe had
  failed since. Of the cuts from twenty seconds to ten minutes in steps of
  23 seconds, the channel was kept after 1 to 2 of the 10 shorter
  than four minutes and after 4 to 7 of the 8 of seven minutes or more,
  depending on the stream, and in 0 to 2 of all those cuts an attempt
  started before the probes passed. Of sixty cuts of ten to seventy-six
  minutes, in steps of 67 seconds, an attempt was in flight at the end of
  8 to 13, the channel was kept after
  0 to 2 of those, and on those 16 streams the slowest of those took 2 to
  59 seconds, depending on the stream, until records flowed both ways
  again; an attempt started before the probes passed in 0 to 1
  more, and replaced the channel; in all the others records flowed both
  ways again within 32 seconds of the path coming back. With the record
  sent only in the first second of the hold, the channel was kept after 0
  to 7 of the 47 to 52 of those cuts after which the record sent every
  second kept it. On a path that loses frames, the record sent again, the
  resend it draws and the answers can be lost once the path is back as
  they were in the cut, and a probe that runs then can fail: the endpoint
  reports the channel stalled, and then either a later probe passes, on
  the channel the pair had, or a handshake replaces the channel. With one
  frame in ten lost and the others delayed by 50 to 250 milliseconds once
  the path was back, a probe failed after the path came back in 0 to 6 of
  the sixty cuts with no attempt in the way; the channel was kept after 0
  to 6 of those and replaced after 0 to 2, and kept with no probe failing
  after all the others. On the streams on which such a probe failed, the
  slowest of those cuts took 24 to 207 seconds, depending on the stream,
  until records flowed both ways again. A probe
  that starts less than `T` after an attempt of the endpoint was
  destroyed unadopted does not end the seek when it passes (rule 12).
  Where another record of the peer's opens after that probe, as the echo
  of the peer's own probe does between two applications that hold, the
  next one starts `T` after it. Where none does, the next one waits for
  something to ask for it, such as the application, and for the delay
  that the failed probes left.
- *Delivery.* Nothing acknowledges a record. The count of lost application
  records (see "Driver") is reported to the receiver, at the next rekey,
  and never to the sender; an application that needs delivery acknowledges
  and seals again itself. What a Link reports for that is each record's
  position: for every application record it seals, and for every record
  of the peer's that opens on the current channel (for an adoption, the
  channel adopted), the tag of the channel the record is on and the
  direction, epoch and sequence number of the record's header, which the
  record's authentication covers, so that a record opens at the position
  at which it was sealed (the implementation's `Link.SealNumbered` and
  `LinkOutput.OpenedAt`). The direction is the sealer's, named by the
  roles of the channel's handshake, so one record has one position at both
  ends. Each channel numbers each direction from zero, so positions on two
  channels with equal numbers are told apart only by their tags. A Link
  refuses a tag equal to one it holds, and the tags of two different
  handshakes are equal with probability 2^-64 for ideal outputs, plus the
  derivation's advantage against the premises of section 17 (tags are
  random 64-bit values; a Link refuses only the all-zero tag and one equal
  to a tag it holds). Positions of the two directions of one channel
  differ in their directions. A Driver reports the same position without a
  tag (`Driver.SealNumbered` and `DriverOutput.OpenedAt`).
- *A channel given up while the peer holds it.* A responder whose
  confirmation fails destroys a channel that its initiator may still hold,
  for instance when the path toward the responder was cut just after the
  channel came up. The abandoned record, which the responder sends when the
  channel can still seal one, tells the initiator; if it is lost or not
  sent, the initiator learns from the responder's next handshake. Records the
  initiator sealed on the channel in between open nowhere, and they are not
  counted in any loss report. The same holds for records in flight on a
  channel that is replaced, except that an endpoint with an in-band signer opens
  them for as long as it keeps the replaced channel for receiving: until `T`
  after the latest time after the zero time that it had been given at the
  replacement, which on a clock still before the zero time then is `T` after the
  zero time, and on one that never reaches the zero time never comes (above);
  less where a ninth replaced channel displaces it, and not at all where its
  Driver cannot be used.
- *A party on the path.* A party that can drop or delay frames can make
  confirmations and probes fail, and so make channels be replaced or keep a
  pair without one, as it could by dropping everything. With copies of
  the echoes it dropped it keeps a pair off a common channel while it
  delivers most frames (section 17). Each failure is
  charged to a delay that doubles, which bounds the handshakes, and with
  them the one-time prekeys, it can cause. Nothing that it lets succeed
  takes anything off that charge: not a confirmation at one end, not an
  adoption, not a probe that passes, and not an abandoned record that it
  holds back. Nothing that it can forge does either. A frame with an
  unknown tag starts a probe, within the limit of rule 12, and nothing
  else. A hint to an endpoint that holds a channel and does not seek does
  the same. A hint
  to an endpoint that holds none brings one request forward per `8 T`,
  and never to before the end of the delay that a channel given up
  imposed (rule 13): it shortens the wait after an attempt that was
  destroyed unadopted and takes nothing off what a failed confirmation or
  a failed probe is charged. A record numbered too far ahead on the
  current channel starts a probe like a frame with an unknown tag. At an
  endpoint that has been seeking beside that channel for `8 T`, such a
  record and a hint each bring a request forward as a hint does without
  a channel, on the one allowance that all of them share, and make the
  seek that the next failed probe begins wait until `8 T` after it (rule
  13).

  A request brought forward is a handshake that the delays would have
  made later, so what the party forges adds to what it draws by dropping
  frames. Every handshake answers a request (rule 3), and every request
  is the first of a seek, or follows the delay that the request before it
  drew, or was brought forward. A seek begins on a failed probe or on a
  channel given up, which the steps charge, or on something the
  application did: it asked for a new channel, or it started a rekey that
  left the channel unusable (rule 1), which a party on the path can bring
  about and which costs one handshake for each such rekey, at the pace
  the application rekeys at. With an in-band signer a seek also begins at
  the third aborted rekey in a row, which a party that drops the frames of
  the rekeys brings about, at the identity check and at the key age limit.
  The figures below are for a Link without a signer and count none of
  those. Those aside, three sources feed the handshakes a party draws from
  one endpoint, and they add. The figures are handshakes started by
  one endpoint in `1000 T`, measured with `r` of one second and `T` of
  thirty, the delays drawn as rule 2 says. A figure that changes with the
  delays drawn is given for one run, as about that many, with the least
  and the most of 10 runs in brackets: that run and the others with
  other draws. A bracket says what those runs gave, and more runs can give a
  figure outside it.

  The first is what the request step and the confirmation step admit.
  With every confirmation failing, a channel is given up every `8 T` or
  so: the delays are `8 T` and `4 T` in turn, each drawn up to half as
  long again, and each channel lasts the `T / 2` of its confirmation.
  With the short delays of the first failures that is about 131 (129 to
  133 over the draws). It is more when every other handshake is lost as
  well.
  The channels given up are then more than `8 T` apart, so the
  confirmation step stays at its start and the request after each comes
  at once, and the lost attempt in between is charged to the request
  step: two handshakes in about `11.5 T`, which are an attempt, a delay
  of `8 T` to `12 T` and a confirmation, about 174 (172 to 176 over the
  draws). With every handshake lost
  it is one in about `11 T`, about 97 (93 to 99 over the draws), and
  against a peer that refuses for its
  options one in about `10 T`, the `8 T` to `12 T` that each request
  draws (rule 6), about 101 (97 to 103 over the draws). The second is
  what the probe step admits:
  two failed probes in `13 T`, each of which begins a seek that asks at
  once, 160 with the short delays of the first failures. That figure was
  measured like the others and has no bracket because all 10 runs gave
  it: the delay a failed probe imposes is the probe step itself and is
  not drawn (rule 12). The third is
  the allowance of rule 13, one request brought forward per `8 T`: 125.
  That one was not measured: it is `1000 T` divided by `8 T`.
  The three add up to 459 for one endpoint, and to twice that, 918, for a
  pair whose two endpoints the party works at once. That sum is of two
  rates that were measured, the first of them for one run of draws, and
  one that follows from rule 13. It is not a proven bound: it is what the
  three sources give when each is worked at its own rate, and no schedule
  tried draws more.

  What a party draws of that depends on when it forges. A hint or a
  record that arrives while no request waits for it uses the allowance up
  and moves nothing, so a hint forged every `r` adds nothing to failing
  confirmations and failing probes while every handshake arrives: about
  245 (241 to 253 over the draws) with both failing. A party that loses a
  handshake so that its attempt ends when the allowance is whole, and
  forges the hint at that moment, draws 254 with every confirmation
  failing and every other handshake lost, where without hints it draws
  about 174; 131 with every handshake lost, where it draws about 97; and
  about 202 (198 to 204 over the draws) against a peer that refuses, where
  it draws about 101. Against that peer the hint is forged after the
  refusal of a request that came by itself, when the whole wait is ahead,
  which makes two requests for each delay drawn; a hint forged as soon as
  the allowance is whole moves a request that is at most `4 T` off, and
  draws one request per `8 T`. A forged record far ahead, timed as the
  hint is, does the same beside a channel: 227 with every probe failing
  and every other handshake lost, where without such records it draws
  about 182 (176 to 182 over the draws). A forged hint in the record's
  place draws 215 there: it brings the request forward as the record does,
  and the probe it asks for fails as well, which delays the probe after
  it. The most that any schedule tried draws is about 385 (384 to 385 over
  the draws) from one endpoint, with confirmations and probes failing and
  the hint timed as above, and about 655 from a pair (542 to 671 over the
  draws), 329 and 326, with both endpoints worked. Those are the worst
  found, and nothing shows that no schedule draws more.

  What a probe costs in sequence numbers is bounded by the limit on
  echoes and by the limit of one probe per `T`, and it is more than one
  echo and one ready where the party holds the answers back as well. A
  probe whose ready comes late seals its echo anew every `r` for as long
  as it waits, up to `ceil(T / (2 r))` echoes in all, and one more where
  its count reaches `floor(MaxSkip / 4)` and a record of the peer's draws
  the resend of rule 12, and the peer seals
  a ready for every echo that opens. A frame with an unknown tag at each
  end once per `T`, on a path that holds every frame back by the same
  time, with Ticks at the times that Wake reports, therefore has each end
  seal, within any half-open span `[t, t + T)`, up to
  `2 ceil(T / (2 r))` records, its own echoes and the readies for the
  peer's, which "Options" keeps within `2 floor(MaxSkip / 4)`, and four
  more where the counts reach `floor(MaxSkip / 4)`. Probes start at least
  `T` apart and seal their echoes at their resend times within `T / 2`,
  so such a span overlaps at most two probes of an end, whose resend
  times in it are at most `ceil(T / (2 r))` together; each of the two
  makes the resend that a record of the peer's draws at most once, and
  the peer's echoes, held back alike, arrive in one such span as they
  were sealed in one. A closed span `[t, t + T]` can hold the first
  echoes of two probes that start exactly `T` apart, one more than the
  bound counts. A Tick that runs after the time Wake reported puts the
  resends that follow it later, and a delay that varies moves the
  arrivals of the peer's echoes, so either can put more into a span than
  the bound counts; what keeps a direction within `MaxSkip` is the limit
  of rule 12 on unanswered echoes, which neither changes. With the same
  options, in each of 8 hours with draws of their own, one Tick in sixty
  run 50 to 300 milliseconds late had an end seal at most 33 records
  within one `T`, against the 30 of the bound, and a probe failed in 7 of
  those hours; with Ticks on time and each frame held back by a time drawn from
  7.15 to 7.25 seconds, at most 31, and from 5.5 to 7.5 seconds, at most
  32. With the same options, every frame held
  back 7.2 seconds and such a frame every second at both ends, an idle
  pair seals 3600 records an hour at each end, at most 30 within one
  `T`, where it seals 240 on a path that holds nothing back. No probe of
  that schedule makes the resend: each is answered, and its count stays
  below `floor(MaxSkip / 4)`. With a `MaxSkip` of 60, whose quarter the
  15 echoes of a probe reach, the same schedule seals 3720 records an
  hour at each end, at most 32 within one `T`, of the 34 the bound
  allows: there every other probe makes that resend, since the remainder
  it leaves puts the next probe's unanswered echoes at the half, so a span
  of `T` holds at most one of an end's resends and one ready for the
  peer's. All of them arrive, so
  no direction is stopped by it.

  An honest pair pays for the second condition on such a hint or
  record: an endpoint whose request one brought forward beside a channel,
  and whose next probe fails within `8 T` of it, makes the first request of that
  seek when those `8 T` are over and not at once. With the same options,
  where the peer restarts five seconds after such a request made the
  pair a channel, and cannot start a handshake itself, the pair has a
  working channel 3 minutes 55 seconds after the restart; and where the
  path is cut for 70 seconds instead, 2 minutes 45 seconds after the end
  of that cut. The
  request step, the confirmation step and the probe step come down with
  time only, by half for every `8 T` (rules 2, 9 and 12). The three are
  charged separately, and a party that works more than one of them draws
  from each what that step allows. A failure every `8 T` leaves the
  confirmation step or the probe step where it was, so one failed probe
  and one channel given up per `8 T` get it two handshakes per `8 T` for
  as long as it goes on. At its ceiling either of those two steps allows a
  little more than one failure per `8 T`: the delay of `8 T` that a
  failure imposes there is itself time that halves the step, and the
  delays of the failures that follow are `4 T` and `8 T` in turn. So it
  gets one
  request at once for each seek it causes, and the next request of that
  seek at the step that was reached. An honest pair pays for the same
  rule: an endpoint whose first handshake after trouble is lost waits the
  step that the trouble left, a delay of up to `12 T`, and goes on paying
  until spells of `8 T` without a request due have halved the step, once
  each. An application that knows that the trouble is over starts the step
  over (rule 2). That is the application's own spending, and these rules
  put no limit on it: every time the step is started over during a seek,
  a request follows at once or when the attempt in flight has ended, so
  an application that starts it over after each attempt starts one
  handshake per `T` for as long as it goes on, ten in `10 T`, each at the
  cost of one of the peer's one-time prekeys. It is for something the
  application learned from a source it trusts, such as that the peer's
  one-time prekeys were replenished, once for each thing learned, and
  not for a timer or an event of the Link. The probe step costs an honest
  pair the following, and
  starting the request step over shortens none of it. After an outage in
  which probes failed until the step stood at `8 T`, the next probe waits
  out the delay that the last failure left, up to `8 T` from that failure,
  unless a record of the peer's opens on the channel: that sets the delay
  aside for one probe, which starts as soon as the limit of one per `T`
  allows (rule 12). An endpoint whose peer stays silent gets no such
  probe, and its application's request for one is refused until the delay
  has ended. From then on probes start as the limit of one per `T` allows,
  and one that fails is reported `T / 2` after it started, whatever the
  step holds. What the step decides is how long that failure delays the
  probe after it: `8 T` when it comes less than `8 T` after the last
  failure of the outage, `4 T` when less than `16 T` after it, `2 T` when
  less than `24 T`, `T` when less than `32 T`, and after that no more
  than the limit of one per `T` delays it anyway. A record of the peer's
  sets that delay aside as well. After it stops, the delays
  that it raised bound how long the pair takes to come back: a delay is
  drawn from 1 to 1.5 times a step of at most `8 T`, and it runs from the
  end of the attempt that it follows (rule 2). So a pair whose first
  handshake after it stops is lost comes back within `14 T` of the start of
  that handshake's attempt: the lost attempt, a delay of at most `12 T`,
  and one more attempt. An attempt's `T` runs from the moment the
  application starts the handshake, so the time the application takes
  between the request that follows the delay and the start of that
  handshake adds to it. The same `14 T` holds where a copy of a lost echo
  had a responder that cannot start a handshake adopt a channel its
  initiator gave up (section 17): the initiator's next request comes at
  most `13 T` after the start of the attempt whose echo was copied, or
  sooner where a hint of the responder's brings it forward once the
  initiator has been seeking beside the channel it had for `8 T` (rule
  13), and the attempt it starts lasts at most `T`.
- *A channel that cannot be tested.* An endpoint whose peer has left three
  eighths of `MaxSkip` echoes unanswered on a channel starts a further
  probe on it only after a record of the peer's has opened there, and none
  at all once half of `MaxSkip` are unanswered (rule 12); the
  application's request for one is refused meanwhile. The unanswered
  echoes are counted as rule 12 says: the resends of a probe that passed
  on a late ready are among them, since nothing shows that the peer opened
  them, so an endpoint can stand at either bound after a probe that
  passed. Probes failed on the
  way there, so the endpoint is seeking by then, and the channel is
  replaced when a handshake succeeds. Where no handshake can be started,
  that does not happen. An endpoint at the half then stays as it is, its
  channel up, seeking, and every probe refused, although records open in
  both directions, until the channel's initiator completes a rekey, which
  gives each sending direction a new epoch, or a handshake replaces the
  channel. Meanwhile an application of that endpoint with no handshake to
  start has no call of its own that ends the state (its request for a
  probe is refused, and saying that it cannot start a handshake or
  starting the request step over only makes the endpoint ask and hint
  more often), the endpoint's status is that of any endpoint that is up
  and seeking, and the peer's application is told nothing; an idle hour of
  it, measured once, cost twelve requests and hints at that endpoint and
  twelve probes at the peer, all of which passed, with no handshake, no
  one-time prekey and no record dropped. An application that seals nothing
  new while its endpoint
  reports the channel stalled ("A direction stopped by a gap") would wait
  there for good, so it ends that hold as well when its request for a
  probe is refused for the unanswered echoes while records of the peer's
  open on the channel. Below the half, two endpoints that have both spent three
  eighths and cannot start a handshake each wait for a record of the
  other's: neither probes before it hears the other, and a Link seals
  nothing by itself there. An application that is idle seals one record,
  of any content, to let the pair test the channel again.
- *A peer that holds the keys* can make its own Link useless. It can also
  have this endpoint consume its one-time prekeys as fast as rule 4 admits
  handshakes: 8 per `T / 4`, whatever their purpose. Where one stock of
  prekeys serves several peers, whoever hands them out MUST limit each
  requester; a Link cannot.
- *Durable consumption.* The procedure relies on a one-time prekey being
  consumed at most once (section 16). The salt keeps the keys of two lives
  of a responder apart if that fails, except with negligible probability
  (section 17); it does not make the failure safe.
- *A duplicated endpoint.* Two copies of one endpoint's state, as after a
  process image is cloned, seal under the same keys and sequence numbers.
  This holds for any Channel.
- *Options.* Two endpoints whose options differ never share a channel.
  Options here are those the digest covers; the schedule of rekeys and
  checks is each endpoint's own, and two endpoints that differ in it share
  a channel. The
  responder of each refused handshake is told, and for a new-channel
  handshake so is its initiator, by a refusal that only the responder of
  that handshake could have made; a rekey handshake gets no refusal, and
  its rekey aborts. A recorded handshake from before a correction
  reports a mismatch too, so the report is advice to check a configuration
  and not proof of its present state. Until the correction each endpoint
  goes on asking and spends the other's OTKs at the rate rule 6 gives:
  every `8 T` to `12 T`, and up to twice as often where the other cannot
  start a handshake and its hints arrive, which rule 6 measures at a mean
  of about 18 an hour and at most 23 in any hour with `T` of thirty
  seconds. After it, the endpoint that restarted with corrected options
  asks at once, and the pair has a channel as soon as its handshake is
  answered.
  Where that endpoint cannot start a handshake, its hint brings the
  other's request forward if it arrives while the allowance of rule 13 is
  whole and, where the other still holds the channel it had with the
  endpoint's earlier process, while the seek beside that channel has
  lasted `8 T`: that seek begins, at the latest, when a probe that a
  refused handshake started (rule 5) fails. Where every hint is lost, or
  arrives with the allowance used or that seek younger, the other
  endpoint asks only at its next request, which rule 6 put as far as `12 T`
  after the last refusal, or, where the refusal of its last handshake was
  lost, as far as `13 T` after that handshake was started, unless its
  application starts the request step over (rule 2).
- *Interoperation.* A Link's frames, a Driver's and a Channel's records are
  three formats.

## 14. Record-layer test vectors

The fixed vectors in `record/testdata/kat.json` pin initial rekey-secret
derivation, two chained rekeys (epochs 0 to 1 to 2, the second keyed by the
secret carried out of the first), each with its `rekey_input` and every
intermediate value of the combiner of section 11 (`x`, `c_q`, `c_h`, `t_q`,
`t_h` and `p`), both directional rekey confirmation tags
under two different attempt numbers (3 and 7) and the 40-byte encoding of
the confirmation and of the reply,
three consecutive records per direction and epoch,
root-to-chain derivation, both ratchet labels, header encoding, effective
AAD, and complete sealed records for both directions at epochs 0, 1 and 2.

A record's IV is drawn at random when it is sealed (section 10), so each
vector record states the IV it was sealed under: its `iv` field, and in the
`driver` and `link` blocks, which give whole frames, the 12 bytes after the
record's header. A test seals the vector's record under that IV through a
means of the test alone, one that the package's API does not offer, and
opens the vector's record as any record is opened.

Those counters are all below 256. The `wide_counters` block pins the
encodings where every byte of a counter is set: one record from the
responder at epoch 0x01020304 and sequence number 0x0102030405060708, sealed
under the message key of the stated `chain` (section 10) and the stated `iv`,
with the file's `plaintext` and `caller_aad`; and the confirmation and the
reply derived from the stated `root` and the file's `binding` for that epoch
and attempt 0x0A0B0C0D, each with its 40-byte encoding. The sequence number
is given as a decimal string.

Two further blocks of the same file pin the framing above a Channel, from
the same fixed root and binding. The `driver` block pins the Driver's record
associated data under a non-empty `ChannelAAD`, an application-data frame in
each direction, a record of an unassigned type, the opener of epoch 1 with its
count, the two control frames, an in-band offer in the 6331 bytes that `Marshal`
gives (`inband_offer_wire`), and that offer and its answer as the Driver's
in-band frames of kinds 0x04 and 0x05, 6332 bytes each. The `link` block pins
the options digest for the default limits and for another set, each without and
with an in-band signer (`digest`, `digest_with_signer`), the associated data a
Link gives its Driver, the channel tag as the first eight bytes of its export,
the salted root from a fixed `LinkRoot` and salt, the answer frame with its
salt, the echo, ready, application-data and abandoned records as tagged frames,
the refusal code and its frame, a tagged control frame, and the two in-band
frames of the `driver` block as tagged frames, 6340 bytes each. The three
exports a Link takes from a Session, and the two purpose records (the one-byte
record sealed for a new channel, and the Link's 57-byte record sealed for a
rekey with a channel tag), are pinned by the root package's vectors, because
only a Session can produce them; the record package checks its labels and its
record layout against those. Each vector is checked in both directions where the
format has two: the code under test must produce the fixed bytes and, given
them, reach the outcome this document specifies for that vector, which for the
record of an unassigned type is the report of section 12 (`ErrDriverRecord`).
The tests then alter each kind of field and require the refusal sections 10 to
13 specify. Three vectors of the `link` block, which pin the framing only, are
the exception: the tagged control frame and the two tagged in-band frames are
produced and compared with the fixed bytes, and are not passed to a Link, for
the reason given below; the Driver's frames they carry are accepted by a Driver
as the `driver` block's are.

Every sealed vector follows from the values in the file and this document.
The Channel records are sealed from `initial_root` and the roots of the
`epochs` block, with `plaintext` and `caller_aad`. The Driver's records use
the same roots and plaintext under the `record_aad` of the `driver` block:
the two application-data frames are sequence number 0 of epoch 0 in each
direction, the record of an unassigned type is type 0x09 with the payload
`"x"` at sequence number 1 from the responder, and the opener is sequence
number 0 of epoch 1 from the initiator. The two control frames carry the
confirmation and the reply of the first entry of `rekeys`. The Link's
records are all of epoch 0 and are sealed from `epoch_root`, the salted
root of `link_root` and `salt`, under the `record_aad` of the second entry
of `options`, not the first: the answer, the ready and the abandoned record
are sequence numbers 0, 1 and 2 from the responder, the echo and the
application-data record 0 and 1 from the initiator, the echo and the
ready carry `echo_nonce`, and the application-data record's plaintext is
the file's `plaintext` field. The tagged control frame is the Driver's
confirmation frame behind `channel_tag`. The offer and the answer of the in-band
frames are those of the first case of the `inband` block below, each its core,
its signature and its admission tag; the Driver's frames put the frame kind
before them, and the Link's put `channel_tag` before the Driver's. Like the
tagged control frame, the Link's in-band frames pin the framing: their messages
are those of the channel of `initial_root`, and not of the Link's channel, under
whose admission key they would not pass.

The `inband` block pins the in-band rekey of section 11 in two cases, one
out of epoch 0 at attempt 1 and one out of epoch 0x01020304 at attempt
0x0A0B0C0D, each from fixed X25519 scalars, a fixed ML-KEM-1024 key seed
and fixed encapsulation randomness. A case states the root the channel is
keyed with and the channel instance identifier derived from it, the root
and the rekey secret of the current epoch and that epoch's admission key,
the two cores, the two identities, the message each signature covers and
the two signatures, the two admission tags, both shared secrets, the
transcript hash, the rekey input, and the next epoch's root, rekey secret
and admission key. The signatures are made by deterministic signing, which
is for vectors alone (section 3); the ML-DSA-87 parts of the identities
and of the signatures are pinned in `record/testdata/inband-mldsa.json`.
The `link` block also states the channel instance identifier of its
salted root. The tests derive every value of a case and compare whole
messages with those the code makes under a signer that returns the case's
signatures for the case's inputs and refuses any other; other tests alter
the fields of a message and require the refusal that section 11
specifies.

Section 18 says how the vectors were produced and what no fixed vector pins.

## 15. Wire format

All records begin with `version || kind`, each one byte. Version is `0x01`.

Kinds:

- Bundle: `0x01`
- InitialMessage: `0x02`
- OneTimePreKey: `0x03`
- Envelope: `0x04`

A field written `LP(x)` is a string: `uint16be(len(x)) || x`, as defined in
section 2. A field written `x(n)` is exactly `n` raw bytes with no length
prefix. Party ids and `AppInfo` are strings of 1 to 255 bytes of valid UTF-8
(section 2); in the
initial message of an envelope, `AppInfo` is the prefixed value of section 9.
An encoder MUST refuse to write a party id or an `AppInfo` that is not valid
UTF-8, and a decoder MUST refuse an encoding that carries one.
`OTKID` and `SPKID` are strings too: the 32 lowercase hexadecimal ASCII
characters of the identifier, so each occupies 34 bytes on the wire, and it
is those 32 ASCII bytes, not a 16-byte binary value, that enter `OTKInput` and
`HC`. `SPKID` is derived from `SPKInput`; neither identifier is a field of
`SPKInput`.

Bundle, `7391 + len(ID_B)` bytes:

```text
01 01 || LP(ID_B) || IK_B(2656) || SPK_B(32) || SPKSignature(4691)
      || uint64be(unix_seconds(Timestamp))
```

The last field is the signed number of section 4 in two's complement. A
decoder accepts all eight bytes as they are; which timestamps a verifier
takes is section 4's.

OneTimePreKey, 6361 bytes:

```text
01 03 || LP(OTKID) || LP(SPKID) || OTK_B(32) || MLKEM_OTK_B(1568)
      || OTKSignature(4691)
```

InitialMessage, `9023 + len(ID_A) + len(ID_B) + len(AppInfo)` bytes:

```text
01 02 || LP(ID_A) || LP(ID_B) || LP(AppInfo) || IK_A(2656) || EK_A(32)
      || LP(OTKID) || LP(SPKID) || KEM_CT(1568) || InitiatorSignature(4691)
```

Envelope, `38 + len(InitialMessage) + len(Plaintext)` bytes, where
`InitialMessage` is the complete encoding above including its two header
bytes, and `Ciphertext` is the AES-256-GCM output, 16 bytes longer than the
plaintext:

```text
01 04 || uint32be(len(InitialMessage)) || InitialMessage
      || Nonce(12) || uint32be(len(Ciphertext)) || Ciphertext
```

The `InitialMessage` inside an envelope has the layout above and no field of
its own. Its `InitiatorSignature(4691)` is the signature of section 9, over
`HC`, `Nonce`, the associated data and `Ciphertext`. The decoder checks
canonical framing and the verifier authenticates that content. A valid
randomized signature may change while all signed content remains identical.
The associated data is not on the wire. The 32-bit length of `Ciphertext`
bounds `Plaintext` at 2^32 - 17 bytes, and section 9 bounds the associated
data at 2^32 - 24 bytes; both bounds are lower where lengths are signed
32-bit integers (section 9).

Decoders reject wrong kinds and versions, truncation, an empty party id or
`AppInfo`, a string longer than its limit, a string that is not valid
UTF-8, an `OTKID` or `SPKID` that is not
exactly 32 lowercase hexadecimal characters, an envelope ciphertext shorter
than 16 bytes, and trailing bytes, each as a fault of the encoding
(`ErrWire`). The decoder of an envelope also rejects an initial message
whose `AppInfo` is not that of an envelope (section 9): the reserved prefix
followed by a value that is not empty and does not begin with the prefix
again. That initial message is well encoded and is refused as malformed
(`ErrInvalidMessage`). The decoder makes that check as soon as the initial
message is decoded, before it reads the nonce and the ciphertext: an
envelope whose initial message has such an `AppInfo` is refused with
`ErrInvalidMessage` whatever follows it, a remainder that is truncated or
has trailing bytes included. An encoder refuses to produce such an
envelope. Decoders do not perform signature or trust verification.

## 16. Persistence and atomic consumption

`OneTimePreKeyStore` is authoritative security state:

```text
Lookup(id) -> signed public record
TakeAndTombstone(id, expectedDigest) -> matching private pair
```

`TakeAndTombstone` MUST atomically compare the digest, remove the private
record, persist a non-expiring tombstone, and only then return ownership. Of
concurrent calls for one id it MUST return the pair to at most one. A crash
MUST NOT make the private pair available after the call could have returned
it.

Consumption is final wherever the store's data lives. Once a private pair
has been returned by `TakeAndTombstone`, or tombstoned without being
returned, as when its epoch is retired, a copy of it MUST NOT remain
readable in any backup, replica, log or snapshot of the store. Where such
copies cannot be removed, they MUST be encrypted under a key that is
destroyed when the pair is consumed. "At most one" is a property of the
store as a whole and not of each replica: across every replica of one
store, a pair MUST be returned to at most one caller. The forward secrecy
that section 17 states for a first message depends on all three.

The requirements of this section on the one-time-prekey store and the
backend (atomic, durable consumption; rejection of an id already active or
tombstoned at publication; the completed-batch record of a batch ID;
delisting at a rotation and the ordering of retirement against a take;
the persistence of the signed-prekey timestamp floor), on backups,
replicas, logs, snapshots, restores, the directory boundary and the
signing clock, except the
refusals of an epoch or a floor ahead of the system clock and of an epoch
at or below the floor, which the prekey package's Manager makes (below),
the requirement of section 13 that the
trips of a new channel fit in `T`, and the requirements of section 17 that
an identity key be dedicated to this suite and that a process run with
`GODEBUG=fips140=only` not also run with `cryptocustomrand=1` bind the
deployment and its storage, not this library. The requirements of section
9 on the retransmission cache of failed pending sessions and on the rate of
resent replies, and the bound on the grace window below, bind the application in
the same way: the library keeps no such cache, resends no reply and sets
no grace limit. The in-memory store of `internal/reference`
shows the interface and its atomic boundaries; it is not durable, has no
replica or backup, and does not exercise them.

The raw store operation learns whether a named OTK id is active. `Accept`
deliberately maps definite pre-signature absence and invalid initiator
signatures to the same `ErrAuthentication` value and fixed text. An early
OTK-state rejection builds `HC` around a placeholder OTK record of the same
size (the message's identifiers, all-zero public keys) and runs the same
composite signature verification under the message's identity, discarding
the result. Both paths build a representative and verify its ML-DSA-87 and
Ed25519 components for a valid identity and correctly sized signature.
Store access, transcript bytes and verifier execution time can differ.
The API makes no constant-time guarantee for these paths. A genuine
backend failure is `ErrStore` with opaque
display text; only `context.Canceled` and `context.DeadlineExceeded` remain
visible through `errors.Is`, and the text of that context error is the
only text of the cause that follows. Backend-specific sentinels, including the
error used for a digest-CAS mismatch, are not exposed through the protocol API.
If `TakeAndTombstone` committed but reported an error, a
retry encounters the tombstone and returns `ErrAuthentication`; recovery then
requires a fresh initiation and OTK. OTK ids remain public capabilities;
deployments that consider the directory/store metadata sensitive MUST protect
or rate-limit that boundary, including timing observations.

What a deployment stores of a signed prekey or a one-time prekey includes
the `Context` and the `ID_B` it was signed for. Both are valid UTF-8
(section 2), so a store MAY keep them in a text encoding and reads back the
bytes that were signed. An implementation that restores a key, or the
`Context` and the `ID_B` kept beside the timestamp floor (below), from
stored values MUST refuse a `Context` or an `ID_B` that is not valid UTF-8,
as it refuses an empty or overlong one. That refusal is of the bytes the
implementation is handed. A text decoder that puts U+FFFD in place of bytes
it cannot decode, as some JSON libraries do, hands over another identifier,
a valid one, for a stored form that was damaged: the damage is then not
refused as text, and shows as a signature or a key that does not match.

Restoring a snapshot, replica or backup MUST merge in newer tombstones rather
than replace them. The library cannot detect rollback in an implementation of
this interface, and section 17 says what a rollback costs: the handshake
and the records that followed it are accepted again, a replay across two
lives of the responder, which for a Channel or a Driver built on the
handshake only a Link's salt prevents. An OTK tombstone
MUST NOT be compacted unless no possible rollback source can restore the
corresponding private record.

Publication MUST reject an OTK id that is already active or tombstoned. The
generator uses random 128-bit ids and rejects duplicates within one generated
batch, but only the authoritative store can enforce uniqueness across batches,
replicas, backups and restored state.

An atomic replenishment batch has a stable 48-byte `BatchID` over its epoch and
ordered signed OTK records:

```text
BatchID = SHA-384("ake-replenishment-batch-v1" ||
                  uint64be(len(SPKID)) || SPKID ||
                  uint64be(n) || OTKDigest_1 || ... || OTKDigest_n)
```

`SPKID` is the identifier of the epoch as its 32 ASCII characters, `n` is
the number of records in the batch, and `OTKDigest_i` is the CAS digest of
section 5 for the i-th record, in the order of the batch. A batch of no
records is valid input: with `n = 0` the hashed bytes end at `uint64be(0)`.
The value never
leaves the party that computes it and its backend, so no peer has to
reproduce it. Before returning success, the backend MUST durably
record that ID as completed. It MUST check that record before checking the
batch's individual OTK ids on retry, and return success without republishing
keys even if an OTK from the batch has since been consumed. After an ambiguous
result the caller MAY retry the exact batch, or abandon only its local private
copy; abandonment does not call the backend or undo a committed batch. A
completed `BatchID` record MAY be deleted after its epoch is retired, because
replenishment of a retired epoch MUST fail.

An OTK is bound to one SPK epoch. SPK rotation needs a new published OTK
inventory. Publishing the replacement epoch MUST atomically delist OTKs that
are not in its new public inventory. The grace epoch, which is the previous
SPK and its reserved OTKs, MUST NOT be retained beyond a bounded grace
window. That requirement binds the application: the library keeps the grace
epoch until the application retires it and sets no limit of its own, so
nothing in it enforces the bound. Retirement
and `TakeAndTombstone` MUST be ordered by the backend: once retirement
commits, a take that linearizes later MUST fail, including for a previously
reserved OTK. The backend MUST also persist a signed-prekey timestamp floor
after the last current epoch is removed; a restored manager rejects a new
epoch at or below that floor. A backend MAY keep the `Context` and the
`ID_B` of its epochs beside that floor: a manager restored with them and
no current epoch rejects a new epoch signed for another context or party,
as one with a current epoch does, and one restored with the floor alone
signs its next epoch for whatever context and party it is given. The two
are optional and are given together or not at all: the prekey package's
`RestoreManager` refuses one given without the other with `ErrRestoreState`,
as it refuses a current epoch signed for another context or party than the
two it is given. A signed-prekey epoch offered to a manager for staging, a
restored current epoch, or a restored floor more than five minutes ahead of
the system clock MUST be rejected before it can advance the durable floor.
The two times are compared in whole seconds, and one exactly five minutes
ahead is accepted. The prekey package's Manager makes this check itself,
reading the time from its clock, which is the system clock unless the
application gives it another. Deployments MUST keep the signing clock
monotonic and bounded. Once a forward clock jump publishes an epoch and
advances the floor, later wall clock correction cannot lower that rollback
boundary; rotation remains blocked until time catches up or an explicit
identity-recovery procedure replaces the state.

## 17. Security claims and qualifications

For authentication of signed content, the application pins the entire
public identity to the expected party. Both signatures must verify on the
same ake-specific composite representative. Without a collision in the
representative, an adversary that produces an accepted input absent from the
identity's honest
signing log must supply a valid signature from both components; for each
component whose seed was not disclosed, doing so requires a forgery under its
dedicated, independently generated key. This argument assumes existential
unforgeability under chosen-message attack (EUF-CMA) for at least one
component and collision resistance of SHA-512 and any transcript hashes in
the signed input. Against a quantum attacker the signature assumption rests
on ML-DSA-87. An already signed input may have more than one valid witness.

The confidentiality assumptions include two-sided strong Diffie-Hellman
hardness for X25519 with the enforced input checks, ML-KEM-1024 IND-CCA
security, and HKDF [HKDF] acting as a robust hybrid combiner when either its complete
X25519 input stays unpredictable or its ML-KEM input stays pseudorandom. The
combiner argument is the one studied for hybrid KEMs and key exchange
[KEMCOMB] [HYBRID]. It places both secrets in the HKDF input keying material
under a public salt, so it does not rely on treating a secret salt as a
dual-PRF input. The principal argument where an X25519 input carries the
claim is made in the random-oracle model for the handshake's HKDF. Reading
that argument for the concrete HKDF is a heuristic step. As a separate
conditional alternative for the core root and its directly derived
Session-record and unused-export leaves, [AKE-COMP] gives an indexed
concrete-HKDF reduction. For each predeclared DH route, family and
first-derivation candidate it assumes pseudorandomness of the first SHA-384
compression state on four possibly unresolved X25519 outputs, then a
secret-state compression PRF, the outer DPRF restriction and EXPAND. It
combines those terms with the predeclared retained PQ-family terms and sums
the primitive and terminal losses over the candidates. The first of
those premises is protocol-specific and is not derived from ordinary HMAC
PRF, ordinary PRF-ODH or SDH-X25519. Downstream results remain in their
stated random-oracle model unless they explicitly invoke this alternative.
Where the claim fixes in advance that the ML-KEM input
carries it, the argument is made for the concrete HKDF without random
oracles, under a PRF assumption on the SHA-384 compression function keyed
through 256 secret bits in the final 1024-bit inner block and 384 bits
in the final outer block, with the remaining bits fixed by SHA-384 padding.
The outer step is an exact one-point truncation of the padded
swapped-compression premise of [DUALPRF]. The inner step uses a related-key
map whose 128-bit length field encodes a 2304-bit message length. Security of
those concrete restricted-key maps, including the post-quantum form where
claimed, remains an assumption. The primary claim that holds whichever of the
two inputs stays hidden, without fixing which one in advance, is made in the
random-oracle model; the indexed concrete alternative above covers the
core-root and named Session-leaf consequences under its additional premises.
The handshake shape follows X3DH [X3DH] and PQXDH [PQXDH]. [PQXDH-FV]
analyzes PQXDH, which has different transcripts, signatures and labels.
The assumptions for this protocol also include AES-GCM
security under nonce uniqueness, sound identity trust, correct endpoint
implementation, cryptographic randomness, and durable single-use OTK state.
Randomness means the system's generator. Except for the statement XMSS seeds
described below, Go's cryptographic module draws every key, each production
ML-DSA signature's hedging randomness, each
ML-KEM encapsulation's randomness and each AES-GCM record's nonce from its
own generator (its SP 800-90A DRBG in FIPS mode, the operating system's
generator otherwise). `crypto/mldsa` generates the ML-DSA-87 keys and
randomizes production signatures, `crypto/ed25519` generates the Ed25519
keys, `crypto/ecdh` the independent X25519 keys, `crypto/mlkem` the ML-KEM
keys and encapsulations, and `cipher.NewGCMWithRandomNonce` supplies the
record nonces. Under `GODEBUG=cryptocustomrand=1`, `crypto/ed25519` and
`crypto/ecdh` read the current `crypto/rand.Reader` for key generation
subject to FIPS enforcement. Statement-key preparation fills its initial
evolving state, randomizer key and public seed directly into caller-owned
arrays from a separate capture of Go's default cryptographic reader. It
recognizes the Go 1.27 default's concrete type and fails closed if an earlier
package replaced the reader or a future toolchain changes that type. This
avoids a throwaway expanded-key object retaining another period-zero copy; a
later assignment to `crypto/rand.Reader` cannot redirect the capture. The
statement API refuses before drawing them while FIPS 140-only enforcement is
active. The other
values the implementation draws are public. Each one-time prekey identifier, and a
Link's salts and its confirmation, probe and attempt nonces, come from the
reader that `crypto/rand.Reader` held when the package that draws them was
initialised: an assignment to that variable made earlier, by a dependency
or by a package initialised before it, is followed, and one made later is
not. A Link's timer jitter comes from `LinkOptions.Rand` when it is given and
supplies the eight bytes a draw takes with no error, or with `io.EOF` itself
on the final read; otherwise it comes from that captured reader. FIPS 140-only
mode checks none of these public values. A generator
that is replaced or weakened for the whole process, beneath it or by such
an earlier assignment, or a reader put in `crypto/rand.Reader` under
`cryptocustomrand=1`, is outside what the claims below cover. A process
run with `GODEBUG=fips140=only` MUST NOT also run with
`cryptocustomrand=1`. In this combination X25519 key generation uses
`crypto/rand.Reader` outside enforcement and Go 1.27 refuses Ed25519 key
generation with a replacement reader. The implementation retries an all-zero
raw X25519 private-key draw because the persisted prekey forms reserve that
encoding for an erased scalar; after a bounded number of such draws generation
fails instead of producing a value that restoration would refuse. Under independent uniform draws the eight-draw exhaustion probability per generation is 2^-2048. Coupling the first raw draw to the ideal uniform seed in [AKE-COMP] changes an event probability by at most nX × 2^-256 over nX honest X25519 generations. A difference of two event probabilities can incur this loss in each experiment.

Each identity component MUST be dedicated to this suite and its designated
purpose. The ML-DSA-87 public component must parse in its fixed FIPS 204
encoding and the suite rejects an encoding whose t1 part is all zero, which
includes the all-zero encoding: under t1 = 0 verification needs no secret,
so anyone can sign under such a key. The X25519 component
must pass the checks in section 7. Ed25519 component verification is
stricter than RFC 8032 requires and MUST NOT be replaced by a ZIP-215-style
verifier: the implementation rejects non-canonical and non-prime-order
identity encodings before signature verification. RFC 8032 section 5.1.7
lets a verifier check either of two equations, and this construction fixes
which. It also refuses two things RFC 8032 accepts: a key that is not a
point of order exactly `L`, and an `R` of small order.

`L` is the order of the base point `B`,
`2^252 + 27742317777372353535851937790883648493`, and `p` is `2^255 - 19`.
An Ed25519 point, a key `A` or an `R`, is canonically encoded when its 32
bytes are the ones that encoding the decoded point gives back. That is two
conditions on the RFC 8032 encoding: the y-coordinate, the low 255 bits
read as a little-endian number, is below `p`; and an encoding with `x = 0`
and the sign bit, bit 255, set is refused. Section 7 defines the same word
for an X25519 value, which is another encoding.

The points of small order are the eight whose order divides 8. Their
canonical encodings are:

```text
order 1   01000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
order 2   ecffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff7f
order 4   00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000
order 4   00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000080
order 8   26e8958f c2b227b0 45c3f489 f2ef98f0 d5dfac05 d3c63339 b1380288 6d53fc05
order 8   26e8958f c2b227b0 45c3f489 f2ef98f0 d5dfac05 d3c63339 b1380288 6d53fc85
order 8   c7176a70 3d4dd84f ba3c0b76 0d10670f 2a2053fa 2c39ccc6 4ec7fd77 92ac037a
order 8   c7176a70 3d4dd84f ba3c0b76 0d10670f 2a2053fa 2c39ccc6 4ec7fd77 92ac03fa
```

The first is the identity point.

An Ed25519 identity component `A` is accepted only if it is canonically encoded and is a
point of order exactly `L`: `[L]A` is the identity point and `A` is not.
The test `[L]A = identity` alone is not the rule, because the identity
point passes it. Each of the eight points of small order is refused as a
key, the identity point among them, and so is every sum of a point of
order `L` and a point of small order other than the identity. An
implementation MUST make this check before it looks at a signature under
the key.

An Ed25519 signature component `(R, S)` on the representative `M` under a key `A` is accepted only if
`A` passes that check, `R` is canonically encoded and is not a point of
small order, `S`, read as a little-endian number, is below `L`, and
`[S]B = R + [k]A` holds without multiplying by the cofactor,
where `k` is `SHA-512(R || A || M)` reduced modulo `L`. A
signature that only the equation with the cofactor accepts is refused. So is
one whose `R` is any of the eight points of small order, the identity point
among them. Under a prime-order `A` that equation holds for such an `R` only
when `R` is the identity point, encoded as `01` followed by 31 zero bytes,
and `S = k*a` for the secret scalar `a`: only the holder of the signing key
can produce it, so it is not a forgery, but verifiers that otherwise agree
with this rule differ on it, and refusing it keeps what is accepted here
within what each of them accepts. The vector file
`testdata/kat-signatures.json`, which the root package's
`signature_vectors_test.go` reads, holds strict Ed25519 component vectors
on three fixed messages, with a positive case and inputs that pin each
refusal: `cofactored_only`, `non_canonical_r`,
`high_s`, `small_order_r`, `order8_r_signature` under `order8_r_key`, and
five keys that are refused, each with a
signature that satisfies every other condition under it: `mixed_key` with
`mixed_signature`, `small_order_key` with `small_order_key_signature`,
`order8_key` with `order8_key_signature`, `sign_bit_key` with
`sign_bit_key_signature`, and `high_y_key` with `high_y_key_signature`.
`small_order_key` is the identity
point and `order8_key` a point of order 8. The signatures under those two
are `R = [s]B`, `S = s` for a number `s` that anyone can choose: `[k]A` is
the identity point there, so the equation holds without any secret, and a
verifier that accepted either key would accept a forgery. `sign_bit_key`
and `high_y_key` fail the two conditions of a canonical encoding, one each,
on the identity point: `01`, 30 zero bytes and `80`, which has the sign bit
set where `x = 0`, and the 32 bytes of `p + 1`, a y-coordinate that is not
below `p`. A decoder that does not apply the conditions reads both as the
identity point, and the signature under each is made as under
`small_order_key`. `small_order_r` has the identity point as `R`, and
`order8_r_signature` has a point of order 8. Its key, `order8_r_key`, is the
sum of a point of order `L` and that point, since under a key of order `L`
no small-order `R` but the identity point satisfies the equation; the key
is refused as a key as well, so this vector reaches the rule about `R` only
where a verifier applies that rule apart from the rule about the key.
Another implementation MUST give the same answers.

Some of those refusals are not separated from another rule by any vector.
Of the 40 strings of 32 bytes that fail a condition of the canonical
encoding, 26 decode to a point when the conditions are not applied: 6 to a
point of small order, and 20 to the sum of a point of order `L` and a point
of small order other than the identity. None decodes to a point of order
`L`. A verifier that decodes any encoding and then tests the order of the
point therefore refuses every key that is not canonically encoded, for its
order: among the verifiers that refuse `small_order_key`, `sign_bit_key`
and `high_y_key` are accepted only by a verifier that does not require the
canonical encoding and refuses the identity point (or the small-order
points) by comparing the key's bytes with their canonical encodings rather
than the decoded point. No
vector separates the two conditions of a canonical key from the rule about
its order in any other verifier, and none can. `non_canonical_r` has for
`R` the identity point written as `p + 1`: a verifier that requires a
canonical `R` refuses it, and so does one that decodes any `R` and refuses
a point of small order, so the vector pins that one of the two is done and
not which. No vector has an `R` that is not canonically encoded and not of
small order. Such an `R` is one of the 20 encodings above, and a signature
that satisfies the equation with it takes a discrete logarithm to make.

In a v1 handshake the message to either signature component is the ake-specific composite
representative of the AKE input (section 3). The three fixed Ed25519 message
sets exercise the point and scalar checks in isolation. End-to-end tests
also change each component in a full composite signature on a bundle, OTK,
initial message and envelope.

The computational argument [AKE-COMP] states the assumptions above as named
premises, and its assumption map says which claim rests on which. For the
signing keys the premise is content-origin unforgeability as described above.
For a hidden uniform 32-byte record or Link root, zero-salt Extract gives a
48-byte PRK. Its pseudorandomness follows conditionally from two restrictions
on SHA-384 compression. The inner hashes the 128-byte HMAC inner pad followed
by the root, with a final bit length of 1280. The outer hashes the 128-byte
outer pad followed by the 48-byte inner digest, with a final bit length of
1408. In each hop the truncated output at the public pad state on a padded
uniform hidden input is assumed computationally indistinguishable from
random, jointly for the number of independent roots used. The outer
restriction is also used in the handshake. The handshake inner restriction
has a different length field. The two gaps add, followed by a separate
one-block expansion gap shared across the labels for each root. Replays
and duplicate holders reuse that root's PRK. An exposed root permits public
recomputation. Ordinary secret-key HMAC security alone gives no bound for
this public-salt step.
The independent X25519 keys enter the two-sided strong Diffie-Hellman
assumption for this protocol's exact use, including twist inputs. The
classical routes of the handshake use a random-oracle model for the
handshake's HKDF. The results for exports, the record layer and Link build
on the handshake in that model. [AKE-COMP] also gives a separate indexed,
conditional concrete-HKDF reduction for the core root and its direct
Session-record and unused-export leaves. That alternative assumes a
two-sided four-word X25519/SHA-384 vector-compression game, a secret-state
compression PRF, the outer DPRF restriction and EXPAND, and does not derive
the vector premise from ordinary PRF-ODH or SDH-X25519. A claim that fixes the
post-quantum route in advance, and the harvest-now-decrypt-later claim for the
first record, use no random oracle: they rest on DPRF-SHA384, a PRF assumption
on the SHA-384 compression function keyed through its message block. Its outer
map is an exact one-point restriction of [DUALPRF], while its inner map has
the construction's different preceding-block length. Security of the
concrete maps is assumed rather than established by [DUALPRF].
It has a classical form and a post-quantum form. In the post-quantum form
the attacker is quantum but sends its queries to the keyed function
classically, and it evaluates the public compression function itself
without restriction, including on quantum superpositions of inputs. A
rekey rests on HMAC-PRF and HASH and its confirmation tags on a PRF
  premise, and the separation of two lives of a Link responder on a
  protocol-specific fixed-family Link-base replacement premise. ML-KEM-1024,
the symmetric primitives and the one-time-prekey store are the KEM, EXPAND,
HASH, AEAD and STORE premises. Section 18 says in which form the CryptoVerif
games take these premises; some of those forms are stronger than the
premises above.

Under those assumptions, the construction is intended to provide asynchronous
authentication and forward-secrecy properties analogous to those of X3DH and
PQXDH:

- B is authenticated to A by the trusted identity's signatures on SPK and OTK.
- This authentication is implicit until A authenticates and opens B's first
  reply; sending the initial ciphertext alone does not confirm B is online.
- A is explicitly authenticated to B by `InitiatorSignature` before OTK
  consumption. Among the ProVerif models of a session's handshake, one
  query states this: `formal/proverif/unconfirmed.pv` query 2, whose
  receiver records its event after the signature check and before any
  record, in a model with one receiver session in which the receiver's
  identity key and every prekey secret are disclosed and the initiator
  starts sessions toward any peer the attacker names. The agreement queries
  of `formal/proverif/auth.pv` (4, 5 and 8) place the receiver's event
  after its first record has opened, so what they state is agreement for a
  handshake whose first record opened, not authentication by the signature
  alone. That a forged
  handshake is refused before the store is asked to consume is checked on
  the implementation
  (`conformance`: `TestForgedHandshakeRejectedBeforeOTKConsumption`).
  In the computational setting the CryptoVerif authentication game of
  section 18 proves signed-content origin, for many identities, signed
  prekeys and one-time prekeys, at the responder's repeatable signature
  check. It separately proves injective origin for the one successful
  consumer of an OTK. Both events precede the first record opening, which
  the game does not model. Each run
  discloses the independent X25519 seed and one signing seed. The other
  signing component supplies the content-origin assumption. Honest
  initiators also sign commitments naming responders outside the trusted set.
- The recipient of an Envelope (section 9) consumes an OTK only for an
  envelope whose content the holder of both signing components of `IK_A`
  signed for this
  recipient, `Context` and `AppInfo`, including the handshake, nonce,
  associated data and ciphertext. Under the signed-content assumption and
  collision resistance of SHA-384 for the record and associated-data
  digests, a party unable to make the composite signature of any accepted
  identity cannot deliver altered content that spends the OTK. A different
  valid witness for the very same
  content is an equivalent delivery and may spend the OTK first. The
  symbolic consumption queries in `formal/proverif/envelope.pv` concern
  content origin with the sender’s ML-DSA or Ed25519 signing seed disclosed before signing. A separate reachability guard covers each choice. Implementation tests cover changed content, invalid
  witnesses and the one-time effect of equivalent deliveries.
- An envelope's handshake is not accepted as a session's and a session's is
  not opened as an envelope: the reserved `AppInfo` prefix and the two
  signature inputs each refuse it before OTK consumption (section 9).
  `formal/proverif/envelopecross.pv` has a query for each direction in the
  symbolic setting, and the two do not state the same thing. For a session's
  handshake presented as an envelope, query 2 states that the recipient
  consumes no OTK. For an envelope's handshake presented as a session,
  query 1 states that it never opens as a session; the session role of the
  models has no event between the signature check and the opening of the
  first record, so the query does not place the refusal before
  consumption. That it comes before consumption in that direction rests on
  the implementation's test
  `TestEnvelopeSignatureAndSessionSignatureDoNotVerifyAsEachOther`.
- Signed-prekey compromise alone does not impersonate A because it cannot forge
  A's signature.
- Later compromise of identity and SPK private keys does not recover an honest
  accepted first message once both one-time X25519 and ML-KEM private keys are
  erased and irrecoverable. That depends on the one-time-prekey store
  meeting section 16: no readable copy of a consumed pair in any backup,
  replica, log or snapshot, and one taker across all of its replicas. The
  compromise meant is of keys at rest: the identity keys, the signed
  prekey and the one-time-prekey store. A read of an endpoint's memory is
  not covered. Until the runtime reclaims it, that memory can hold the
  ephemeral and one-time X25519 scalars, the encapsulation's randomness,
  the shared secrets, the pseudorandom key and `SK` (the qualification on
  erasure below), and the claim needs every one of them unread.
- Recorded traffic retains hybrid confidentiality if either the complete
  X25519 contribution or ML-KEM-1024 remains secure. Against an attacker that
  interacts classically while the handshake is established, then gets no
  further oracle access and breaks X25519 by offline quantum computation, the
  computational argument [AKE-COMP] proves this for the initiator's first
  record only. For
  exports and for the records of a Channel, a Driver and a Link it proves
  it against a classical attacker who is given the X25519 secrets, and not
  against a quantum one.
- A record rekey's next epoch remains secret if either its carried rekey
  secret or the fresh Session export remains secret; both inputs must be
  compromised to derive that epoch.
- An in-band rekey (section 11) is a record rekey whose second input is the
  rekey input of its exchange in place of a Session export, derived from
  the ML-KEM-1024 and the X25519 shared secret of the exchange together.
  Its offer is signed with the channel initiator's identity key and its
  answer with the channel responder's, and each end verifies the other's
  signature against the identity key that the channel's founding handshake
  authenticated. A party that holds the state of a Channel and neither identity
  key, and cannot use either endpoint's in-band signer, therefore cannot
  originate a signed core: no offer or answer is accepted whose core the
  identity it is verified against did not sign, in that role, for that binding
  and that channel instance. Such a party can drop, delay and replay the genuine
  messages. The statement is about the signed cores and not about the exact
  bytes of a message. The signature assumption above allows another valid
  signature on content that was already signed, and such a party can compute the
  admission tag, so it may be able to present a core that its owner signed under
  signature bytes the owner did not send. That gives it nothing beyond dropping,
  delaying and replaying: the transcript of the exchange covers the two cores
  and no signature, and the answer's signature covers the offer's core, so the
  keys derived are those of the genuine exchange. An in-band rekey that
  completes heals a channel whose state such a party holds, also when the party
  is active on the path, as a rekey from a handshake does. Such a party can keep
  an in-band rekey from completing in two ways. Before the initiator activates,
  it can block the frames of the attempt, or use up the limit on failed
  verifications with forged signatures, which holds back in-band frames and
  nothing else, one resend interval at a time. An attempt aborts where the
  timers run at or after its deadline and no reply has verified, and no party on
  the path makes it abort otherwise; the initiator's own signer or key draw that
  fails, and a due time reached while a step of an ended attempt is outstanding,
  abort one too (section 12). An initiator whose answer verified sends its
  confirmation and awaits the reply under the same deadline, and activates on
  that reply, also on one that arrives after the deadline and before the timers
  have next run. While attempts abort, the party goes on reading, and a rekey
  from a handshake can still complete. At the third aborted attempt in a row a
  pair of Drivers used by themselves requires a rebuild, and a Link seeks a new
  channel beside the current one, goes on sealing on the current one meanwhile
  and, unless its `MaxKeyAge` is negative, stops sealing application data when
  the keys reach that age. After the initiator has activated, the party can
  block the records of the new epoch. What the initiator seals from then on is
  under keys the party does not have, and where the initiator opens no record of
  the new epoch for one rekey timeout, a pair of Drivers requires a rebuild and
  a Link gives the channel up and seeks another (sections 12 and 13). The
  qualifications below say what this does not cover, a replaced channel that a
  Link keeps for receiving among them. This claim rests on the argument of
  section 11, on the handwritten conditional argument of [AKE-COMP] for the
  rekey input, for the origin of the two messages and for a holder of Channel
  state, and on the implementation's tests. Four CryptoVerif games of section 18
  check selected steps of that argument, for the rekey input on each route, for
  the admission key and the channel instance identifier and for the origin of
  the two messages. One ProVerif model of that section states the cases of a
  holder of Channel state as structural checks in its ideal symbolic setting,
  with the Channel's root taken as given. The bounded TLA+ model in
  `formal/temporal/` checks the order of in-band attempts, the limits on
  work, the timers and the schedules of the Driver and the local Link,
  including when the Link seeks a channel for its identity check. Key
  secrecy, the cryptographic operations and refinement from Go are outside
  that model.
- A directory cannot make an exchange weaker through OTK material. An OTK
  record it alters, or takes from another identity, party, context or
  signed prekey, fails verification, and one it withholds fails
  availability. Which valid OTK record of the signed prekey an initiator
  gets is the directory's choice, and nothing detects it: any of them gives
  an exchange of the same strength, protected as far as that record's own
  compromise history allows.

For a Link (section 13) the procedure is intended to provide the following,
under three further assumptions: both endpoints follow its rules, one-time
prekey consumption is durable except where an item says otherwise, and the
responder's salt comes from the system's random generator. Each item names
what checks it. The models are symbolic, structural or bounded checks in the
ideal setting that `formal/proverif/README.md` describes; they take the
handshake's authentication from the claims above, and they contain no timer.

- A responder adopts a channel only on an echo that the initiator sealed
  under keys derived from the salt this responder life drew, and sealed
  after the responder had sealed its answer for that channel. Each adoption
  has its own echo (`linkadopt.pv` query 1, `linkadoptnested.pv` query 1,
  `linkadoptinj.pv` query 1). That last part,
  the injective one, holds in the model by its shape: one handshake makes
  one candidate there, and a candidate adopts once. It is a claim about the
  procedure under the assumption that a responder does not adopt twice on
  one echo. In the implementation two things carry that assumption, and
  neither is in a model: an adopted candidate leaves the candidate table,
  and the replay window of the adopted channel refuses the echo when it is
  presented again.
- An initiator adopts, on a ready carrying its own nonce, on an echo or on an
  application record, only a channel that the responder had adopted, and
  such an application record was sealed by the responder on that channel
  (`linkadopt.pv` queries 2 to 4). This holds for a responder that follows
  the rules; see the qualifications.
- A responder whose confirmation succeeded holds a channel that the
  initiator had adopted, and that adoption followed the responder's own
  (`linkconfirm.pv` query 1, `linkadoptnested.pv` query 2). The application
  record that confirms a responder (rule 9) was sealed by the initiator on
  that channel (`linkconfirm.pv` query 2); records opened after that rest on
  the record layer.
- Two endpoints that each started a channel toward the other do not both
  hold the other's channel as responder with that adoption confirmed
  (`linkcross.pv` query 2), and while no attempt deadline passes they do not
  both adopt the other's channel as responder at all (query 1). The model is
  bounded to one handshake in each direction and one life of each endpoint.
- An abandoned record is accepted only if the peer sealed it on that
  channel, in either direction (`linkabandon.pv` queries 1 and 2).
- Application data in both directions and the channel root stay secret
  while the channel tag, the salt and every export under a label that is
  not reserved are public (`linksecret.pv` queries 1 to 3). This relies on
  the reservation of the Link's labels in section 9: without it an
  application export would be the Link root (`linkcontrol.pv` query 1).
- A responder whose one-time-prekey store was rolled back, and which accepts
  a recorded handshake in a second life, derives other keys there: the two
  lives never both adopt one channel, and no key and sequence number seals
  two different plaintexts, provided the two lives do not draw the same
  salt (`linkrollback.pv` queries 1 and 2, which follow from the distinct
  salts alone; queries 4 and 5 show both failing with one salt). The model
  states the second property for the answer and the confirmation echo,
  and seals with the sequence number as the AEAD nonce. The
  implementation draws each record's IV at random (section 10),
  so there a key and sequence number used in both lives repeat a GCM nonce
  only with probability 2^-96, and that property is not what keeps the two
  lives' records secret. What the salt keeps from the second
  life is the first life's keys: without them it does not adopt on an echo
  recorded from the first life (query 3). Nor does it open again the
  records the first life exchanged; no model contains that. The
  computational argument [AKE-COMP] proves it, conditionally on its
  protocol-specific fixed-family Link-base replacement premise, for a selected
  post-salt Channel record of epoch 0
  presented to a receiving life already bound to its independently drawn
  target salt. [AKE-COMP] conditionally reduces each fixed gap to two assumed
  rollback-aware
  Session-root switches, two exporter PRF hops and an explicit ideal-center
  freshness-mask coupling term; it does not derive the switches or a general
  bound for that coupling. The replayed Session purpose record and the answer
  frame that carries the salt are outside that claim. Its two
  zero-salt-Extract-and-expand hops, for the selected Link base and the
  selected salt-derived Channel root, additionally exclude a disclosed or
  publicly recomputable off-family 32-byte value whose derivation at that
  slot's fixed, private reduction probe equals the selected response. In the
  concrete execution this includes raw root equality; in switched proof
  worlds the observable guard can also exclude other derivation coincidences.
  The
  bound includes the probability that two lives draw the same salt or derive
  the same channel root. For
  records of later epochs, whose keys descend from the same salted root,
  it is expected and not proved.
- A Link takes keys only from a Session between its two identities. This is
  a property of the implementation, checked by its tests
  (`TestLinkRefusesASessionOfAnotherPair`) and assumed by the models.
- The count from which a Driver or a Link reports lost application records
  is stated only by the peer: it is sealed under the new epoch's keys in the
  record that opens the epoch. This is checked by tests
  (`record/driver_loss_test.go`), not by a model.

Qualifications:

- Signed-content authentication against a quantum attacker assumes
  ML-DSA-87 unforgeability, collision resistance of the representative and
  handshake hashes, and a trusted complete identity. The computational claim
  gives that attacker classical access to honest signing oracles. Explicit key
  confirmation additionally requires the peer to demonstrate possession
  of the session key. Against an attacker holding B's signed and one-time
  prekeys, the remaining responder possession check depends on classical
  `DH2`. The signed-content claim does not give quantum resistance for
  that case.
- ML-DSA-87, Ed25519 and SHA-512 authenticate the prekeys and handshake.
  ML-KEM-1024 and HKDF-SHA384 provide the post-quantum confidentiality
  route, with AES-256-GCM protecting the first record. The classical
  route, forward secrecy from `DH4`, and the responder possession check
  from `DH2` use X25519, which is outside FIPS approval. The implementation
  assembles the composite signature, concatenates the five shared secrets,
  and computes its HKDF and HMAC layouts over the module's SHA-384 outside
  the module's validated services. The record layer computes its own
  ratchet and rekey derivations. Sections 7 and 9 give the enforcement
  boundary and the conditions on the source of AES-GCM IVs. Operating
  with FIPS 140-only enforcement does not validate the protocol.
- Explicit initiator signatures remove deniability. An envelope's signature
  covers its ciphertext as well, so an envelope is transferable evidence
  that the initiator sent that ciphertext to that recipient.
- The envelope claim assumes that every identity the recipient accepts
  envelopes from has at least one uncompromised signing component. Whoever
  holds both signing components of the initiator's identity can sign a
  record that does not open, and the recipient then consumes the OTK and
  reports a failure (section 9). An OTK is not bound to an initiator: a
  second initiator whose envelopes the recipient also opens can take the
  public parts of an envelope, name itself in the handshake and sign it,
  and a recipient that opens the copy as that initiator's consumes the OTK
  the genuine envelope names, which then cannot open. The envelope alone
  is not enough for that. `HC` covers the OTK's X25519 and ML-KEM public keys
  (section 6), and an envelope carries only their identifier: the second
  initiator also needs those public keys. It does not need the OTK signature
  or proof that a directory supplied it. Those signing components suffice to
  cause the take; the independent identity X25519 scalar is additionally
  needed to compute the identity DH contribution of an honest handshake.
  Without the public keys, a copy
  signed over anything else, placeholder keys included, is refused with
  `ErrAuthentication` and nothing is consumed.
  With them, the second initiator gains nothing over
  sealing an envelope of its own toward the same OTK. A recipient that
  expects one initiator for what it opens refuses such a copy with nothing
  consumed. With a shared OTK pool, the second sender must be able to
  submit its own signed envelope for the target OTK, with the application
  info and associated data the recipient will use, and have it offered
  first while the OTK is unspent. The recipient must select that sender
  as `ExpectedIdentity`. Pin the sender independently on a single-sender
  route. If other accepted routes share the same store, enforce which OTKs
  each sender may consume across those routes. Rate limits bound the cost
  of pools that remain shared. The
  claim also says nothing of a party that can remove an envelope from the
  path or hold it past the life of its signed prekey: an envelope that does
  not arrive in time is lost.
- The computational argument [AKE-COMP] gives no result for Envelope mode:
  the envelope claims above rest on the ProVerif models, tests and algorithms
  named with them. Separately, one CryptoVerif game checks signed-content
  origin and the shared one-time take across Session and Envelope inputs;
  [AKE-COMP] states no theorem for that game. The argument's results for
  sessions assume that no identity key, signed prekey or one-time prekey they
  cover is also used for an Envelope. A deployment that uses such a key for
  both has no handwritten computational result for those sessions; the
  mixed-mode CryptoVerif game still gives signed-content origin and the shared
  take.
- Compromise of an unconsumed hybrid OTK plus the relevant classical keys can
  expose or impersonate its handshake; protect OTK storage.
- After compromise of the responder's live prekey state, recovery begins only
  after it publishes a fresh SPK and replaces the complete OTK inventory,
  including grace and reserved keys. Identity-key compromise additionally
  requires an out-of-band identity replacement through the trust system.
- Compromise of the initiator is symmetric. An attacker holding the
  initiator's identity key can start new handshakes as that party until the
  trust system replaces the identity. Record rekey does not heal a channel
  whose initiator lost both its identity key and its channel state: the
  attacker then holds the carried rekey secret and can run the fresh handshake
  itself, so it has both rekey inputs.
- For a first message that was sent but never successfully opened, forward
  secrecy begins only after the corresponding one-time private state has been
  irreversibly consumed or its entire SPK epoch has been durably retired. Mere
  transmission does not erase the receiver's unpublished private state.
- Erasure of record keys has an exception on the receiving side. A Channel
  without `StrictOrder` keeps the message key of each record it skipped
  until that record opens, until a record more than the replay window past
  it opens, or until the receiving direction enters the next epoch
  (section 10, "Records"). No time limit applies. On a direction that
  carries few records, a record that was withheld on the path therefore
  stays decryptable by a later compromise of the endpoint that opens that
  direction's records until the next rekey; the rekey period bounds it,
  and `StrictOrder` keeps no such keys.
- Rollback that resurrects an OTK private pair lets a recorded handshake
  and its first record be accepted a second time. What follows depends on
  what the responder builds on the Session. A Session used by itself opens
  the recorded records again, which is a replay. Its own `Seal` takes a
  random nonce for each record: two records of one Session share a nonce
  with probability at most 2^-33 at its cap of 2^32 records (section 9).
  The two lives each count to that cap under the same key, so together
  they can seal more records under it than NIST SP 800-38D allows one
  key. A Channel, or a Driver over one, is built again with the same keys:
  its initial keys follow from the handshake alone (section 10, "Initial
  keys"), so the responder seals from epoch 0 and sequence number 0 under
  the message keys of its first life. Every record's IV is drawn by Go's
  cryptographic module, so the two lives repeat a key and IV pair only by
  chance: for each message key both lives use, two IVs drawn at random are
  equal with probability 2^-96 (section 10, "Records"). What remains is a
  replay across the two lives: the second opens again the records
  recorded from the first, which its replay window, new with it, has not
  seen. Only a Link keeps two lives of a responder apart, by the salt in
  its answer (section 13); the Link claims above say how far that is
  proved, and the qualification on the salt below says what remains even
  then.
- A malicious directory can withhold or exhaust OTKs and deny service.
- Private-key erasure is best effort in Go. What this section says the
  implementation leaves in memory, and what its tests find, holds for a
  build with the compiler's optimizations and inlining on, as `go build`
  and `go test` make it; a build with either off (`-gcflags=all='-N -l'`,
  as for a debugger) can keep more copies of secrets on the stack and on
  the heap, and the tests that find them skip such a build. In particular,
  unlinking a `crypto/mlkem` decapsulation key cannot scrub unexported
  runtime or heap copies. The handshake KDF, directional-key derivations and
  exports use the implementation's own fixed-output HKDF-SHA384, whose
  outputs are HKDF-SHA384 as RFC 5869 defines it (its tests compare them
  with `crypto/hkdf`); the record layer's chain keys of every epoch, rekey
  confirmations, first rekey secret and Link-salted root use zero-salt
  Extract on a 32-byte root followed by a one-block Expand. The core implementation returns no secret-bearing working
  slice, clears the HMAC pads, inner hashes, pseudorandom key and
  input-keying-material buffer it owns, and reuses its SHA-384 object for an
  all-public computation before dropping it. The record implementation
  clears fixed stack arrays and runs the same non-inlined frame under a
  public key. These overwrites change no protocol output. Heap tests with
  positive controls find no eight consecutive bytes of any of the four DH
  values, `KEM_SS`, the extracted pseudorandom key or `SK` after section 7,
  and none of `SK`, either directional key or an export after `Zero`. These
  are measured best-effort properties, not guarantees made by the Go
  compiler or runtime. Where this specification says that a key is erased,
  it is erased in the implementation's own memory; standard library
  operations can still retain the copies named below. Each Seal and each
  Open of a Channel makes an AES-256 cipher under the record's message key,
  and its key schedule, which begins with that message key, stays in heap
  objects the implementation cannot reach or clear until the runtime
  reclaims them. An ML-KEM encapsulation leaves at least these copies from
  which `KEM_SS` follows. Some releases of
  `crypto/mlkem` return `KEM_SS` as the first half of a 64-byte slice that
  also holds the encapsulation's randomness, from which, with `KEM_CT`,
  `KEM_SS` can be computed again; the implementation clears the whole slice
  once it has copied `KEM_SS` out. The others, as the standard library's
  source reads, are the encapsulation's message `m`, which it keeps in a
  variable on its stack and also encodes as a ring element for the
  encryption, and the SHA3-512 state the encapsulation hashes `m` and the
  hash of the encapsulation key with and then abandons: the sponge holds
  `m` as it is, and `KEM_SS`, the first 32 bytes of that hash, follows from
  `m` and the hash of the public encapsulation key. The implementation
  cannot reach or clear them. An ML-KEM decapsulation leaves more, as the
  standard library's source reads, none of which it clears: the message
  `m` it decrypts from `KEM_CT`, in a 32-byte object of its own; the
  SHA3-512 state that hashes `m` with the hash of the encapsulation key;
  its 64-byte output, `KEM_SS` of a valid ciphertext followed by the
  randomness of the re-encryption; and the SHAKE256 state that absorbs the
  decapsulation key's private value `z`, for the secret of a rejected
  ciphertext. `KEM_SS` follows from `m` and the hash of the public
  encapsulation key. The implementation cannot reach or clear any of them.
  `crypto/ecdh` copies every X25519 private scalar it is given, for each DH
  and each derivation of a public key, into a key object this package
  cannot reach or clear, and generates each
  ephemeral, one-time and signed-prekey scalar in a buffer of its own and in
  such a key object: the ephemeral, one-time, signed-prekey and
  independent identity scalars each stay in such an abandoned heap object
  after the call returns, until the runtime reclaims and reuses its memory.
  For Ed25519, the package clears its owned seed and its 64-byte seed-and-public-key encoding. For
  ML-DSA-87, it clears its owned seed and overwrites the opaque expanded-key
  value it owns. The package cannot erase private copies held inside Go's
  cryptographic module. `crypto/ed25519` may retain the expanded secret scalar
  and nonce prefix in a cache that the package cannot reach; `Identity.Zero`
  does not clear that cache. The independent identity X25519 scalar is retained
  until `Zero`. A handshake copies that scalar, and the responder the
  signed prekey's scalar, through a pointer into memory it clears on every
  path out. The implementation's tests scan 262,144 bytes of the stack below
  the caller of an `Accept` that refuses a message whose application info is
  not the expected one, of one that loses the take of the one-time prekey and
  of one whose context ends during the lookup, on amd64 and on 386, and find
  there no 8 bytes in a row of the signed prekey scalar, either signing seed
  or the independent identity X25519 scalar. The record layer computes each step of its
  ratchet (section 10) with an HMAC-SHA384 of its own, in arrays it clears
  before the step returns. The step writes the message key and next chain
  key through pointers, then runs the same non-inlined HMAC frame under a
  public zero key; Seal and Open clear their caller-owned outputs after use
  or transfer. Dead-stack tests on amd64 and 386 find no copy of either
  output, the source chain key or either pad of that key below the caller of
  Seal or Open. The code of a Link's options refusal follows its public code
  with the same public overwrite. The commitments, shares and outputs of
  the rekey combiner (section 11) use cleared arrays and public overwrite
  passes in the same way. These are measured best-effort properties, not a
  compiler or runtime guarantee. Setting a channel up takes
  its secrets the same way: the record layer takes the record root, the
  rekey input, the secret a Link's channel root is derived from and the
  refusal key from the Session into memory it holds and clears, writes every
  key it derives from them through a pointer, and derives the Link's channel
  tag, which is not secret, after the other two exports. Its HKDF-SHA384
  for 32-byte roots performs zero-salt Extract and one Expand block. It
  clears its fixed stack arrays, repeats the pass with public inputs, and repeats the
  last derivations under a public zero root through the caller frames that
  handled the secret. These overwrites change no protocol output.

  The checked-in optimized-build stack tests search after `NewChannel`, every
  rekey step, and the Link handshake paths for the complete record root,
  Link secrets, chain keys, rekey inputs and epoch roots that those calls
  handled. The heap tests search for complete record-layer keys and HMAC pad
  states after a Channel or Link is zeroed. The optional
  `TestRekeyResidueSurvey` searches for known SHA-384 values in stack
  snapshots. A match identifies those bytes in that build. The search
  supplies no estimate of how many secret bits remain unknown.
  Package ake makes the Session exports through an owned SHA-384 object and
  overwrites it with a public computation before return. These stack and heap
  searches are lower bounds on what a particular optimized build can retain,
  and the public overwrite is measured best-effort erasure, not a guarantee
  made by the Go language or compiler. The stack searches run with
  asynchronous preemption off (`GODEBUG=asyncpreemptoff=1`): a preemption
  during a search saves the goroutine's registers, on 386 in a frame on its
  stack inside the searched bytes, and the search would find there what a
  register still held after the call it searches below. What registers hold
  after a call is outside the searches. The package does not use
  `runtime/secret` while it is experimental. "Erased and irrecoverable"
  depends on the process and storage environment as well as this package's
  `Zero` calls.
- Without an in-band signer there is no automatic post-compromise ratchet, and
  with one there is no per-message DH ratchet. Record rekey recovers only when
  the carried rekey secret or the rekey input remains pseudorandom conditioned
  on the other (section 11; [AKE-COMP] rests this on HMAC-PRF and HASH);
  compromise of both inputs compromises the next epoch. A Driver or a Link with
  an in-band signer starts in-band rekeys by itself, on the schedule of section
  12, each from a signed X25519 and ML-KEM-1024 exchange; each recovers under
  the same condition, with the rekey input of its exchange, and one that
  completes heals the channel against a party that holds its state, has neither
  identity key and cannot use either endpoint's signer, as the bullet on the
  in-band rekey above says, within the limits of the next bullet.
- Signed in-band rekeys do not cover the following. A read of an endpoint's
  memory that includes a pending value of a transition exposes what that value
  determines and what descends from it, and no one such value by itself gives an
  epoch of another transition. A pending candidate's epoch root gives the
  chains, the admission key and the confirmation values of that candidate's
  epoch, as section 11 says, and not its carried rekey secret, which is a
  separate value. A whole pending candidate, a staged or committed transition,
  or the derived epoch of an answer that is being signed holds that epoch's keys
  together with its carried rekey secret, and exposes that one transition. Where
  the Channel then follows that transition, the carried rekey secret it goes on
  with is the disclosed one, and the transition after it is protected only by a
  rekey input that stays hidden; a candidate that is discarded or superseded
  leaves the carried rekey secret of the transition the Channel does follow as
  it was. The keys a staged receive state has derived let their holder read and
  forge records of the next epoch in that one direction, at the positions those
  keys determine. The secrets of an outstanding offer expose the rekey input of
  the exchange. So do the working values of an answer being made before its
  epoch is derived, from the moment the call has drawn its X25519 scalar, which
  together with the ML-KEM shared secret gives that input; between its
  encapsulation and that draw it holds the ML-KEM shared secret alone, which
  does not give the input. The rekey input gives the next epoch only to a party
  that also has the carried rekey secret of the epoch that the exchange starts
  from. A party that holds the state of a Channel and can also use that
  endpoint's signer, or holds its identity key, makes offers and answers as the
  endpoint does, and no in-band rekey heals the channel against it. A rekey from
  a handshake differs between the two: use of the in-band signer, which signs
  the two in-band messages and nothing else, does not make a handshake, so a
  rekey from a fresh handshake heals against a party that has the channel state
  and that signer only; against one that holds the identity key it does not (the
  compromise of the initiator, above). Where the identity key is in the process
  that holds the Channel, a compromise that reads the whole process has both,
  and the claim covers only a disclosure of channel state that leaves the
  identity key out. A party that holds the current admission key and can add
  frames to the path keeps in-band rekeys from completing, as the claim above
  says (section 12). An in-band rekey signs and verifies with ML-DSA-87 and
  Ed25519 and runs its X25519 outside FIPS enforcement, as the handshake does,
  and is available where the handshake is. An analysis of these claims has to
  tell four cases apart: a reveal of the active Channel state, a reveal of a
  pending value, use of the signer, and delay alone.
- A replaced channel that a Link keeps is still accepted on. A Link with an
  in-band signer keeps a channel that an adoption replaced, for receiving only,
  for one rekey timeout `T` from the latest time after the zero time that it had
  been given at the replacement, and at most 8 such channels (section 13). On a
  clock still before the zero time at the replacement, the window ends `T` after
  the zero time, even where the clock then runs on across it, so one replaced
  `T` before the zero time is kept for `2 T`; on a clock that never reaches the
  zero time, the window does not end through time at all, and acceptance then
  ends only in the other ways below. In that time it delivers the application
  data that opens on the kept channel, which is authenticated under that
  channel's keys and under nothing newer, reports it with that channel's tag,
  and passes on that channel's loss reports. An adoption therefore does not end
  at once what the replaced channel's keys are accepted for. A party that holds
  that channel's sending state can have records of its own making delivered, and
  can hide losses in those reports, until the endpoint destroys the kept
  channel: at its time, or earlier where a ninth kept channel displaces it or
  the Link is destroyed; a replaced channel whose Driver cannot be used is not
  kept at all. Acceptance ends earlier as well where the kept channel's
  receiving direction enters an epoch the party does not have, one that a
  responder had committed to or that an initiator had activated its sending
  direction in before the channel was replaced; and on such a kept channel of an
  initiator, whose receiving direction has not followed yet, where the receive
  grace of section 11 is used up. The ordinary checks of a record apply
  throughout. This matters where the replacement is the remedy, as after the
  identity check, the key age limit and three aborted rekeys in a row: the old
  keys count for nothing only once the kept channel is destroyed, and data
  delivered under a tag other than that of the channel in use is to be judged as
  data of the replaced channel. The new channel's keys are not affected. A Link
  without a signer keeps no replaced channel. [AKE-COMP] states this with its
  bounds on a Driver and a Link.
- The ephemeral secrets of an in-band rekey meet the standard library's
  limits named above. The initiator holds its X25519 scalar and its
  ML-KEM-1024 decapsulation key from its offer until the answer completes
  it or the offer is withdrawn, and a read of its memory in that time
  yields them. The implementation clears its own copies then;
  `crypto/ecdh` and `crypto/mlkem` keep copies that it cannot reach or
  clear, and the encapsulation's randomness is cleared through the slice
  the library returns, as for a handshake. The two signatures are public.
  What signing leaves in memory is as for every signature of the identity
  key and is not searched for by the record layer, whose stack and heap
  searches are for the keys it derives itself.
- The Link claims are about what an adoption or a confirmation establishes
  at the moment it happens. Neither endpoint learns from them that its peer
  still holds the channel afterwards.
- Two endpoints of a Link can each adopt, as responder, a channel the other
  does not hold: when an answered attempt's deadline passes with its echo in
  flight (`linkcross.pv` query 3 finds this), or when the lower-key endpoint
  restarts just after it sealed its echo, which no model contains. The
  models show only that such an adoption is not confirmed at both ends.
  That each endpoint then gives its channel up within `T / 2`, where its
  timers run when due, that no input without the keys can prevent that,
  and that the pair afterwards reaches one common channel are consequences
  of timers. They are argued by the tests of the `record` package, which
  drive two endpoints through these sequences and through seeded schedules
  of loss, delay, replay and restarts, and not by a model or a proof.
- A party without the keys that only sends frames cannot, with frames of
  its own making, make an endpoint of a Link destroy a channel. With a copy
  of a genuine frame it can, on a path that loses frames. A copy of a
  genuine record that never arrived counts as that record for as long as
  the endpoint holds what the record would have adopted: its candidate at
  a responder, its attempt at an initiator. Tests of the `record` package
  hold the cases that follow, and no model does. The times are those of
  the tests, with `r` of one second, `T` of thirty and a path that takes
  no time.

  *A copy of the initiator's lost echo.* A responder holds a candidate for
  `T` from the copy of the handshake it accepted (section 13, rule 5),
  while the attempt ends `T` from its start (rule 3). Where that copy
  arrived `h` after the attempt started, a copy of the lost echo is
  adopted up to one nanosecond less than `h` after the attempt ended, and
  exactly `h` after it the copy names nothing and is dropped
  (`ErrNoChannel`). The longest `h` is `T - r`, when the last
  retransmission of the handshake goes out. The time also ends when the
  responder adopts the initiator's next attempt, which destroys the
  candidate (rule 9). That attempt follows the delay that the request of
  the first one drew (rule 2), counted from the first attempt's end: 1 to
  1.5 `r` for L and 2 to 3 `r` for H where the request step was at its
  start, and longer than any `h` where the step was `T` or more. The
  responder that takes the copy adopts a channel whose initiator has given
  it up, destroys the channel both endpoints held (rules 7 and 9) and
  reports the adoption (`LinkReplaced`). With an in-band signer it does not
  destroy that channel at once: it keeps it for receiving for `T` (section 13),
  and what the initiator goes on sealing on it is opened and delivered there for
  that time; the rest of this case is told for a pair without one. Its
  confirmation is not answered, and exactly `T / 2` after the copy it gives the
  channel up and reports that it has none (`LinkDown`). The initiator reports
  nothing at the copy: it goes on sealing on the channel it had, and the
  responder drops those records (`ErrNoChannel`). What the responder seals on
  the channel it adopted reaches the initiator under a tag that names nothing
  there, the probe that this starts (rule 12) fails `T / 2` later, and the
  initiator reports the channel stalled (`LinkStalled`), and again for each
  probe that a hint of the responder's starts. The pair has one channel again
  after one more handshake. Where the responder can start one, its own follows
  `T / 2` and a delay of 1 to 1.5 `r` after the copy (rule 9), whatever the
  initiator's request step holds. Where it cannot, the pair waits for the
  initiator's next request, the delay drawn after the attempt's end: as far as
  `13 T` after the attempt started where the step stood at its ceiling. The
  initiator has sought beside the channel it held since that attempt began, so a
  hint of the responder's that reaches it once that seek has lasted `8 T` brings
  the request forward, where that comes first (rule 13).

  *A copy of the responder's lost record.* The responder adopted on the
  initiator's echo, every record it sealed on the channel was lost, it
  gave the channel up `T / 2` later, and the initiator's attempt still
  lives. A copy of the responder's lost ready has the initiator adopt with
  nothing left to confirm (rule 8): it stops seeking and holds a channel
  that nobody else does. Where the responder cannot start a handshake,
  the pair has one channel again `T / 2` after the responder's next hint
  arrives, and none for as long as its hints are lost (section 13,
  "Limits", an endpoint that cannot start a handshake). A copy of the
  responder's lost echo, or of a lost record of its data, has the
  initiator adopt and confirm: the confirmation fails `T / 2` later
  (`LinkDown`), and its next request follows a delay of 1 to 1.5 `r`. A
  copy of the lost abandoned record adopts nothing: it ends the attempt,
  as rule 8 says of that record.

  *At every attempt.* A party that also drops frames can repeat the first
  case: it drops the first copies of each handshake of one endpoint, every
  echo of that endpoint's attempts and every handshake of the other
  endpoint, and passes on a copy of each lost echo after its attempt has
  ended. Without the copies such a pair keeps the channel it had
  throughout. With them it was on a common channel for 31 seconds of
  `1000 T`, the responder gave a channel up 97 times, and each endpoint
  started 97 handshakes, which with `T` of thirty seconds is about twelve
  one-time prekeys an hour of each: the rate of an endpoint whose every
  handshake is lost, within what section 13 states under "Limits" for a
  party on the path. Such a party can stop the pair anyway, by dropping
  every frame; the copies let it do so while it delivers most of them.
- A peer that holds a session's keys can make either endpoint of its own
  pair adopt at will (`linkcontrol.pv` queries 2 and 3). The Link claims
  bind two endpoints that follow the rules; they are not a defense against
  the peer itself.
- The salt keeps the keys of two lives of a rolled-back responder apart,
  except with negligible probability; the Link claims above say how far
  that is proved. It does not make rollback safe: the handshake itself is
  then opened twice (`rollback.pv`), and section 16 still requires durable
  consumption.
- A lost-record report covers application records between two epoch
  openers of one channel. It is made to the receiver only: the sender is
  not told. A holder of the old epoch's keys can hide, in one
  report, as many losses as records it forges in that epoch. Records sealed
  on a channel that is replaced or given up are counted nowhere, except that a
  Link with an in-band signer goes on opening, counting and reporting on a
  replaced channel for as long as it keeps it for receiving (section 13).
- Identity hiding is not provided. An `InitialMessage` carries both party
  identifiers and the initiator's identity key in clear (section 8), for a
  new channel and for every rekey handshake. A Link's channel tag is constant
  for the life of its channel and follows the handshake on the record path in
  the answer or refusal frame, so an observer of both paths knows which two
  identities a record stream belongs to (section 13).
- Party-name trust, directory transparency, metadata privacy, traffic analysis,
  established-session replay/ordering, and device/replica synchronization are
  out of scope.

## 18. Verification evidence

[ANALYSIS.md](ANALYSIS.md) maps the assurance layers that support sections 17
and 20
and states where each one stops. The project-maintained conditional
computational argument [AKE-COMP] is under `formal/computational/`; its TeX
sources are canonical and its committed PDF is their pinned rendering. It is
not a mechanized proof or independent security assessment. CryptoVerif games
under `formal/cryptoverif/` prove selected handshake, Session-record,
ratchet, rekey, Link-derivation and statement-signature steps mechanically, under their own
statements of the assumptions, which the bullet on them below names; they are
no independent assessment either. The bounded TLA+ models under
`formal/temporal/` check a Link convergence abstraction under its explicit
fairness, delivery and deadline premises, the statement-state abstraction
under its fenced-authority premise and the in-band exchange on an established
Channel with its Driver and one local Link under its timer, retirement and
delivery premises.

- Go KATs pin identities, signatures, the four X25519 outputs `DH1` to
  `DH4`, the ML-KEM shared secret, the `IKM` of section 7 that those five
  make, transcript, session keys,
  exports and four wire records: Bundle, OneTimePreKey, InitialMessage and
  Envelope. For the Envelope they pin the prefixed application info on the
  wire and the value the accessor returns, the transcript hash under the
  envelope's label and the keys that follow from it, the associated data
  under its label, one sealed record, the signature over the commitment and
  that record, the encoding and its digest. They also pin the
  three exports a Link takes from a Session, the rekey-input export a
  Channel's rekey takes and, as sealed first records
  under a fixed nonce, the two purpose records of sections 12 and 13. A
  real first record has a random nonce; the fixed one exists so that a fixed
  ciphertext can be opened. One case has a timestamp before 1970, in two's
  complement on the wire and in what is signed (section 4), and a first
  record sealed with an empty `CallerAAD`, under the 56 bytes of
  `AAD(TH, "")`; one Envelope has an empty `CallerAAD` as well (section 9).
  The record vectors pin what section 14 lists. A separate Python
  implementation pins the evolving XMSS public tree, signatures at periods 0,
  1 and 1023, next states, statement input and signature framing of section 20.
- No fixed vector pins the encodings this document leaves to the
  application (how an `InitialMessage` and its first record travel on the
  handshake path, and a hint), a Link's purpose record for a new channel as
  sealed bytes (its layout is checked, and the sealed vector is the rekey form),
  an in-band offer or answer of a Link's own channel (the Link's in-band frames
  carry the messages of the channel of `initial_root`, section 14), or any
  timer. The procedures of sections 11 to 13 are exercised between two endpoints
  of this implementation only.
- Refusals have fixed vectors for signatures only
  (`testdata/kat-signatures.json`, section 17), and section 17 says which
  of those refusals no vector separates from another rule. No vector file
  holds an X25519 public value that must be refused, small-order or not
  canonically encoded, or a wire encoding that a decoder of section 15 must
  refuse: those refusals are checked by the implementation's own tests and
  fuzz targets, which another implementation cannot run against itself.
- The separate `conformance` module uses CIRCL to derive the ML-DSA-87
  public keys from the KAT seeds and reproduce each deterministic signature
  using its representative and context. It also checks altered inputs,
  performs the ML-KEM comparisons below and exercises public library APIs. It
  also reconstructs statement certificates, ordinary signatures and successor
  authorization independently, and verifies the XMSS component with a
  separate RFC 8391 implementation.
- `prekey/testdata/replenishment-batch-id.json` holds the `BatchID` of
  section 16 for a batch of no, one and two records and for the two records
  in the other order. It has no second source: the test that reads it
  (`prekey/batch_id_vector_test.go`) computes each identifier a second time
  from the vector's own fields, as section 16 writes the construction.
- A separate Python standard-library implementation derives the Ed25519 and
  X25519 public keys, the ake-specific composite representatives and Ed25519 signatures,
  the four DH values at both ends, the transcript, key schedule, binding,
  exports and wire encodings. It reproduces the purpose records and
  envelope with its own AES-256-GCM, taking the ML-DSA public keys and
  signature components and the ML-KEM values as fixture inputs. It also
  checks two of the three fixed Ed25519 component vector sets in
  `testdata/kat-signatures.json`, the bundle and the initial message.
- The record vectors are generated separately with Python `hashlib` and
  `hmac` and an AES-GCM that is not Go's, and then consumed as fixed Go KAT
  inputs. The generator, `record/testdata/generate.py`, produces every
  block, a Channel's, a Driver's and a Link's, with one AES-GCM: the
  `cryptography` package's where it is installed, and otherwise the
  project's own Python AES-256-GCM, the one the implementation above uses.
  Run with `cryptography` 43.0.0 and run with that fallback, it gives the
  checked-in file byte for byte, and its output must equal that file. The
  in-band rekey cases take the Ed25519 and X25519 keys of their identities
  from the project's own Python, and the ML-DSA-87 components of their
  identities and signatures, which it cannot compute, from the pinned
  `record/testdata/inband-mldsa.json`; package `ake`'s tests reproduce those
  components and the complete signatures by deterministic signing. The
  X25519 public values, the ML-KEM-1024 values and the two shared secrets
  of each exchange are inputs of the script, which does not compute them;
  a Go test reproduces them from the primitives and the fixed scalars, key
  seed and encapsulation randomness. The in-band frames of the `driver` and
  `link` blocks are composed by the script from the first case's core, signature
  and admission tag, so they rest on the same inputs; a Go test has two Drivers
  make and accept the Driver's frames byte for byte.
- The in-band rekey of section 11 has those vectors, tests of the
  implementation, a handwritten argument in [AKE-COMP], four CryptoVerif games
  for selected steps of it, one symbolic model and a bounded TLA+ model.
  That argument is conditional: it takes ML-KEM security or the X25519
  premise for the rekey input, with the derivation of that input modeled
  as a second random oracle on both routes; the
  unforgeability of a signature component under the two in-band labels
  for the origin of an offer and of an answer; and state premises for the
  order of checks. It keeps the four cases of section 17 apart and states
  bounds, not completion, for a holder of Channel state that blocks
  frames. The tests alter the fields of an offer and
  of an answer and require the refusal section 11 specifies; they give a
  party a copy of a channel's state and no identity key and find that it
  cannot pin the responder, supersede a commitment with an exchange of its
  own, move either end into an epoch or cancel a handshake in flight; a
  genuine confirmation of a later attempt, which such a party can delay
  and cannot make, supersedes a commitment that is not yet promoted
  (section 11); and they hold the Driver's
  schedule and limits and the Link's escalation, identity check and key
  age limit to sections 12 and 13. Four of the CryptoVerif games of this section
  check selected steps of that argument, as the item on those games says, and
  one ProVerif model states its cases as structural checks, as the item on those
  models says. The TLA+ model in `formal/temporal/` checks the order of
  attempts, limits on resends and on work, and the timers of the exchange.
  It checks when the Driver retries or escalates and when the local Link
  seeks a channel for its identity check. It abstracts the cryptography and
  leaves secrecy and refinement from Go outside its scope.
- `crypto/mlkem` key generation is checked against one NIST ACVP
  key-generation case. In the isolated conformance module, CIRCL is checked
  against one NIST ACVP encapsulation case and then produces a ciphertext for
  the key-generation case's key, which `crypto/mlkem` must decapsulate to the
  same secret. The other direction is checked there as well: CIRCL
  decapsulates ciphertexts that `crypto/mlkem` encapsulated at random to a
  one-time prekey the library generated, to the secret each encapsulation
  gave, and the ciphertext of a handshake `Initiate` made, to the secret
  `crypto/mlkem` decapsulates it to, from which the responder opens the
  initiator's first record. The library's own encapsulation, given that
  encapsulation case's randomness `m` through `crypto/mlkem/mlkemtest`,
  gives the case's ciphertext and shared secret byte for byte, and the
  conformance module's for the key-generation case's key.
- Thirty-two CryptoVerif source games in `formal/cryptoverif/`, checked in 51
  configurations with CryptoVerif 2.13, prove 91 query instances covering
  selected handshake, Session-record, ratchet, rekey and Link-derivation steps
  in the computational model, each with a bound that CryptoVerif derives from
  the interfaces the game names. They prove: the origin of a responder's
  signed prekey and one-time prekey; non-injective signed-content origin at
  the responder's repeatable initiator-signature check; and injective origin
  for the one successful consumer of an OTK, with one signing component left
  secure. The game does not model the first record opening; the signature
  check and successful take both precede it. They also prove: the
  secrecy of the initiator's first record when the four X25519 outputs are
  given to the attacker and the one-time ML-KEM key stays hidden, and on
  one fixed classical route with the key derivation as a random oracle;
  that in one session whose two directional keys are taken uniform and
  known only to the two parties, the responder opens only a first record
  that the initiator sealed in a handshake it started, and the initiator
  accepts only a reply that the responder sealed in a session whose first
  record it opened, from the integrity of the two records alone and
  without the signature; the secrecy of a first record on the `DH4` route,
  with the key derivation as a random oracle, against an attacker given
  every other input of the key derivation once the receiver has opened
  that record, the acceptance order and the erasure of the two scalars of
  `DH4` being imposed by the game, not proved by it; and, with one of the
  two rekey inputs hidden and the other chosen by the attacker in each of
  many adaptive rekeys, the secrecy of the next carried rekey secret and of
  a record sealed under an expansion of the new epoch root, which is the
  combiner step composed with EXPAND and AEAD. The checker also requires
  the proof with the carried secret hidden to fail for a combiner that
  XORs two shares each computed from one input alone.
  Four games concern the in-band rekey of section 11. Two concern the rekey
  input of an exchange, with one offer, answers to offers that carry its ML-KEM
  key in one game and its X25519 value in the other, and one completion: one
  with the X25519 scalars given to the attacker and the offer's ML-KEM key
  hidden, under ML-KEM IND-CCA with many challenge encapsulations; one with the
  ML-KEM seed and coins given to the attacker and the two X25519 scalars hidden,
  on a Gap-DH interface for a group of prime order with curve inputs only. Each
  proves that, where the completion is on the answer to the offer itself in the
  offer's context, the answering endpoint and the completing endpoint derive the
  same rekey input, and that this input is secret at either. A completion on
  another answer returns what it derives, and one whose epoch or attempt is not
  the offer's derives nothing; in the game with the ML-KEM key hidden, neither
  does one whose ciphertext the game's decapsulation refuses. Both take the
  derivation of the rekey input as a random oracle on the transcript and the two
  shared secrets, the transcript hash as an injective constructor and ML-KEM as
  perfectly correct, so their bounds have no term for a transcript collision or
  a decapsulation failure.
  Both keep the binding and the channel instance identifier in the transcript:
  the checker requires each proof to fail without either one. One game proves
  the secrecy of a root's two chain seeds, initial carried rekey secret,
  admission key and channel instance identifier, each against an attacker that
  holds the other four, and of the first three against an attacker that is given
  the admission key and the identifier. One proves, once for each surviving
  signing component, that an offer accepted against an identity has a signature
  of that identity on the same binding, channel instance identifier and core,
  and an accepted answer one on the same binding, identifier, offer core and
  answer core; it does not say which party caused the signature. The two games
  on the rekey input have one offer slot. None of the four lets the attacker
  choose to reveal a pending value; the two on the rekey input give out the
  offer's X25519 scalar or the seed of its ML-KEM key by construction. None
  models the order of an endpoint's checks or the cases of section 17.
  Additional games check mixed Session/Envelope signed-content origin through
  their shared take; one selected derived-key confidentiality path through
  separate DPRF-1, DPRF-2 and EXPAND steps; a repeated-query real/ideal
  derivation of the aggregate core-KDF interface from those steps; a bounded
  bridge through one ML-KEM transcript, directional key and first-record AEAD
  path; a fixed-point repeated-query KDF equivalence keyed by the exact
  chaining-state-and-KDF-info pair and a direct consumer of that equivalence;
  a selected fixed-PQ Link-base replacement shared by an initiator and two
  exact-replay receiver derivations while a same-ciphertext,
  same-chaining-state, different-KDF-info
  root remains real; a constructive witness that reaches both receiver takes
  and that off-family derivation; a bounded restored-fork leaf game with no
  selected-family reveal oracle, a reusable pre-take image, an unavailable
  post-take image,
  final-claim publication gate and explicit successful-admission predicates,
  together with positive-reachability, lifecycle and predicate witnesses that
  check its prescribed schedule and Boolean disclosure/alias bookkeeping but
  not a reveal-aware secrecy reduction; a bounded three-step chain with its
  final state revealed; crossed and reflected rekey-confirmation origin; later
  core-Session record privacy and origin; and selected post-quantum restored-
  Link and chosen-salt continuations; and one selected-period statement XMSS
  origin correspondence after the next evolving state is disclosed, under an
  ideal one-time leaf-signature interface. Each has only the narrower scope
  stated in `formal/cryptoverif/README.md`. The games do not establish the
  adaptive five-route, multi-life Link-root statement. The selected replay and
  restored-fork games cover one fixed PQ family and bounded observations; the
  general switch-based bound for each fixed-family gap requires unproved
  rollback-aware Session-root switches and an ideal-center mask-coupling bound
  in [AKE-COMP]. The adaptive sum is a conservative algebraic composition of
  those fixed-family bounds, not a separate cryptographic premise.
  The authentication game requires both component checks. It exposes an
  explicit SHA-512 collision interface before an injectively modeled RFC
  10073 representative. It runs once for each choice of
  surviving signing component, disclosing the other signing seed and the
  independent X25519 seed. Its correspondence concerns the signed
  content. It abstracts byte encoding. SHA-512 representative collisions are
  explicit; the mixed Envelope game treats its SHA-384 content digests as
  constructor fields, so lifting digest-level origin to byte-level origin
  requires the separately stated SHA-384 collision premise. The classical
  games use CryptoVerif's prime-order Gap-DH interface, which is stronger
  than the X25519 assumption on curve
  points and does not model twist inputs. The
  post-quantum route takes the extraction and the expansion over the KDF
  info as one PRF keyed by the ML-KEM shared secret, which stands for
  DPRF-SHA384, EXPAND and HASH as [AKE-COMP] composes them. The repeated-query
  interface game derives that summary boundary from the separate steps
  against an explicit consistent ideal random-function table. The bounded
  bridge connects those steps to one exact first-record path. CryptoVerif
  does not import one game into another as a lemma; the route game rests on
  the interface game through the exact key, input and output mapping at
  that boundary. Neither game establishes the component premises for
  SHA-384. The chaining-value KDF equivalence preserves repeated queries with
  an exact chaining-state-and-KDF-info table. Its selected Link consumers
  expose the actual sibling exports and one off-family root, but cover only the
  fixed family, prescribed restore forks and bounded public observations. They
  do not establish the general rollback-aware simulation of [AKE-COMP]. The
  rekey games take HMAC-PRF for the hidden input and, for HASH, a collision
  statement on HMAC under the attacker's input. The two rekey-route games,
  the confirmation-origin game, the in-band admission game, the restored-Link
  game and the chosen-salt game use a one-point Extract interface. Each hidden
  32-byte root supplies a single 48-byte PRK shared by its siblings. A separate
  equivalence expresses that interface through the two compression steps
  in section 17. Its consumers use the same oracle bodies and charge the
  root count and reduction time at each application. In the Link games, the
  base is extracted before expanding the salt table and extracting its hidden
  channel roots.
  The replay and restored-fork games stop at abstract observations of the
  Link base, while the chaining-value KDF equivalence and its direct consumer
  start from a uniform secret; none of those games applies the zero-salt
  Extract interface. The
  rekey-confirmation game also takes the expansion that
  produces the confirmation tag under that PRK as a deterministic MAC that
  resists forgery. [AKE-COMP] charges the tag to its CONF premise, the
  two fixed compression steps followed by pseudorandom expansion under the
  PRK; the MAC interface is implied by that expansion PRF but is not a
  mechanization of it. The modular post-quantum KDF, core-KDF interface and
  exact-KDF bridge games also charge collision resistance for the public DH
  compression; remaining framed hash inputs are injective constructors.
  The post-quantum route, repeated-query core-KDF interface, bounded
  exact-KDF bridge, fixed-point KDF equivalence, its direct consumer and the
  selected replay and restored-fork Link-base protocol games and witnesses,
  and the 32-byte-root Extract producer, direct consumer and repeated-read
  witness are each proved twice: with CryptoVerif's default library and with
  `pq.ocvl`,
  the library of assumptions that CryptoVerif provides as valid against a
  quantum attacker, under the conditions its 2.13 documentation states. In
  configurations that use the chaining, core-KDF or 32-byte-root Extract
  interfaces, quantum soundness also requires the concrete SHA-384
  instantiations of their custom fixed-point premises and PRF interfaces to
  hold against a quantum adversary. `pq.ocvl` supplies the generic quantum PRF
  interface; it does not establish those concrete instantiations or the custom
  fixed-point premises. The producer games derive the
  composite chaining and Extract equivalences from those premises, and the
  consumers reuse the resulting bounds. Structural witness configurations
  charge no primitive-security advantage; those that encapsulate still use the
  ideal honest-correctness equation described in the CryptoVerif guide.
  The post-quantum route, exact-KDF bridge, selected restored-Link record route,
  selected replay games and witnesses, and restored-fork leaf,
  reachability and lifecycle games include an initiator encapsulating to the
  responder's honest one-time ML-KEM key; how the initiator
  authenticates that key, by the mandatory composite signature, is outside
  those games. The KDF interfaces, fixed-point equivalences and their direct
  consumers, the 32-byte-root Extract games and the restored-fork predicate
  witness start from a uniform secret or are structural, and perform no
  encapsulation.
  The checker also runs the authentication and
  mixed-mode games with `pq.ocvl` for the ML-DSA-87 route, and runs the
  selected post-quantum restored-Link game with that library. The Ed25519
  route and the other games use the classical library.
  No game sums the routes or proves physical erasure, and none models the
  one-time-prekey store, Envelope secrecy or confirmation, the Channel state
  machine, a Driver, the complete Link transition system, byte-level framing
  or the Go implementation. The mixed-mode, later-Session and selected-Link
  games establish only their stated narrow properties.
  CI does not run CryptoVerif. It checks that
  `formal/cryptoverif/SHA256SUMS` lists the checker, every game and every
  assumption interface with its current hash, and that
  `formal/cryptoverif/RESULTS.md`, which records the run and the bounds it
  printed, names that manifest.
- The bounded Link TLA+ model in `formal/temporal/` checks type safety, absence of
  a stable split and eventual common-channel stability, which no later
  modeled message disturbs, for the offer/answer/echo/ready/confirmation
  core. It has two endpoints with two channel-token names each. An endpoint
  may take a name again once no endpoint state and no queued message holds
  it; inside the model such a name cannot be told from a fresh one, and the
  Link, likewise, compares a tag only with the tags it holds: it refuses a
  handshake whose tag is all zero or equal to a held one (section 13). In
  the reliable configurations two names are checked to suffice for every
  start, so the number of attempts is not bounded there. Its convergence
  configurations assume no message loss; weak fairness for each endpoint's
  start of an attempt under each name and for each endpoint's confirmation
  timeout, and no fairness for expiry; weak fairness for each individual
  message, which is eventually delivered or discarded as stale; and a
  progress-sensitive abstraction under which an attempt or candidate does
  not expire while any queued protocol message bears its token, even if
  that message is no longer applicable, and a confirmation does not time
  out while its matching ready or confirm is queued. It starts both from
  fresh state and from an initial split. These premises are sufficient, and
  relaxing any one of them admits a behaviour that never converges: without
  fairness of starts the model may stay in its initial state, as it may
  from the split start without fairness of timeouts. Four controls each
  relax one group of premises and keep the rest: weak fairness of the whole
  step relation in place of all fairness; weak fairness of delivery as a
  whole in place of per-message fairness; expiry and timeout without the
  progress guards; and message loss, with each message required only to be
  delivered or lost. Each but the first also assumes weak fairness of
  expiry, so that no cycle rests on a deadline that never passes, and each
  gives a cycle that never converges. The model sends each message once,
  so the loss control's cycle is the loss of every offer, not fair loss
  under resends. Two safety runs, with loss and with loss and unguarded
  expiry and timeout together, find no stable split among the behaviours
  their names admit; there two names need not suffice. The run with loss
  alone also finds no state in which each endpoint holds a channel the other
  started, which the model reaches if the lower-identity endpoint keeps its
  candidate when its answered attempt expires. Stability persists because
  adoption clears every attempt and candidate, so every message queued at a
  stable pair is stale; the model has none of the Link's inputs after
  adoption. The model omits numeric timers and jitter, resends of the
  handshake, the echo and the confirmation echo, confirmation failure beside
  a pending local attempt, the abandoned record and the peer's reaction to
  it, the responder's separate fresh-nonce echo and its independent delay
  or reordering (collapsed into the modeled ready/confirm exchange),
  delayed offers after the sender's attempt has ended, multiple
  simultaneous receiver candidates (the model permits offer delivery only
  while the sender's attempt remains live and the receiver has no
  candidate), probes, hints, rebuilds, backoff, rekey and rules outside its
  stated abstraction; it is not a proof of availability or of the Go
  implementation. TLC from TLA+ tools 1.7.3 (TLC 2.18) ran it.
  A separate bounded statement-state model checks Stage--erase--Activate,
  receipt-index transitions, tombstones and single use for two operations and
  two positions. Its recovery-discard transition leaves a suspended
  originator's period-zero copy intact and checks that the durable tombstone
  still fences it. Controls admit orphan activation while that originator
  retains period zero and restore index zero after use; they violate
  recovered-activation and single-use invariants. It does not model receipt bytes,
  request digests, a database or the Go implementation.
  A third bounded model follows the in-band exchange of section 11 on an
  established Channel with its Driver and one local Link; the item on the
  in-band rekey above says what it checks.
  CI does not run TLC. It checks that `formal/temporal/SHA256SUMS` lists
  exactly the models, each configuration, the README and the checker with
  their current hashes, and that `formal/temporal/RESULTS.md`, which records
  the run and its state counts, names that manifest.
- ProVerif 2.05 matched all 408 planned outcomes for this suite across the typed and default untyped modes.
  `formal/proverif/RESULTS.md` records the vectors and pins the replay plan and source manifest. The models in `formal/proverif/` cover secrecy, agreement,
  prekey-compromise impersonation resistance,
  both halves of hybrid forward secrecy, trusted-but-malicious peer confusion,
  one honest identity in both roles, consuming unconfirmed export, record
  direction/epoch separation, the record rekey's two-input compromise boundary,
  harvest-now-decrypt-later, statement-key origin, joint successor-certificate
  and predecessor-signature origin under one fixed predecessor,
  statement-state rollback and handshake rollback.
  The rollback model shows the handshake opened twice and stops there. That
  a Channel built on the second opening derives the message keys of the
  first and opens its records again (section 17) follows from the
  derivation in section 10 and is in no model. For a Link's exchange in
  which both lives of the responder draw one salt, `linkrollback.pv`
  queries 4 and 5 show the two lives deriving one channel root, sealing
  under one message key and position and adopting one channel.
  A bounded model of the section 11 rekey procedure (one epoch transition,
  at most three initiator attempts, confirmations and records on an
  attacker-controlled channel) checks that the initiator activates only an
  attempt the responder committed to, that the responder activates only one
  the initiator activated, and that a superseded commitment is never one the
  initiator activates; `formal/proverif/README.md` lists what it leaves out.
  One model of the in-band rekey of section 11 takes a Channel's root as a fresh
  value that its two endpoints hold and lets them run any number of offers and
  answers toward one next epoch, with attempt numbers that the attacker chooses.
  Its checks are structural. A party without the Channel's state does not learn
  the next epoch, and no frame other than one the peer made passes the admission
  tag, although that party holds both identity keys and the secrets of every
  offer and answer. A party that holds the active state of two Channels of one
  pair and binding, neither identity key and no use of a signer does not learn
  the next epoch of an in-band rekey that completes, and has an endpoint accept
  only an offer or an answer that the peer's own call signed for the same
  binding, channel instance identifier and cores. Where the two endpoints follow
  one in-band exchange that they ran honestly and outside the attacker's
  scheduling, and whose whole candidate is disclosed, the epoch after a further
  in-band rekey stays secret; where that candidate's epoch root alone is
  disclosed it stays secret also when the secrets of every offer and answer of
  that further rekey are disclosed, each once its frame is sent. Controls find
  that the holder reads the epoch it holds and has a frame of its own reach the
  responder's signature check, that with the use of the initiator's in-band
  signer it has an offer of its own accepted and reads the next epoch, and that
  a whole candidate with the secrets of the further exchange gives the epoch
  after it. Given a replacement, a Channel that replaces one is a fresh root in
  the model, which contains no handshake, attempt order, limit or timer;
  `formal/proverif/README.md` lists what it leaves out, and which pending values
  of section 17 it expresses and which it does not.
  Nine models of a Link's new-channel exchange check the Link claims of
  section 17 that name them: seven share one description of a single
  exchange, one gives two lives of a responder the same handshake, and one,
  bounded to one handshake in each direction and one life of each endpoint,
  checks two crossed exchanges. They contain no timer, so they say nothing
  about whether a pair of Links converges.
  Downgrade is absent by construction—there is no weaker handshake process—
  and is pinned by the wire/KAT tests rather than a separate symbolic query.
  The agreement queries of the handshake models are stated at the point
  where the responder has opened the first record. That the initiator is
  authenticated by its signature before any record, which section 17
  claims, is stated for a session by the bounded unconfirmed-export model
  alone (`formal/proverif/unconfirmed.pv` query 2).
  In the core reply-confirmation query, `auth.pv` query 7, both the direction keys and the modeled AAD constants differ. The result does not isolate key separation for equal caller AAD. In `record.pv` query 5, the record AAD itself includes the direction, as specified for Channel records.
  Three models describe the Envelope of section 9 and state as queries the
  envelope claims of section 17. `formal/proverif/envelope.pv` checks
  consumption only of content the initiator signed for that recipient,
  against a party that holds every secret of the recipient. Its sender
  discloses the encryption inputs and signs an attacker-selected ciphertext. The attacker also chooses which one of the sender’s two signing seeds to learn before signing. Each choice has its own signing-and-consumption guard. The abstraction includes every concrete honest ciphertext trace.
  `formal/proverif/envelopesecret.pv`
  checks the secrecy of the plaintext sealed to a recipient that keeps its
  secrets; and `formal/proverif/envelopecross.pv` checks the separation of an
  envelope's handshake from a session's in both directions. Those two retain
  the concrete symbolic AEAD. The models have an honest initiator only and no
  later compromise; `formal/proverif/README.md` says what they leave out. On
  the implementation the envelope claims rest
  on the tests of the root package (`envelope_consumption_test.go`,
  `envelope_test.go`).
- For a Link, the bounded temporal abstraction above checks a narrow
  convergence core under its explicit premises. The complete rules also rest
  on tests: each rule alone, two endpoints through the sequences that leave
  them on different channels and through loss, delay, restarts and input from
  a party without the keys, and a seeded search over such schedules that
  requires one common channel once the network is honest (`TestLinkSearch`,
  whose size `AKE_LINK_SEARCH_SEEDS` sets). A bounded model or search finds
  counterexamples in its state space; neither proves the full implementation
  for every schedule.

These results are not an independent cryptographic audit.

## 19. Evolution

Any change to Suite, labels, field order, framing, key lifecycle, signature
inputs, KDF inputs, confirmation rules or wire records defines a new
non-interoperable construction and requires deliberate rebaselining of the
KATs, the three Python generators, the documentation, the computational
argument, the CryptoVerif games, the temporal models and the ProVerif models.
The `conformance`
module independently reconstructs the signed-prekey, one-time-prekey,
handshake and Envelope statements, all fixed ake-specific composite representatives and
their ML-DSA components, and selected ML-KEM values and refusals (section 18);
a change to any value it covers requires rebaselining those checks too.

## 20. Forward-secure statement signatures

This optional service signs application statements independently of a Session
or Channel. It is a notary-style signature service: signatures are publicly
verifiable and transferable. It is not a threshold signature, a distributed
wallet, a transparency log, an RFC 3161 time-stamp token or evidence of a
trusted wall clock. A timestamp has cryptographic meaning only when the
application includes it in the statement and applies its own time policy.

The service is an AND composition of independent ML-DSA-87, Ed25519 and
XMSS-SHA2_10_256 keys. A verifier accepts only when all three signatures over
the same canonical input verify. The ML-DSA and Ed25519 components use the
parameterized ake-specific RFC 10073 framing of section 3 with these distinct
labels:

```
CertificateLabel = ASCII("AKE-STATEMENT-KEY-CERT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256")
StatementLabel   = ASCII("AKE-STATEMENT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256")
```

The label is both the ML-DSA context and the label in the composite
representative. Neither label is a registered RFC 10073 profile.

### XMSS profile and evolving state

The XMSS public key and signatures use RFC 8391 parameter set
XMSS-SHA2_10_256, OID 1: `n = 32`, `w = 16`, WOTS+ length 67 and tree height
10. The public key is the 68-byte RFC encoding
`uint32(1) || root || SEED`; a signature is the 2,500-byte RFC encoding. The
implementation accepts every 68-byte public encoding with OID 1 and otherwise
applies the RFC 8391 verification algorithm.

Key generation replaces the ordinary reusable WOTS+ master seed with the
forward-secure generator of the original XMSS construction. For a 32-byte
secret state `S_i`, with the RFC 8391 PRF and 32-byte big-endian encodings of
zero and one:

```
S_(i+1) = PRF(S_i, uint256(0))
L_i     = PRF(S_i, uint256(1))
sk_i,j  = PRF(L_i, uint256(j))             for j = 0..66
```

`L_i`, every `sk_i,j` and the superseded `S_i` are cleared after use. The
complete cached XMSS tree contains public nodes only. The independent 32-byte
initial state, XMSS randomizer key and public seed are filled directly into
caller-owned arrays from a separate capture of Go's default cryptographic
reader. The package verifies that capture's Go 1.27 concrete type at
initialization and refuses statement-key preparation if an earlier package
replaced it or a future Go toolchain changes that type. This avoids
constructing a throwaway expanded key that could retain an inaccessible copy
of period zero. A later assignment to `crypto/rand.Reader` does not redirect
the captured source. Periods 0 through 1022 sign ordinary statements. Period
1023 is reserved for one successor-key authorization and is never accepted as
an ordinary signature.

### Statement keys and certificates

A statement public key is 2,692 bytes:

```
StatementPublicKey = MLDSA87PublicKey || Ed25519PublicKey || XMSSPublicKey
```

It is independent of the ake Identity that certifies it. `Context` and
`Scope` are non-empty valid UTF-8 of at most 255 bytes. `Generation` is zero
and `Predecessor` is 48 zero bytes for an initial key. For a successor,
`Generation` is exactly its predecessor's generation plus one and
`Predecessor` is that predecessor's statement-key identifier.

The canonical certificate body is:

```
CertificateBody = ASCII("AKSC") || uint8(1)
                || Identity
                || uint16(len(Context)) || Context
                || uint16(len(Scope)) || Scope
                || uint64(Generation)
                || Predecessor
                || StatementPublicKey

StatementKeyID  = SHA384(CertificateBody)
CertificateSig  = CompositeSignFor(Identity.private, CertificateLabel,
                                   CertificateBody)
CertificateWire = CertificateBody || CertificateSig
```

Integers are big-endian. `Identity`, `Predecessor` and `StatementPublicKey`
have their fixed suite sizes and no length prefix. The complete composite
certificate signature is 4,691 bytes. A certificate is between 10,106 and
10,614 bytes, according to the two text lengths. Decoding rejects trailing
bytes and a generation/predecessor mismatch.

An initial certificate is accepted only against an independently pinned ake
identity, exact context and exact scope. It must be generation zero. The
application durably pins the resulting `StatementKeyID`; on restart it also
checks the complete `StatementKeyPin`. A successor certificate is never
accepted as an initial certificate.

### Statements and successor authorization

The statement kinds are 1 for an ordinary statement and 2 for a successor
authorization. For statement bytes `M`, key identifier `K`, XMSS leaf index
`i` and kind `kind`, the common input to all three signatures is:

```
StatementInput = ASCII("ake-statement-input-v1")
               || K || uint32(i) || uint8(kind) || SHA384(M)
```

The canonical 7,249-byte signature is:

```
StatementWire = ASCII("AKSG") || uint8(1)
              || K || uint32(i) || uint8(kind)
              || CompositeSignFor(StatementStaticKey.private, StatementLabel,
                                  StatementInput)
              || XMSSSign(i, StatementInput)
```

The leaf index inside the XMSS signature MUST equal the outer index. Ordinary
verification requires kind 1 and `i < 1023`; that verifier returns `i`.
Successor verification requires kind 2 and `i = 1023` and returns the verified
successor key. Verification is otherwise stateless. The application supplies
replay, authorization and monotonic-index policy.

A successor authorization signs the successor's `CertificateBody` as `M`.
Before signing, the implementation verifies the successor's identity
certificate, same identity, context and scope, generation increment and
predecessor. It advances and erases every unused ordinary XMSS state, signs
with leaf 1023 and commits index 1024. The application MUST publish and
durably store the exact successor certificate, operation identifier and
transition intent before this irreversible call, and retain them until an
exact retry returns the authorization and the certificate/authorization pair
has been delivered and durably pinned. Losing that certificate after the
final-leaf transaction commits can strand the lineage: the existing
authorization remains usable only if the same certificate body is
reconstructed and validly certified again. The predecessor cannot authorize a
different body.

### Authoritative state

`StatementPrivateState` is a versioned opaque byte string. Version 1 is:

```
ASCII("AKSK") || uint8(1) || StatementKeyID || uint32(nextIndex)
|| MLDSASeed || Ed25519Seed || XMSSState || XMSSRandomizerKey
|| XMSSPublicTree
|| SHA384(ASCII("ake-statement-private-state-v1") || all preceding bytes)
```

The seeds and XMSS values are each 32 bytes. `nextIndex` MUST be in the
inclusive range 0 through 1024. The four secret fields carrying the ML-DSA
seed, Ed25519 seed, XMSS state and XMSS randomizer key MUST each be nonzero;
their all-zero encodings are reserved for erased secret state. The public tree
is 65,504 bytes and
serializes levels from leaves to root. Level zero contains leaf indices 0
through 1023 in increasing order, level one contains its 512 parents in
increasing tree-index order, and so on through the one-node root at level 10;
every node is 32 bytes. The complete state is 65,737 bytes. The checksum
detects accidental damage, not malicious replacement or rollback. A
well-formed old state passes it; rollback protection comes from the
authoritative backend's monotonic fence.

Every signing request has a caller-assigned, durable, nonzero 32-byte
operation identifier scoped to one statement key. The request digest is
SHA-384 over the statement-input label, key identifier, kind and complete
statement bytes, without an XMSS index. The backend allocates the index only
inside its serialized transaction. Reusing an operation identifier with the
same digest returns the stored receipt; using it with another digest fails.

Provisioning uses a nonzero 32-byte public creation identifier and the
following protocol:

1. `Stage` durably copies the initial state but keeps it unavailable to
   signing. An exact retry is idempotent.
2. After `Stage` acknowledges, the originating publisher erases both its
   borrowed Stage copy and local period-zero state.
3. Only then may that same publisher call `Activate`. An exact retry is
   idempotent. No independent recovery worker may activate the record: the
   originator might be suspended while still holding period zero.
4. If the originating provisioning handle is lost before activation is
   reconciled, backend-specific recovery destroys and permanently tombstones
   the staged key. It provisions a fresh key; it never activates the orphan.
5. `Discard` destroys an absent, staged or active record for the matching
   creation identifier and writes the permanent key tombstone. `Retire`
   destroys an active key and writes the same tombstone. Both are idempotent.
6. `Transact` serializes one key, invokes its single-use update callback once,
   atomically replaces the state and stores the request digest and receipt,
   and only then releases the receipt. If commit succeeds but its response is
   lost, the exact retry returns that receipt without signing again.

The signer verifies the returned receipt against the requested key, kind
and content and checks that its authenticated outer and XMSS leaf indices
agree. An ordinary statement must use a leaf before the reserved final leaf.
On an ordinary retry the signer has no independently expected index.
Successor authorization always uses the reserved final leaf, and the signer
checks that index on every successor receipt. For either kind the backend
MUST return the exact receipt committed for that key, operation identifier
and request digest.

The backend MUST clear every superseded and aborted state and every
uncommitted receipt. It MUST keep generated receipts private until the state
replacement and receipt commit are atomic: exposing two different XMSS
signatures from one leaf is unsafe. Retirement invalidates stored receipts;
an old operation retry fails. Tombstones outlive staged records and receipt
cleanup. The ordering and erasure obligations cover write-ahead logs,
replicas, snapshots and backups, not only the active row. Deployments normally
need cryptographic erasure plus an independently protected monotonic fence.
Go's `clear` is best effort.

### Security boundary

Suppose the backend has committed state for next index `i`. Compromise then
reveals the static ML-DSA and Ed25519 seeds, the current XMSS state, its
randomizer key and every public tree node. It permits signatures at `i` and
later indices. Under collision resistance of the SHA-384 content framing, the
one-way/PRF assumption for the exact evolving generator and unforgeability of
XMSS, it does not permit a valid signature on new statement content at an
index below `i`, provided every superseded state and uncommitted receipt was
irrecoverably erased. This claim is about signed
content, not unique signature bytes: after the reusable ML-DSA seed is
disclosed, a different randomized composite witness can verify for content
that was already signed at that position. Replays are identified by the key,
position and statement content. The property is per key generation. A
verified, non-rolled-back successor chain carries it across rotations only
while each accepted successor satisfies both origin premises: at least one
identity-signing component remains unexposed through certificate acceptance,
and predecessor evolving state at or before the reserved position is not
disclosed before the final-position transaction commits. A compromise before
either step can authorize an attacker-chosen successor and ends that lineage
claim.

This is forward-secure signing, not trusted dating. An attacker controlling a
current state can put an old timestamp in a newly signed statement. A verifier
learns a certified key generation and XMSS position, not when real time that
position was used. Existing signatures can always be replayed unless the
application records them.

Rollback, cloning an initial state, restoring a snapshot or allowing two
authorities to sign from one state can reuse an XMSS leaf and invalidates the
single-use and forward-security claims. The package cannot detect a
well-formed rollback locally. The static AND composition remains publicly
verifiable and transferable; it provides no deniability.

The public statement API refuses every generation, signing, restoration and
verification operation while FIPS 140-only enforcement is active. A caller
that deliberately enters Go's explicit `fips140.WithoutEnforcement` scope has
disabled that check for the scope. The software XMSS service is not an
approved service of Go's validated cryptographic module, and this project
makes no SP 800-208 validation claim.

## 21. References

- [AKE-COMP] The ake project maintainers. "Conditional Security Analysis of
  ake-pq-v1." Project technical note, December 2026.
  [`formal/computational/ake.pdf`](formal/computational/ake.pdf).

- [X3DH] M. Marlinspike, T. Perrin. "The X3DH Key Agreement Protocol." Signal,
  2016. <https://signal.org/docs/specifications/x3dh/>
- [PQXDH] E. Kret, R. Schmidt. "The PQXDH Key Agreement Protocol." Signal,
  2023. <https://signal.org/docs/specifications/pqxdh/>
- [PQXDH-FV] K. Bhargavan, C. Jacomme, F. Kiefer, R. Schmidt. "Formal
  verification of the PQXDH Post-Quantum key agreement protocol for end-to-end
  secure messaging." USENIX Security 2024.
- [COMPOSITE] M. Ounsworth et al. “Composite Module-Lattice-Based Digital
  Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure.”
  RFC 10073, November 2026. <https://www.rfc-editor.org/rfc/rfc10073.html>
- [HKDF] H. Krawczyk. "Cryptographic Extraction and Key Derivation: The HKDF
  Scheme." Cryptology ePrint Archive, Paper 2010/264. See also RFC 5869.
- [KEMCOMB] F. Giacon, F. Heuer, B. Poettering. "KEM Combiners." Cryptology
  ePrint Archive, Paper 2018/024.
- [HYBRID] N. Bindel, J. Brendel, M. Fischlin, B. Goncalves, D. Stebila.
  "Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange."
  Cryptology ePrint Archive, Paper 2018/903.
- [DUALPRF] M. Backendal, M. Bellare, F. Günther, M. Scarlata. "When Messages
  are Keys: Is HMAC a dual-PRF?" Cryptology ePrint Archive, Paper 2023/861.
- [SP800-227] NIST Special Publication 800-227, "Recommendations for Key
  Encapsulation Mechanisms." 2025.
- [XMSS] J. Buchmann, E. Dahmen, A. Hülsing. "XMSS — A Practical
  Forward Secure Signature Scheme Based on Minimal Security Assumptions."
  Cryptology ePrint Archive, Paper 2011/484.
- RFC 8391, "XMSS: eXtended Merkle Signature Scheme." May 2018.
- NIST Special Publication 800-208, "Recommendation for Stateful Hash-Based
  Signature Schemes." October 2020.
- RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 3629 (UTF-8), FIPS 203
  (ML-KEM), FIPS 204 (ML-DSA), FIPS 186-5 (Ed25519), NIST SP 800-38D (GCM).

## Appendix A. Registry

This appendix lists every assigned value of the construction in one place.
It defines nothing: each entry names the section that does, and that section
governs where the two differ. A test in the repository checks that the label
table lists exactly the labels the implementation uses.

### Wire kinds (section 15)

Every encoded record of the handshake begins with version `0x01` and a kind.

| Kind | Record | Size in bytes |
|---|---|---|
| `0x01` | Bundle | 7391 + len(ID_B) |
| `0x02` | InitialMessage | 9023 + len(ID_A) + len(ID_B) + len(AppInfo) |
| `0x03` | OneTimePreKey | 6361 |
| `0x04` | Envelope | 38 + len(InitialMessage) + len(Plaintext) |

### Channel record header (section 10)

| Field | Value |
|---|---|
| Version | `0x01` |
| Direction | `0x00` initiator to responder, `0x01` responder to initiator |
| Header size | 14 bytes |

### Frame kinds (sections 12 and 13)

The first byte of a Driver's frame, and the byte after the channel tag in a
Link's.

| Kind | Frame | Defined in |
|---|---|---|
| `0x00` | record | section 12 |
| `0x01` | control frame, 42 bytes; direction `0x00` confirmation, `0x01` reply | section 12 |
| `0x02` | answer, a Link's only | section 13 |
| `0x03` | refusal, a Link's only | section 13 |
| `0x04` | in-band offer, with an in-band signer only | sections 11 and 12 |
| `0x05` | in-band answer, with an in-band signer only | sections 11 and 12 |
| `0x06` to `0xFF` | reserved | |

### Record types (sections 12 and 13)

The first byte of the plaintext of a record that a Driver seals.

| Type | Record | Payload | Defined in |
|---|---|---|---|
| `0x00` | application data | the application's plaintext | section 12 |
| `0x03` | epoch opener | 8-byte count | section 12 |
| `0x04` | answer | empty | section 13 |
| `0x05` | echo | 16-byte nonce | section 13 |
| `0x06` | ready | 16-byte nonce | section 13 |
| `0x07` | abandoned | empty | section 13 |
| `0x01`, `0x02`, `0x08` to `0xFF` | reserved | | |

### Handshake purposes (sections 12 and 13)

| Value | Purpose |
|---|---|
| `0x01` | new channel |
| `0x02` | rekey |

The purpose record is 1 byte for a Driver or a Channel and 57 bytes for a
Link, under different labels.

### Labels

A label separates one use of a hash, a key derivation or an authenticated
encryption from every other. `ake-pq-v1` is the prefix of the suite string
(section 2) and is not a label of this table.

| Label | Separates | Defined in |
|---|---|---|
| `ake-spk-v1` | the signed input of a signed prekey | section 4 |
| `ake-spk-id-v1` | the identifier of a signed prekey | section 4 |
| `ake-otk-v1` | the signed input and digest of a one-time prekey | section 5 |
| `ake-handshake-v1` | the initiator's handshake commitment | section 6 |
| `ake-transcript-v1` | the transcript hash | section 6 |
| `ake-kdf-v1` | the session key derivation | section 7 |
| `ake-dir-i2r-v1` | the session's initiator-to-responder key | section 9 |
| `ake-dir-r2i-v1` | the session's responder-to-initiator key | section 9 |
| `ake-export-v1` | exported secrets, by caller label | section 9 |
| `ake-session-binding-v1` | the session binding | section 9 |
| `ake-envelope-v1` | an envelope's associated data | section 9 |
| `ake-envelope-v1/` | an envelope's application info (reserved prefix) | section 9 |
| `ake-envelope-transcript-v1` | the transcript hash of an envelope's handshake | section 9 |
| `ake-envelope-signature-v1` | the signed input of an envelope: its handshake commitment and its record | section 9 |
| `ake-record-root-v1` | the export a Channel is keyed from (reserved) | section 9 |
| `ake-record-rekey-input-v1` | the export a Channel's rekey takes (reserved) | section 9 |
| `ake-record-rekey-chain-v1` | the initial rekey secret | section 10 |
| `ake-record-i2r-v1` | a record epoch's initiator-to-responder chain | section 10 |
| `ake-record-r2i-v1` | a record epoch's responder-to-initiator chain | section 10 |
| `ake-record-message-key-v1` | a record's message key | section 10 |
| `ake-record-next-chain-v1` | the next chain key | section 10 |
| `ake-record-aad-v1` | a record's effective associated data | section 10 |
| `ake-record-rekey-context-v1` | the public context of a rekey | section 11 |
| `ake-record-rekey-cq-v1` | the carried secret's commitment | section 11 |
| `ake-record-rekey-ch-v1` | the rekey input's commitment | section 11 |
| `ake-record-rekey-tq-v1` | the carried secret's share | section 11 |
| `ake-record-rekey-th-v1` | the rekey input's share | section 11 |
| `ake-record-rekey-er-v1` | the next epoch root | section 11 |
| `ake-record-rekey-rs-v1` | the next rekey secret | section 11 |
| `ake-record-rekey-sx-v1` | a rekey's public HMAC after the shares | section 11 |
| `ake-record-rekey-confirm-v1` | a rekey confirmation's tag | section 11 |
| `ake-record-inband-admit-v1` | an epoch's admission key | section 11 |
| `ake-record-inband-offer-v1` | the tag of an in-band rekey offer | section 11 |
| `ake-record-inband-answer-v1` | the tag of an in-band rekey answer | section 11 |
| `ake-record-inband-transcript-v1` | the hash of an in-band rekey exchange | section 11 |
| `ake-record-inband-rekey-input-v1` | the rekey input of an in-band rekey | section 11 |
| `ake-record-inband-offer-sig-v1` | the signed input of an in-band rekey offer | section 11 |
| `ake-record-inband-answer-sig-v1` | the signed input of an in-band rekey answer | section 11 |
| `ake-record-channel-instance-v1` | a channel's instance identifier | section 11 |
| `ake-record-driver-v1` | the associated data of a Driver's records | section 12 |
| `ake-record-handshake-purpose-v1` | the 1-byte purpose record | section 12 |
| `ake-record-channel-tag-v1` | the export a channel tag is cut from (reserved) | section 13 |
| `ake-record-link-refusal-v1` | the export a refusal is keyed from (reserved) | section 13 |
| `ake-record-link-root-v1` | the export a Link's channel is keyed from (reserved) | section 13 |
| `ake-record-link-salted-root-v1` | the channel root under the responder's salt | section 13 |
| `ake-record-link-options-v1` | the options digest, and a Link's record associated data | section 13 |
| `ake-record-link-purpose-v1` | the 57-byte purpose record | section 13 |
| `ake-record-link-refusal-options-v1` | the refusal code | section 13 |
| `ake-replenishment-batch-v1` | the identifier of a replenishment batch, local to one party | section 16 |
| `ake-statement-input-v1` | the digest and signed input of a statement or successor authorization | section 20 |
| `ake-statement-private-state-v1` | the checksum of an opaque statement private state | section 20 |

### Sizes and limits

A party id, a context and an application info are valid UTF-8 as well as
within the limits below (section 2).

| Quantity | Value | Defined in |
|---|---|---|
| party id, context, `AppInfo` | 1 to 255 bytes | section 3 |
| an envelope's application info | 1 to 239 bytes | section 3 |
| an envelope's plaintext | at most 2^32 - 17 bytes, 2^31 - 9827 where lengths are 32-bit | section 9 |
| an envelope's associated data | at most 2^32 - 24 bytes, 2^31 - 80 where lengths are 32-bit | section 9 |
| a Session record's plaintext | at most 2^36 - 32 bytes, 2^31 - 29 where lengths are 32-bit | section 9 |
| a Session record's associated data | at most 2^32 - 1 bytes, 2^31 - 57 where lengths are 32-bit | section 9 |
| an export label | 1 to 2^32 - 1 bytes, 2^31 - 170 where lengths are 32-bit | section 9 |
| one-time prekey batch | at most 4096 records | section 3 |
| a Channel record | its plaintext and 42 bytes: the 14-byte header, the 12-byte IV and the 16-byte tag | section 10 |
| a Channel record's plaintext | at most 68,719,476,704 bytes (2^32 - 2 blocks of 16) and at most the largest length less 42, 2^31 - 43 where lengths are 32-bit; a Driver's or a Link's plaintext one byte less than the first, and at most the largest length less 44 or 52, 2^31 - 45 or 2^31 - 53 where lengths are 32-bit | section 10 |
| a Channel record's associated data | at most 2^32 - 1 bytes, 2^31 - 44 where lengths are 32-bit | section 10 |
| a Driver's `ChannelAAD` | at most 2^32 - 29 bytes, 2^31 - 72 where lengths are 32-bit | section 12 |
| a Link's `ChannelAAD` | at most 2^32 - 115 bytes, 2^31 - 158 where lengths are 32-bit | section 13 |
| a Driver data frame | its plaintext and 44 bytes: the frame kind, the record type and the record's 42 | section 12 |
| a Link data frame | its plaintext and 52 bytes: the channel tag, the frame kind, the record type and the record's 42 | section 13 |
| a Link control frame | 50 bytes: the channel tag and the Driver's 42-byte control frame | section 13 |
| rekey confirmation and reply | 40 bytes | section 11 |
| rekey candidates a responder holds | at most 4 | section 11 |
| in-band candidates a responder holds | at most 1, beside the others, and one more while an answer is being made | section 11 |
| admission key, channel instance identifier | 32 bytes each | section 11 |
| the core of an in-band offer or answer | 1608 bytes | section 11 |
| the signature of an in-band offer or answer | 4691 bytes | section 11 |
| in-band offer, in-band answer | 6331 bytes each: the core, the signature and the 32-byte admission tag | section 11 |
| a Driver in-band frame | 6332 bytes: the frame kind and the offer or the answer | section 12 |
| a Link in-band frame | 6340 bytes: the channel tag and the Driver's 6332-byte in-band frame | section 13 |
| rekeys aborted in a row, with an in-band signer | 3, of either kind: then a Driver requires a rebuild and a Link seeks a new channel | sections 12 and 13 |
| replaced channels a Link keeps for receiving, with an in-band signer | at most 8 | section 13 |
| replay window | default 64, at most 4096 | section 10 |
| `MaxSkip` | default the smaller of the replay window and 64, at most the replay window | section 10 |
| `RekeyGrace` | default 64, at most 4096 | section 11 |
| channel tag | 8 bytes | section 13 |
| salt, echo nonce | 16 bytes each | section 13 |
| refusal code | 16 bytes | section 13 |
| options digest | 48 bytes | section 13 |
| channel candidates a Link holds | at most 8 | section 13 |
| accepted handshakes a Link holds unopened | at most 8, each for `T` | section 13 |
| handshake digests a Link remembers | at most 64 | section 13 |
| echoes a Link leaves unanswered on a channel, in one sending epoch | at most half of `MaxSkip`: resent only below a quarter, and a running probe's once more past it when a record of the peer's opens, one for each probe below three eighths, then one for each probe that follows a record of the peer's; the three shares are `floor(MaxSkip / 2)`, `floor(MaxSkip / 4)` and `3 floor(MaxSkip / 8)`; a ready answers the echoes up to the first of its test, and the others that test sealed stay counted toward the three eighths and the half, and not toward the quarter; the echoes of the attempt a channel was made by are not counted, and are past what the peer opened for `T / 2` at most | section 13 |
| handshakes a party on the path draws from one Link endpoint in `1000 T` | the sum of three sources, which no schedule tried exceeds, measured with `T = 30 r`: about 174 by the request step and the confirmation step, 160 by the probe step and 125 by requests brought forward | section 13, "Limits" |
| signed-prekey timestamp ahead of the clock | at most 5 minutes | section 16 |

### Timers

`r` is the resend interval and `T` the rekey timeout; both are chosen by the
application, and a Link requires `16 r <= T <= 32 r`. The schedule of an
endpoint with an in-band signer has the defaults its four rows give;
nothing else here has a fixed default.

| Timer | Value | Defined in |
|---|---|---|
| retransmission of a confirmation, an epoch opener, a handshake | every `r` | sections 12 and 13 |
| an echo, sealed anew each time | every `r`; for a confirmation or a probe, on the current channel, within the limit on unanswered echoes; an attempt's echoes (rule 6) are on its own channel and are not counted | section 13 |
| a repeated reply | at most one per `r` | section 12 |
| a rekey attempt before the initiator aborts it | `T` | section 12 |
| an epoch opener kept by the responder | `T` after it activated | section 12 |
| unnamed rekey candidates before the responder destroys them | `T` after the last handshake; with an in-band signer, also after an in-band answer made anew, or at the deadline of a step that expires, where that is later, committed or not, and a cached answer sent again moves nothing | section 12 |
| loss reported as unknown | `T` after entering the epoch | section 12 |
| retransmission of an in-band offer | every `r` | section 12 |
| a repeated in-band answer | at most one per `r` | section 12 |
| a new in-band answer | at most one per `r` | section 12 |
| in-band signatures that fail verification | at most 4 within any `r`, at each endpoint | section 12 |
| an in-band attempt, from its offer to its reply | `T` | section 12 |
| a call to the in-band signer | its context ends at most `T` of real time after the Driver made it, when it began the step that signs, or earlier; a signer that does not heed its context is not stopped | section 12 |
| the next in-band attempt after an aborted one | one `RekeyInterval` after the abort | section 12 |
| `RekeyInterval` | default 2 minutes | section 12 |
| `RekeyAfterRecords` | default `2^20` application records | section 12 |
| `IdentityInterval` | default 1 hour; the endpoint with the higher key waits 1.25 times its interval | section 13 |
| `MaxKeyAge` | default 2 hours | section 13 |
| a replaced channel kept for receiving | `T` from the latest time after the zero time given at the replacement; replaced on a clock still before the zero time, until that span after the zero time, and with no end in time on a clock that never reaches it | section 13 |
| a channel attempt, from its start to its adoption | `T` | section 13 |
| a channel candidate's life | `T` | section 13 |
| eviction of the oldest candidate from a full table | once it is `T / 4` old | section 13 |
| handshakes admitted | at most 8 per `T / 4` | section 13 |
| an accepted handshake held unopened | `T` | section 13 |
| a remembered handshake digest | `T` | section 13 |
| a confirmation, a probe | `T / 2` | section 13 |
| probes started | at most one per `T` | section 13 |
| request step | from `r` (L) or `2 r` (H), doubling with each request to `8 T`, when an attempt answers the request or the application says it cannot, and not when a request that stands is repeated; delay drawn from 1 to 1.5 times the step; halved, down to its start, once for every `8 T` since the next request was last due, when a seek begins and when the current channel is destroyed on a failed confirmation or on the peer's abandoned record, seeking already or not; nothing else brings it down but the application | section 13 |
| confirmation step | from `r`, halved once for every `8 T` since the channel given up before, down to `r`; delay drawn from 1 to 1.5 times the step, then doubling to `8 T` | section 13 |
| probe step | from `2 r`, halved once for every `8 T` since the probe that failed before, down to `2 r`; a failed probe delays the next by the step, then doubling to `8 T` | section 13 |
| the request after a refusal | `8 T` after the refusal, with the request step put at `8 T`; a later time that stood is kept | section 13 |
| a hint's request without a channel | at most one per `8 T` | section 13 |
| a hint's request after a channel given up | no earlier than the end of the delay drawn from the confirmation step | section 13 |
| a request brought forward by a record refused as too far ahead | at most one per `8 T`, on the allowance of a hint's request, which a hint beside a channel also uses; for the record and for such a hint, only in a seek beside a channel that has lasted `8 T` | section 13 |
| the first request of a seek that a failed probe begins | at once, and no earlier than `8 T` after a record refused as too far ahead, or a hint beside a channel, was last let bring a request forward | section 13 |
| an attempt started with no request standing | refused before the time of the next request; from then on it is that request; a request stands until an attempt answers it, the seek ends or a channel is given up | section 13 |
