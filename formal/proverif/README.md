# Symbolic models

This directory contains 29
[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) models of
`ake-pq-v1`. They check the claims in [SPEC.md](../../SPEC.md) that are listed
below against an active Dolev–Yao network attacker that controls the public
prekey directory and receives the key compromises named by each model. The
handshake and Envelope models run unbounded sessions; the dual-role,
unconfirmed-export, rekey-procedure and crossing models are bounded as their
rows state.

The models check the construction, not the Go implementation. The deterministic
KATs and the separate Python re-derivation tie the implementation to the byte
specification; these models tie the specification to its symbolic claims.

[ANALYSIS.md](../../ANALYSIS.md) maps these models to the repository's other
assurance layers. The sibling [computational note](../computational/README.md)
is a handwritten conditional argument, and the sibling
[CryptoVerif games](../cryptoverif/README.md) prove selected computational
steps mechanically; neither is an executable symbolic model or an
independent security assessment.

## Running

ProVerif 2.05 is required. All 408 outcomes matched in the recorded replay,
which `RESULTS.md` describes: it is made of more than one run. To reproduce them
in both modes, run the replay driver from the repository root. Set `PROVERIF` if
the executable is outside your PATH. The recorded replay accepts the three 2.05
executable SHA-256 values in `RESULTS.md`.

```sh
python3 -I formal/proverif/replay.py
```

The driver verifies the source manifest and prints the directory containing
the exact inputs, their per-query plan and the raw output of each invocation.
For `auth.pv` it reads the first three results from the whole untyped input
and the first four from the whole typed input, then stops each process.
It runs the remaining authentication queries individually. It also runs every
query of `envelopecross.pv` and `unconfirmed.pv` individually in both modes.
Each of these 41 inputs keeps the selected query, the declarations and the
entire process. Typed inputs prepend `set ignoreTypes = false.` and a newline.
All other models run as whole inputs to completion.

In each mode, only `auth.pv` query 5, `envelopecross.pv` query 1 and
`unconfirmed.pv` query 2 use `-set redundancyElim no`, which retains
redundant Horn clauses. Every other query uses the default search settings.
The fast plan check verifies input hashes, options and expected results
against the digest recorded in [RESULTS.md](RESULTS.md).

```sh
python3 -I formal/proverif/replay.py --check-plan > plan.tsv
```

`check.sh` performs the static drift checks (the manifest, the pinned `ake.pvl`,
the Link and Envelope blocks) and then runs every model whole with default
settings. That is not how `RESULTS.md` was produced; it is not expected to
finish for `auth.pv`, `envelopecross.pv` or `unconfirmed.pv`. `replay.py` is the
reproduction of record. `FORMAL_SKIP` names models that a run of `check.sh`
leaves out and reports as skipped, after the static checks, which cover every
model; with those three named, the run finishes. To run `check.sh`, or to
inspect a model directly, use the following commands.

```sh
formal/proverif/check.sh                # default untyped mode
FORMAL_TYPED=1 formal/proverif/check.sh # typed mode
# without the three models that do not finish whole:
FORMAL_SKIP="auth.pv envelopecross.pv unconfirmed.pv" formal/proverif/check.sh
# one model with traces:
proverif -lib formal/proverif/ake formal/proverif/auth.pv
```

`check.sh` compares every result, in order, with the model's `(* expect: *)`
line. An expected attack that disappears fails the check just like a broken
proof: either the model or the protocol changed and needs review. It runs
every `*.pv` model in this directory and refuses to run if one is missing
from `MODEL-SHA256SUMS`. The checker also pins the shared model digest,
because seven models hold their own copy of a role of `ake.pvl`, a mirror
that a change to `ake.pvl` does not reach:
`rollback.pv` mirrors the receiver role to insert a causal restore barrier,
and the responder that publishes its prekeys, to run the restored receiver
beside the original (`ResponderRolledBack`);
`unconfirmed.pv` mirrors both handshake roles to replace built-in
confirmation with consuming export, and that responder for one that runs
once, discloses its prekey secrets and exports (`ExportResponder`); `insider.pv` mirrors the receiver role
and that responder, for a responder with a trust
table of two peers (`TrustedAcceptTail`, `SharedResponder`); `dualrole.pv`
mirrors that responder for one that runs once (`ResponderOnce`); and the
three Envelope models mirror both handshake roles as the two envelope
roles, and each mirrors that responder as its own `EnvelopeRecipient`,
which is outside the description the three share and so outside what the
checker compares between them. A changed `ake.pvl` fails the check until every
mirror has been reviewed and the pinned digest updated.
Seven of the Link models share one description of the exchange; the checker
compares the seven copies first and runs nothing if one differs. The three
Envelope models share one description of the two envelope roles, and the
checker verifies the origin model’s chosen-ciphertext step and compares the remaining text of those three copies.

The replay plan binds every effective ProVerif argument, the input and
shared library bytes, the replay driver, the 2.05 source archive and the
accepted executable digests.

CI verifies the source manifest and the replay plan against the digests in
`RESULTS.md`. Run ProVerif by hand when a model or the protocol changes.

## What is checked

Twenty-nine models contain 108 security queries and 96 reachability guards. Of
the security queries, 85 hold and twenty-three deliberately find attacks at
documented trust boundaries. Seventy-one of the holds are named structural,
bounded or specialization checks (auth queries 6 and 8, insider query 2, which
is the trust-wiring assertion of auth query 6 for a responder with two trusted
peers, rollback query 2, which is the agreement of auth query 4 for the receiver
role that the rollback model mirrors, the five record direction/epoch/erasure
queries, the two record rekey-input queries, the two bounded dual-role queries,
the record confirmation-separation query, the six rekey confirmation-exchange
queries, the ten bounded rekey-procedure queries, the thirteen in-band rekey
queries, the two bounded unconfirmed export queries, the nineteen Link queries,
the two queries that keep an Envelope's handshake and a session's apart, and the
five bounded statement-signature correspondence queries), leaving fourteen
independent positive security results.
"Independent" has a narrow meaning here: the query is stated for the
protocol's own roles in unbounded sessions, and it is not a structural
assertion about how a model is wired, a bounded check, or a specialization
of a query of another model. It does not mean that the fourteen are
independent of one another. Two pairs among them are the plain and the
injective form of one claim (auth queries 4 and 5, and envelope queries 1
and 2): the injective form implies the plain one, and both are counted
because they are separate queries of one model that the tool proves
separately. What the injective form of the envelope pair adds to the plain
one holds by the shape of its model, as the table says at that query.
Every
reachability guard is expected to be false: ProVerif must find an execution
reaching the guarded event, preventing a security query from holding only
because its antecedent is unreachable. The typed and untyped runs must
produce the same result vector.

| Model | Query | Claim | Expected |
|---|---:|---|---|
| `auth.pv` | 1 | An honest identity accepts only its signed SPK tuple, unless that identity secret leaked | holds |
| | 2 | The same claim without the identity-compromise exception | attack |
| | 3 | An honest identity accepts only its signed hybrid OTK tuple, unless that identity secret leaked | holds |
| | 4 | Receiver authentication of the initiator and agreement on the complete handshake, stated at the point where the receiver has opened the first record (see the modeling choices) | holds |
| | 5 | Injective agreement / one opening per initiator session under monotonic OTK consumption | holds |
| | 6 | Structural trust-wiring assertion: the receiver opens only for the caller-supplied expected initiator id and trusted identity key | holds |
| | 7 | Opening the reply confirms responder key possession in the model. The two directions use different keys and distinct AAD constants (`adFirst` and `adReply`), so this reflection check does not isolate key separation when callers choose equal AAD | holds |
| | 8 | Named prekey-compromise impersonation regression: compromising every responder prekey secret does not permit initiator impersonation without the initiator identity secret | holds |
| | 9–12 | Matching honest SPK acceptance, OTK acceptance, receiver opening and reply opening are each reachable. The opening guards also witness disclosure of that OTK’s ML-KEM decapsulation key | reachable |
| `secrecy.pv` | 1–2 | Honest first messages and replies remain secret without key compromise | holds |
| | 3 | The first message that carries the secret payload reaches the receiver and opens. The guard names that payload, so a session that carries the public payload does not satisfy it | reachable |
| `fs.pv` | 1 | Later identity and SPK compromise does not recover an honest first message while the one-time X25519 and ML-KEM secrets stay erased | holds |
| | 2 | Revealing both one-time private contributions as well also recovers that recorded message | attack |
| `fs_x25519.pv` | 1 | Later identity, SPK and one-time ML-KEM compromise still does not recover a first message while the one-time X25519 scalar stays erased | holds |
| | 2 | The first message that carries the protected payload reaches the receiver and opens before compromise | reachable |
| `hndl.pv` | 1 | Recorded traffic survives later compromise of every classical secret (both identity keys, the SPK, the one-time X25519 scalar and the initiator's ephemeral scalar) while the one-time ML-KEM secret stays hidden | holds |
| `hndl_kemleak.pv` | 1 | The same claim after ML-KEM compromise too; a negative sanity check | attack |
| `insider.pv` | 1 | A trusted peer whose identity secret the attacker owns cannot make the responder attribute an opening to honest A, though A also starts sessions toward that peer's key and any other the attacker names | holds |
| | 2 | Structural trust-wiring assertion, that of `auth.pv` query 6 with two trusted peers: every opening is bound to the exact externally trusted id/key pair | holds |
| | 3 | The shared responder accepts the malicious trusted peer M under M's exact id/key pair | reachable |
| | 4 | The shared responder opens for honest A, the premise of query 1 | reachable |
| | 5 | Honest A signs a handshake toward a peer key the attacker named, the handshake an insider would relay | reachable |
| `dualrole.pv` | 1–2 | Bounded specialization: agreement and reply confirmation still hold when one honest identity acts in both protocol roles | holds |
| | 3–4 | Both paths involving the dual-role identity execute with matching initiator/receiver transcripts | reachable |
| `unconfirmed.pv` | 1 | Bounded specialization (one receiver session): a root consumed before built-in key confirmation remains secret unless the receiver's identity key is disclosed; with every prekey secret disclosed, that key alone gives the root, so this is not a forward-secrecy statement | holds |
| | 2 | Bounded specialization (one receiver session): a receiver's unconfirmed export agrees on peer identities and transcript with the initiator's export, with the receiver's identity key and every prekey secret disclosed and the initiator starting sessions toward any peer. The receiver's event follows its signature check and precedes any record, so this is the query that states the initiator's authentication by its signature alone | holds |
| | 3 | The receiver decrypts an external confirmation under the exported root | reachable |
| | 4 | The disclosed identity key is usable: the attacker learns the export | reachable |
| | 5 | The initiator signs a handshake toward a peer other than the receiver, the session a relay would start from | reachable |
| | 6–8 | The receiver's prekey secrets are disclosed: the attacker learns the signed prekey's scalar, the one-time prekey's X25519 scalar and its ML-KEM decapsulation key, none of which the identity key gives (with its part of the disclosure removed, each query holds) | reachable |
| `record.pv` | 1–2 | Structural ideal-model check: first and second record plaintexts stay secret after the later receive-chain state leaks | holds |
| | 3 | Structural ideal-model check: the next-epoch plaintext stays secret when its retained next rekey secret is disclosed | holds |
| | 4 | Structural ideal-model check: every opening corresponds to a send in the same direction, epoch and sequence domain | holds |
| | 5 | Structural ideal-model check: an initiator-to-responder record cannot reflect into the reverse direction. Both the record AAD and the chain key depend on direction | holds |
| | 6–7 | Structural ideal-model check: the chained next epoch stays secret when only the fresh handshake root or only the carried rekey secret is disclosed | holds |
| | 8 | Disclosing both rekey inputs recovers the next-epoch record | attack |
| | 9–14 | Record opening is reachable in both directions, in the later epoch, and in all three rekey-compromise scenarios | reachable |
| | 15 | A matching staged root produces a rekey confirmation | reachable |
| | 16 | Crossed independent fresh roots cannot produce the same rekey confirmation | holds |
| `rekeyconfirm.pv` | 1–2 | Structural ideal-model check: with the confirmations exchanged on an attacker-controlled channel and every attempt carrying an attempt value the attacker chooses, bound into the confirmation of both directions, an endpoint's verification succeeds only if its peer staged the same next-epoch root, so crossed handshakes and reflected values are refused. In this model the responder process sends its reply only after it has verified the initiator's confirmation; that order is how the process is written, not something these queries prove. `rekeyprocedure.pv` query 1 proves the related property that the initiator activates only an attempt the responder committed to | holds |
| | 3–4 | Structural ideal-model check: the same after the carried rekey secret is disclosed, while the fresh handshake roots stay secret | holds |
| | 5–6 | Structural ideal-model check: the same when the fresh handshake roots are disclosed and endpoints also stage fresh roots the attacker chooses, while the carried rekey secret stays secret | holds |
| | 7 | Disclosing both rekey inputs lets the attacker forge the peer's confirmation | attack |
| | 8–14 | Every verification event that queries 1–7 have as a premise is reachable: the initiator's in all four cases, and the responder's in the three cases its queries cover | reachable |
| `rekeyprocedure.pv` | 1 | Bounded ideal-model check of the rekey procedure for one epoch transition, with at most three initiator attempts and every confirmation, reply and record on an attacker-controlled channel: the initiator activates only an attempt the responder committed to, under the same attempt number | holds |
| | 2 | Same setting: the responder activates only an attempt the initiator activated | holds |
| | 3 | Same setting, superseding safety: no execution contains both the responder releasing its commitment to an attempt and the initiator activating that attempt, in either order | holds |
| | 4 | Same setting, no carry-over: the initiator activates only an attempt whose reply it verified, so an authorization does not pass from an aborted attempt to the next | holds |
| | 5–7 | Queries 1–3 after the carried rekey secret is disclosed, while the fresh handshake roots stay secret | holds |
| | 8–10 | Queries 1–3 when the fresh handshake roots are disclosed and both endpoints also stage fresh roots the attacker chooses, while the carried rekey secret stays secret; query 9 is proved for the root, not for the attempt number | holds |
| | 11 | Control: a responder that accepts a confirmation whatever its attempt number releases a commitment the initiator then activates | attack |
| | 12 | Control: with both rekey inputs disclosed the initiator activates an attempt the responder never committed to | attack |
| | 13–17 | The initiator activates; the responder commits; the responder releases one commitment for another; the responder activates; and a complete run in which the initiator aborts an attempt, the responder is released from it by the next one, and that one activates on both sides | reachable |
| | 18–23 | Initiator activation, a released responder commitment and responder activation are reachable in both single-disclosure scenarios | reachable |
| `inband.pv` | 1–2 | Structural ideal-model check of the in-band rekey of SPEC section 11, with a Channel's root taken as a fresh value that its two endpoints hold: a record of the next epoch, sealed by either endpoint, and a value sealed under the next carried rekey secret stay secret from a party that holds nothing of the Channel, although it holds both identity keys and receives the X25519 scalar and the ML-KEM decapsulation key of every offer and the X25519 scalar and the encapsulation randomness of every answer | holds |
| | 3–4 | Same setting: that party makes no offer and no answer that passes the admission tag, so an endpoint reaches its signature check only for a frame its peer made | holds |
| | 5–6 | Structural ideal-model check with two Channels of one pair of identities and one binding, against a party that holds the active state of both (the chain keys, the carried rekey secret and the admission key), holds neither identity key, has no use of a signer and controls the network: after an in-band rekey that completes, a record of the next epoch and a value sealed under its carried rekey secret stay secret | holds |
| | 7–8 | Same setting: an offer the responder accepts was signed by an offer call of the initiator for the same binding, channel instance identifier and core, and an answer the initiator accepts by an answer call of the responder for the same binding, identifier, offer core and answer core; the holder therefore has neither endpoint accept a message of its own making, or one of the other Channel | holds |
| | 9 | Same setting: the initiator activates only a transition the responder committed to, with the same root and attempt value | holds |
| | 10 | Structural ideal-model check of a pending value, for one in-band exchange that the two endpoints ran without the attacker and follow: with the active state of epoch 0 and the whole candidate of epoch 1 disclosed, its root and its carried rekey secret, a record of epoch 2 stays secret after a further in-band rekey | holds |
| | 11 | Same, with the candidate's epoch root alone and with the secrets of every offer and answer of the further rekey disclosed: a record of epoch 2 stays secret, because the root does not give the candidate's carried rekey secret | holds |
| | 12–13 | Structural ideal-model check of a Channel that replaces one, given that replacement, with its root taken as a fresh value and no handshake: a record of its first epoch and a record of the epoch after an in-band rekey of its own stay secret from a party that holds the replaced Channel's active state and the secrets of its every exchange and has the use of both endpoints' in-band signers | holds |
| | 14 | Control: the holder of queries 5 to 9 reads a record of the epoch whose state it holds | attack |
| | 15 | Control: that holder computes admission tags, so a frame of its own making passes the tag and the epoch check and reaches the responder's signature check, where query 7 says it stops | attack |
| | 16–17 | Control, the signer residual: a holder of the active state that also has the use of the initiator's in-band signer makes an offer the responder accepts and reads a record of the next epoch | attack |
| | 18–19 | The disclosed candidate's own epoch is read, with the whole candidate and with its root alone | attack |
| | 20 | Control: the whole candidate and the secrets of the further exchange together give the epoch after it | attack |
| | 21–36 | In each instance whose secrecy queries hold, the record that carries the secret opens at its receiver, and at both endpoints for a record of a next epoch; the premises of queries 3, 4, 7, 8 and 9 are reachable | reachable |
| `rollback.pv` | 1 | Restoring pre-consumption state after an opening cannot make the same OTK open twice | attack |
| | 2 | Named specialization of `auth.pv` query 4, the same agreement stated for the receiver role this model mirrors: the second opening after rollback is a replay of a real initiator session, not an impersonation | holds |
| `statement.pv` | 1 | Bounded ideal-model check: an accepted statement-key certificate body has the modeled identity-certificate origin | holds |
| | 2 | Bounded ideal-model check: after the reusable statement keys and evolved state are disclosed, content accepted at the erased position has the same signed-content origin | holds |
| | 3–5 | Later-position acceptance, honest old-position acceptance and certificate acceptance are reachable | reachable |
| `statementrollback.pv` | 1 | Control: restoring one statement state lets two signing transactions use the same XMSS position | attack |
| | 2 | Bounded ideal-model check: accepted content has a modeled signing origin even in the rollback trace; this is not concrete WOTS+ security after leaf reuse | holds |
| | 3–4 | Each of the two different contents signed from the restored state is accepted | reachable |
| `statementsuccessor.pv` | 1 | Bounded ideal-model check: an accepted successor body has both identity-certificate origin and predecessor-authorization origin; independently certified-only and authorized-only sibling bodies are exposed to the attacker | holds |
| | 2 | Bounded ideal-model check: an accepted successor body has predecessor-authorization origin | holds |
| | 3–4 | A complete successor is accepted and predecessor authorization is reachable | reachable |
| `linkadopt.pv` | 1 | Structural ideal-model check of a Link's new-channel exchange (SPEC section 13), with the handshake's authentication assumed and one candidate per handshake: a responder adopts a channel (rule 7) only if the initiator sealed an echo under that channel's keys, which derive from the salt this responder drew | holds |
| | 2–4 | Same setting: an initiator that adopts on a ready carrying its own nonce, on an echo, or on an application record (rule 8) does so only after the responder adopted that channel, and in the last case the responder sealed that record on it; for a responder that follows the procedure | holds |
| | 5–8 | Each of those four adoptions is reachable | reachable |
| `linkadoptnested.pv` | 1 | Same exchange: the echo a responder adopts on was sealed after this responder sealed its answer for the channel | holds |
| | 2 | Same exchange: the initiator's adoption that a confirmed responder relies on followed the responder's own adoption | holds |
| | 3–5 | The responder adopts, and confirms in each of its two ways | reachable |
| `linkadoptinj.pv` | 1 | Same exchange: each adoption by a responder has its own echo | holds |
| | 2 | The responder adopts | reachable |
| `linkconfirm.pv` | 1 | Same exchange: a responder whose confirmation succeeded (rule 9), by a ready carrying its nonce or by an application record, holds a channel that the initiator had adopted | holds |
| | 2 | Same exchange: the application record that confirms a responder (rule 9) was sealed by the initiator on that channel; records opened after that rest on the record layer | holds |
| | 3–5 | The responder is confirmed in each of its two ways; the application record that confirms it opens at it | reachable |
| `linkabandon.pv` | 1–2 | Same exchange: an abandoned record (rules 8 to 10) is accepted only if the peer sealed it on that channel, in either direction | holds |
| | 3–4 | Each endpoint accepts one | reachable |
| `linksecret.pv` | 1–3 | Same exchange: application data of both directions and the channel root stay secret although the channel tag, the salt and every export under an unreserved label are public | holds |
| | 4–5 | The data is sent and opened in each direction | reachable |
| `linkcontrol.pv` | 1 | Control: if the Link root label were not reserved, an application export under it would disclose the channel's data | attack |
| | 2–3 | Control: a holder of the session secret makes the initiator adopt on an application record although no responder adopted, and makes the responder adopt without an echo from the initiator | attack |
| | 4–5 | The premises of queries 2 and 3 | reachable |
| `linkrollback.pv` | 1 | Structural ideal-model check with two lives of the responder accepting one handshake, each with a fresh salt: no message key and position seals two different plaintexts, stated for the answer and the confirmation echo. It follows from the distinct salts alone: two lives never share a channel root or a key | holds |
| | 2 | Same setting: the two lives never both adopt one channel. This too follows from the distinct salts alone, and holds whether or not a life checks the echo it adopts on | holds |
| | 3 | Same setting: each life adopts only on an echo sealed under its own channel keys, the query that rests on that check | holds |
| | 4–5 | Control: with one salt for both lives, the two derive one channel root, so as soon as both adopt, each on its own echo, they seal two confirmation echoes under one message key and position and adopt the same channel | attack |
| | 6–9 | Each life adopts; a life seals its confirmation echo; both lives of one rolled-back handshake adopt (through the model's replicated initiator) | reachable |
| `linkcross.pv` | 1 | Bounded ideal-model check of two endpoints that each start one handshake toward the other, one life each: without attempt deadlines they never both adopt, as responder, the other's channel | holds |
| | 2 | Same bound, with attempt deadlines: they never both adopt the other's channel as responder and have that adoption confirmed | holds |
| | 3 | Same bound, with attempt deadlines: both can adopt the other's channel as responder; by query 2 the two adoptions are not both confirmed | attack |
| | 4 | Control: without the rule that the lower-key endpoint decides (rule 7), the two exchanges cross with no deadline needed | attack |
| | 5–9 | Each endpoint adopts as responder; each endpoint is confirmed; the lower-key endpoint adopts its own channel as initiator | reachable |
| `envelope.pv` | 1 | For an Envelope (SPEC section 9), with a recipient whose every secret the attacker holds, identity key included: the recipient consumes a one-time prekey for an envelope only if the initiator signed the same content for that recipient, with the same handshake commitment, application info, nonce, associated data and ciphertext. The attacker selects and learns either the ML-DSA or the Ed25519 signing seed before any signing. The model also discloses the initiator's encryption inputs and lets the attacker choose the ciphertext before it is signed. The event omits the randomized signature witness | holds |
| | 2 | Injective form: each consumption has a distinct signing event of its own. The event is named `EnvelopeSealed`; in this origin abstraction it records signing of the attacker-selected ciphertext. That one envelope does not have two one-time prekeys consumed already follows from query 1, whose envelope names its one-time prekey; what the injective form adds, that one envelope is not consumed twice for one one-time prekey, holds by shape, since the model's recipient consumes each one-time prekey once | holds |
| | 3–4 | An envelope whose content the initiator signed is consumed under each signing-seed disclosure, first ML-DSA, then Ed25519 | reachable |
| `envelopesecret.pv` | 1 | The plaintext sealed to a recipient that keeps its secrets stays secret, with each of its one-time prekeys offered to the session role as well | holds |
| | 2 | The record of the envelope that carries the secret payload opens. The guard names that payload, so an envelope that carries a public payload does not satisfy it | reachable |
| `envelopecross.pv` | 1 | Named specialization of `auth.pv` query 4 with the envelope roles beside the session's and a recipient whose every secret the attacker holds: a session responder opens only a handshake the initiator started as a session, although the initiator signs envelopes with the same key toward the same prekeys, so an envelope's handshake never opens as a session's. The query does not show that the session responder consumes nothing for it: the session role of `ake.pvl` has no event between its signature check and the opening of the first record. That the refusal comes before consumption in this direction rests on the Go test `TestEnvelopeSignatureAndSessionSignatureDoNotVerifyAsEachOther` | holds |
| | 2 | Same setting, a named consequence of `envelope.pv` query 1: no ephemeral key and KEM ciphertext with which the initiator started a session is one a recipient consumes a one-time prekey for as an envelope, so a session's handshake is not consumed as an envelope's | holds |
| | 3–4 | An envelope the initiator sealed is consumed; a session over the same prekeys completes | reachable |

The construction has no 3DH or unsigned-OTK process. An initiator reaches the
handshake only after verifying both responder signatures, so directory removal
is denial of service, an altered or foreign OTK record fails verification, and
the directory's choice among valid OTK records of the signed prekey gives an
exchange of the same strength, never a weaker one.

## The Envelope models

An Envelope, the one-shot message of SPEC section 9, is one handshake and
one record with the initiator's signature made over both. `envelope.pv`,
`envelopesecret.pv` and `envelopecross.pv` are two envelope roles under
three sets of queries. The roles mirror the two handshake roles of `ake.pvl`
with the three things an envelope's handshake has of its own: the
application info behind the reserved prefix, the transcript hash over the
commitment alone under its label, and the signature over the commitment, the
nonce and digests of the associated data and of the ciphertext under its
label. The recipient's event `EnvelopeConsumed` represents the one successful store consumption after signature verification and before the first record open. Each model starts one Envelope receiver per OTK. `envelopesecret.pv` and `envelopecross.pv` also start one session receiver with that OTK and its secrets to exercise the two roles beside each other; they do not model shared linearizable arbitration between those receivers. Concurrent copies can pass the implementation's signature check before one wins the take. The description of the two
roles, between the comments `BEGIN ENVELOPE ROLES` and `END ENVELOPE ROLES`,
is compared by `check.sh`. It requires precisely the documented ciphertext-selection step in the origin model and the concrete symbolic AEAD sealing step in the other two, then compares the rest of each role byte for byte. A change to the
roles of `ake.pvl` has to be made in this mirror as well.

In all three, one honest initiator A seals envelopes and starts sessions
with one identity key, toward any identity key it is given, and one
recipient trusts A. The recipient's expected application info and its
associated data are chosen by the attacker. The models differ in what the
recipient keeps and in which roles its one-time prekeys are offered to:

- `envelope.pv` is about what a recipient consumes a one-time prekey for.
  Its recipient publishes every secret, including its complete identity. The sender discloses its independent X25519 scalar, ephemeral scalar, KEM encapsulation coins and nonce. With the public payload, AAD and handshake fields, the attacker can compute the honest ciphertext or choose a different `c1`. The sender checks both prekey signatures, signs the selected content, then records `EnvelopeSealed` with that ciphertext and the complete handshake commitment, including both prekey identifiers. This includes every honest ciphertext trace and additionally permits chosen-ciphertext signing. The attacker chooses one of two experiments before any signing. It learns the sender’s ML-DSA seed in one and the Ed25519 seed in the other. Separate guards require signing and consumption under each disclosure. The secrecy and crossing models use the concrete symbolic AEAD sealing step.
- `envelopesecret.pv` is about the plaintext. A seals a secret payload to a
  recipient that keeps its secrets, and seals public payloads and starts
  sessions toward any key, the attacker's included. Each one-time prekey of
  the recipient is offered to the envelope role and to the session role of
  `ake.pvl` at once, so the session role is there for the attacker to use
  against an envelope.
- `envelopecross.pv` puts the Envelope beside the session handshake. Each
  one-time prekey of the recipient is offered to both roles at once, so that
  a handshake of either kind can be presented to either, and the recipient
  publishes every secret it has, its identity key included.

The handshake models state additional properties only for a session's
handshake: trusted-peer agreement (`insider.pv`), rollback behavior
(`rollback.pv`), and secrecy after later compromise (`fs.pv`,
`fs_x25519.pv` and `hndl.pv`). SPEC section 9 states analogous Envelope
properties from the shared five-input key schedule and the separately
labeled Envelope transcript. No Envelope-specific symbolic query or
computational theorem establishes that transfer. The Envelope models cover
content origin, secrecy without compromise, and separation from sessions;
the exclusions below apply.

## Reading the expected attacks

- `auth.pv` query 2 shows that disclosure of the complete responder identity secret permits forged prekey publication.
- `fs.pv` completes handshakes before the compromise phase. Identity and SPK secrets can be disclosed in that phase. The scheduler can separately trigger `ReleaseOneTimeSecrets`, which enables disclosure of the one-time X25519 scalars and ML-KEM keys. Query 1 requires this event to precede recovery. Query 2 reconstructs the recorded first message after the additional disclosure.
- `hndl_kemleak.pv` is an explicit negative sanity check. A model that still
  proved secrecy after every relevant secret was released would be suspect.
- `record.pv` query 8 confirms the two-input rekey boundary: disclosure of both
  the carried rekey secret and the fresh handshake root recovers the
  next-epoch record, while queries 6 and 7 protect either input alone. Query 3
  separately checks that retaining the derived next rekey secret cannot recover
  that epoch's erased root.
- `rekeyconfirm.pv` query 7 and `rekeyprocedure.pv` query 12 are the same
  boundary seen from the confirmation and from the procedure: with both
  rekey inputs disclosed the attacker computes the next-epoch root, forges
  the responder's reply, and the initiator activates an attempt the
  responder never committed to.
- `rekeyprocedure.pv` query 11 shows what the attempt number is for. Its
  responder accepts any matching confirmation. The initiator aborts an
  attempt whose confirmation is still in transit, the responder commits to a
  later attempt and answers, the initiator verifies that reply and
  activates, and the delayed confirmation then moves the responder off the
  attempt the initiator activated. Query 3 proves the same model free of
  that trace once the comparison is in place.
- `inband.pv` query 14 shows that the disclosure of queries 5 to 9 is real: the
  party reads the epoch whose chain keys it was given. Query 15 shows what the
  admission tag does not do. A holder of the admission key passes it, and what
  stops that holder is the signature (queries 7 and 8). The limits an endpoint
  keeps on failed verifications and on new answers (SPEC section 11) are for
  that case and are not in the model.
- `inband.pv` queries 16 and 17 are the signer residual of SPEC section 17. A
  party that holds a Channel's active state and can have the initiator's in-band
  signer sign an offer of its choice knows that offer's secrets and the carried
  rekey secret, has the responder answer and commit, and reads the next epoch;
  no offer call of the initiator signed that offer. The use of the signer is
  enough, without its key, and no in-band rekey heals the Channel against that
  party.
- `inband.pv` queries 18 to 20 bound what queries 10 and 11 say. A disclosed
  candidate exposes its own epoch, whether the whole candidate or its root alone
  is disclosed. Once a whole candidate is disclosed and followed, the carried
  rekey secret the Channel goes on with is the disclosed one, and the further
  rekey rests on its rekey input alone: with the secrets of that exchange
  disclosed as well, the epoch after it is read (query 20). With the root alone,
  the carried rekey secret that stays hidden still protects that epoch (query
  11).
- `rollback.pv` breaks only the monotonic-consumption assumption. A private
  restore channel orders the trace: the original receiver opens the message,
  pre-consumption state is restored, then the restored receiver opens the
  replay. Non-injective agreement still holds, so the defect is replay rather
  than impersonation. That agreement, query 2, is `auth.pv` query 4 stated
  again for the mirrored receiver role, and it is counted as a named
  specialization of that query and not as a result of its own.
- `linkcontrol.pv` query 1 shows why the Link's export labels are reserved:
  were an application able to export under the Link root label, that export
  and the public salt would give the channel root.
- `linkcontrol.pv` queries 2 and 3 state a limit, not a defect: a peer that
  holds a session's keys can make either endpoint of its own pair adopt at
  will. Nothing in a Link claims otherwise, and query 2 is the reason an
  initiator that adopted on an echo or on an application record confirms the
  channel for itself.
- `linkrollback.pv` queries 4 and 5 show what the salt is for and what it
  needs, and with queries 1 and 2 they follow from the salt alone. With
  distinct salts two lives never share a channel root or a key, so queries
  1 and 2 hold whether or not a life checks the echo it adopts on (the
  `adec` of the echo in `ResponderLife`). With one salt the two roots are
  the same value, and queries 4 and 5 fail as soon as both lives adopt,
  each on its own echo from the model's replicated initiator: they seal two
  confirmation echoes under one message key and position, and adopt the
  same channel. Query 3 is the one that rests on the check of the echo: a
  life adopts only on an echo sealed under its own channel keys. Each
  record's IV is drawn afresh by the cryptographic module, so the two lives
  repeat a key and IV pair only with probability 2^-96 for any two records
  (SPEC section 10); what the salt still prevents is that one life uses the
  other's keys and accepts the other's records.
- `linkcross.pv` query 3 is the state the confirmation exists for. With
  attempt deadlines, the lower-key endpoint's answered attempt can expire
  while its echo is in flight; it then answers the peer's handshake and
  adopts the peer's channel, and the late echo makes the peer adopt the
  expired one. Each endpoint then holds, as responder, a channel the other
  does not hold. Query 2 proves that the two adoptions are not both
  confirmed. That an unconfirmed channel is then given up is a timer and is
  not in the model.
- `linkcross.pv` query 4 shows what the lower-key rule is for: without it
  the two exchanges cross with no deadline involved, each completing at the
  wrong end.

Substitution of an altered or foreign OTK, unsigned-OTK downgrade, party-id
confusion and a 3DH fallback are absent by construction: OTKs are
identity-signed, the initiator
signs the complete commitment, party ids are signed, every handshake requires
an OTK, and there is no weaker branch. Rollback remains an explicit expected
attack when durable one-time state is restored.

## Modeling choices

- Except for the statement models described below, each public identity
  contains the ML-DSA-87 verification key, Ed25519 verification key and
  independent X25519 public key. X25519 is Diffie–Hellman in a prime-order
  group. Trust and identity disclosure events identify the complete identity.
  Full disclosure releases all three secrets. Every composite signature
  verifies both components on the same representative. Fresh ML-DSA coins
  permit distinct witnesses over identical content. The `new value[]`
  annotations retain a fresh draw at each replicated execution and omit
  attacker-chosen inputs from the internal name representation used by the
  prover. The session transcript hashes the commitment under its domain and
  the commitment contains the full ML-KEM public key. The symbolic SPK locator
  uses an ideal hash of the SPK-ID domain and signed SPK input. The concrete
  locator truncates SHA-384 to 16 bytes. The CryptoVerif authentication game
  allows locator collisions.
- `statement.pv`, `statementrollback.pv` and `statementsuccessor.pv`
  isolate statement-key certification and lineage. Their certifying identity
  has two symbolic signing components, and each component is a deterministic
  ideal signature. The models do not represent randomized ML-DSA witnesses.
  Their evolving statement signature is a separate ideal primitive.
- ML-KEM-1024 is an ideal IND-CCA KEM. Its public key, ciphertext and shared
  secret are bound as the construction specifies.
- SHA-384, HKDF, signatures and AEAD are ideal symbolic primitives.
  Length-prefixed byte encodings are tuples.
- Context and application domain are attacker-chosen values, so the agreement
  queries cover cross-context and cross-application confusion. Each honest
  role's own party id is fixed, and the receiver separately pins the expected
  initiator id and identity key.
- The base models use one honest initiator A and one honest responder B in
  unbounded sessions. `insider.pv` gives one responder one signed prekey, one
  shared OTK pool and a trust table containing honest A and malicious M, whose
  identity secret the attacker owns, and honest A also starts sessions toward
  any peer key the attacker names, M's among them, so M holds handshakes A
  signed for it; it checks that M cannot be confused with A.
- Roles record secret scalars in private tables; each model controls which
  secrets are released and in which phase.
- `dualrole.pv` is deliberately bounded: the same honest identity X initiates
  one session and responds in another, while matching reachability guards show
  both paths execute. This checks cross-role confusion without the divergence
  caused by putting the same identity into two replicated roles.
- The third query of `unconfirmed.pv` reconstructs an honest exported-record delivery before disclosure of the receiver identity. The fourth reconstructs an attacker learning the export after disclosure.
- `unconfirmed.pv` is a bounded specialization, with one receiver session
  and any number of initiator sessions, each toward a peer key the attacker
  names, that mirrors both handshake roles from `ake.pvl` and models
  consume-once export before built-in record confirmation. The attacker
  holds every prekey secret of the receiver and may learn its identity key.
  It proves root secrecy, unless that identity key is disclosed, and
  peer/transcript agreement, then
  requires an external ciphertext to open under that root. It does not turn
  the export into authentication: the external integration still withholds
  authority until that confirmation succeeds.
- `secrecy.pv` deliberately has no compromise oracle. Later classical and
  one-time compromise boundaries are exercised separately by `fs.pv`,
  `fs_x25519.pv`, `hndl.pv`, and their expected-attack controls.
- `record.pv` checks the idealized direction/epoch domains, past-message
  secrecy of the one-way symmetric chain, and the two-input compromise boundary
  of chained rekeying, with both directions and both epochs exercised. These
  are structural symbolic checks rather than independent computational
  results: the model assumes the KDF, chain and AEAD primitives have the
  intended domain separation. Each record carries a fresh IV that its
  sender draws and sends with it, as the code does, and the header is the
  associated data. The models' fresh handshake root is the rekey-input
  export. The concrete rekey combiner keys HMAC-SHA384 with each input,
  binds each side to a commitment of the other and combines the two by XOR
  (SPEC section 11); its either-input claim is a lemma of the computational
  note from the HMAC PRF and SHA-384 collision resistance, which two
  CryptoVerif games, one for each hidden input, check mechanically as
  composed with zero-salt Extract on the epoch root, Expand and a record sealed
  under it; it is not a claim of this symbolic model. Destructive
  replay-window state is
  checked instead by the `record` package's `FuzzReplayWindowReference`, which
  compares it with a simple reference model; ProVerif's monotonic tables are
  not a faithful model of that state machine.
- `rekeyprocedure.pv` models the rekey procedure of one epoch transition as
  two state machines. The initiator's attempt counter, single staged attempt
  and one-use authorization are one private channel used as a state cell;
  the responder's commitment is another; the responder's candidates are a
  table; attempt numbers are ProVerif natural numbers compared with `<`.
  Confirmations, replies and the first new-epoch record travel on the
  public channel, so they are delayed, reordered, replayed and replaced at
  will, and handshakes are unbounded, crossed and stageable by one endpoint
  only. It is deliberately bounded to three initiator attempts in the epoch:
  without the bound the counter takes infinitely many values and ProVerif
  does not terminate. ProVerif treats a private channel as a set of values
  that stay readable, which would let the initiator both abort and activate
  the same staged attempt; the model therefore gives every cell value a
  fresh stamp and declares, as a ProVerif `restriction`, that a stamp is
  read at most once. That is a property of the process (each stamp is sent
  once on a channel the attacker never holds, and an output is consumed by
  one input), not an assumption about the protocol, and the superseding
  query is not provable without it. The responder's cell has no stamps: ProVerif
  also explores responder executions that reuse a commitment already left,
  which adds behavior and is why query 9 is proved for the root only. In
  that scenario the attacker can make the initiator stage one chosen root
  under two attempt numbers, and the over-approximated responder may then
  activate under the earlier number. The ten holds are bounded structural
  checks in the same ideal model as `rekeyconfirm.pv`, not independent
  computational results.
- `inband.pv` models the in-band rekey of SPEC section 11 for a Channel taken as
  a fresh epoch-0 root that one initiator and one responder hold. How the two
  came to hold it, and that the identity keys they verify against are the ones
  its founding handshake authenticated, is assumed, as the Link models assume a
  handshake. The chain keys, the carried rekey secret, the admission key and the
  channel instance identifier are functions of the root, and the identifier is
  public. A signature is the composite signature of `ake.pvl` over a label, the
  binding, the instance identifier and the offer core, or over a label, the
  binding, the identifier, the offer core and the answer core; the one symbolic
  label of each stands for its composite label and its message label. An offer
  core and an answer core are tuples of one shape in untyped mode, as the two
  have one layout in bytes, so that what tells them apart is the label under an
  admission tag and, under a signature, the label and the number of fields. The
  number of fields alone keeps the two signed inputs apart, so the model does
  not test the separation that the two signature labels give: with one label for
  both, every result stays as it is. It does test the two tag labels, whose
  inputs have one shape: with one label for both, queries 3 and 4 fail. The
  rekey input is an ideal function of the transcript hash and the two shared
  secrets, and the transcript hash covers the binding, the instance identifier,
  the epoch, the attempt value and both cores. From the rekey input on the model
  is that of `record.pv` and `rekeyconfirm.pv`: the next root and the next
  carried rekey secret from the two inputs, the confirmation and the reply, and
  one record of the next epoch in each direction. An endpoint runs any number of
  offers and answers toward one next epoch, and every frame, confirmation and
  record travels on the public channel. The attacker chooses the attempt value
  of every offer of these roles; the one exchange that is not theirs, the honest
  first exchange of queries 10, 11 and 18 to 20, has a constant one. An
  initiator takes any number of answers to an offer, in handlers that run side
  by side: an answer that fails a check leaves the offer outstanding, as in the
  implementation, and the model also lets one offer complete on more than one
  answer, which only adds behavior. An offer's secrets are named by their
  session and an answer's by the offer core it answers as well, which is the
  tool's naming of fresh values and adds no assumption: with an answer's secrets
  named by the session alone the solver cannot rebuild the trace of query 16.
- The seven instances of `inband.pv` keep apart the four cases that SPEC section
  17 names. Active state: queries 5 to 9, 14 and 15 give the attacker the chain
  keys, the carried rekey secret and the admission key of two Channels that
  share their identities and their binding, so that the instance identifier is
  what separates the two. Use of the signer: queries 16 and 17 add an oracle
  that signs an offer input or an answer input of the attacker's choice with the
  initiator's identity and signs nothing else; queries 12 and 13 give that
  oracle for both identities, and queries 1 to 4 give both identity keys
  outright to a party without the Channel's state. The oracle signs an answer
  input whose two cores are chosen independently, where the signer of package
  `ake` refuses an answer core that names another epoch or attempt than its
  offer core: the oracle gives the attacker more, and the holds that have it are
  the stronger for that. Delay alone is the network attacker of every instance,
  and no query concerns completion.
- A pending value, in `inband.pv`, is disclosed for one candidate of epoch 1
  that both endpoints follow into an exchange toward epoch 2, and each of five
  queries shows one thing. With the whole candidate disclosed, as its epoch root
  with its carried rekey secret, the record of epoch 1 is read (query 18) and a
  record of epoch 2 stays secret (query 10). With its epoch root alone, the
  record of epoch 1 is read (query 19), and a record of epoch 2 stays secret
  although the secrets of every offer and answer toward epoch 2 are disclosed
  (query 11). With the whole candidate and those secrets, a record of epoch 2 is
  read (query 20). The secrets of an exchange are the X25519 scalar and the
  ML-KEM decapsulation key of an offer and the X25519 scalar and the
  encapsulation randomness of an answer, from which the attacker computes both
  shared secrets and the rekey input. One setting discloses those of both sides
  of every exchange, each after its frame was sent, so no query says which of
  them suffices alone. Queries 1 to 4 disclose them to a party without the
  Channel's state, and queries 12 and 13 on the replaced Channel. Of the cases
  SPEC section 17 lists, the model does not express: a candidate that is
  disclosed while the endpoints follow a competing one, so it does not show that
  a discarded or superseded candidate leaves the carried rekey secret of the
  followed transition as it was; a staged or committed transition apart from a
  whole candidate, whose disclosure gives more; the derived epoch of an answer
  that is being signed; a disclosure during an answer that is never sent; the
  keys of a staged receive state at their positions; the interval between an
  answer's encapsulation and its X25519 draw; or a copy that the standard
  library keeps.
- Queries 10, 11 and 18 to 20 of `inband.pv` start from a Channel that completed
  one in-band exchange, which the model runs once, honestly and in one step. The
  two endpoints draw its secrets, build and sign its two cores, and derive its
  rekey input from its transcript and its two shared secrets; the attacker
  receives both frames and takes no part. The root and the carried rekey secret
  of epoch 1 are the combiner's two outputs for that input and the carried rekey
  secret of epoch 0. These queries therefore rest on no result of another
  instance, and they are statements about that fixed, honest first exchange,
  which is outside the attacker's scheduling. No instance has a holder of the
  active state choose the attempt of a first exchange, repeat or select its
  frames, and then follow it into a second: queries 5 to 9 concern an exchange
  such a holder schedules, and are not combined with these. The exchange the
  attacker schedules here is the one toward epoch 2.
- Queries 12 and 13 of `inband.pv` are what the models have of a Link's identity
  check and of its seek after rekeys that abort (SPEC section 13). Each of the
  two starts a seek for a channel made from a fresh handshake, and a seek may
  stay unanswered while the current channel remains in use. The two queries hold
  given a replacement: the model has the result of a seek that was answered, a
  second Channel of the same identities and binding whose root is a fresh value,
  with no handshake. It has no timer, no count of aborted rekeys and no key age.
  That a handshake stays authenticated while a party has the use of the in-band
  signers rests on the labels of the signed inputs, which differ; no model here
  runs the handshake beside such a signer.
- The thirteen holds of `inband.pv` are structural checks in this ideal model,
  not independent computational results. The computational note argues the rekey
  input, the origin of the two messages and the cases of a holder of Channel
  state, and four CryptoVerif games check selected steps of that argument.
- The nine Link models take a handshake as a fresh session secret that one
  initiator and one responder hold. Its authentication is `auth.pv`'s and is
  assumed, as is the binding of a Link to its two identities, which the
  implementation checks before it takes anything from a Session. The Link
  root is the session's export under a reserved label, the channel root a
  function of the Link root and the salt the responder draws, and each
  direction has its own key. The channel tag, the salt and every export
  under a label that is not reserved are given to the attacker. Records
  travel on the public channel with their positions in the clear, so they
  are read, dropped, delayed, reordered, replayed and replaced at will. The
  nineteen holds are structural or bounded checks in this ideal model, not
  independent computational results.
- `linkadopt.pv`, `linkadoptnested.pv`, `linkadoptinj.pv`, `linkconfirm.pv`,
  `linkabandon.pv`, `linksecret.pv` and `linkcontrol.pv` are one exchange
  under seven sets of queries. The description of the exchange, between the
  comments `BEGIN LINK EXCHANGE` and `END LINK EXCHANGE`, is the same text
  in all seven, and `check.sh` compares the seven copies before it runs
  anything and stops if one differs: results about copies that had drifted
  apart would be results about different exchanges. The claims are split so
  that a nested or injective proof that is slow, or that the tool cannot
  complete, does not hide the plain forms. One handshake makes at most one
  candidate there, as with a one-time prekey that is consumed durably;
  `linkrollback.pv` removes that assumption. Every nonce and position an
  endpoint uses once is drawn at the start of its process and used where
  the procedure draws it. A value nobody sees before its first use is the
  same value whenever it was drawn, so this changes no behavior; it is
  there because ProVerif names a fresh value by everything its process
  received before, and nonces drawn after the records they answer gave
  names that contained each other without end. The lower-key endpoint's
  rule, which only ever refuses an adoption, is left out of these seven and
  is in `linkcross.pv`; an initiator may adopt one attempt more than once
  and a responder may abandon a channel whose confirmation succeeded, both
  of which only add behavior.
- `linkadoptnested.pv`, `linkconfirm.pv` and `linksecret.pv` set
  `preciseActions`. A responder reads an echo and later a ready or an
  application record on the same public channel. Without the setting the
  solver merges those inputs: it derives the events the reachability guards
  ask about and then cannot rebuild a trace for them, so the guards come
  back unproved and the claims they guard could be vacuous. The setting
  makes the solver keep the inputs apart. It is a setting of the tool and
  adds no assumption about the protocol.
- `linkrollback.pv` gives two lives of the responder the same session
  secret, as after a one-time-prekey store was rolled back, and lets the
  attacker hand either life every record of the other. A life always starts
  at position zero, so two lives seal at the same positions; a position in
  the model is the record's place in its header, and the model leaves out
  the IV each record draws, which only makes a repeated key and position
  easier to reach. That the two lives draw different salts is the
  assumption of its first instance, which a salt from the system generator
  meets except with probability 2^-128; its second instance is the control
  without it.
  Query 1, that one key and position seals no two different plaintexts,
  covers the answer and the confirmation echo, the records whose content a
  life fixes itself. The ready repeats a nonce the
  attacker supplies and is not covered. The model's initiator is
  replicated and echoes every answer it is given; a Link's attempt opens
  one answer and drops later answer frames (rule 6 of SPEC section 13), so
  there at most one life of a handshake with fresh salts adopts. The
  replication only adds behaviour, and it is what lets the guard reach both
  lives adopting.
- `linkcross.pv` models two endpoints that each start one handshake toward
  the other as two state machines, each with one private channel as a cell
  that holds its attempt and its candidate. It is bounded to one handshake
  in each direction and one life of each endpoint: no restart, and no new
  handshake after a deadline or a failed confirmation. As in
  `rekeyprocedure.pv`, every cell value carries a fresh stamp and a
  `restriction` says a stamp is read at most once, which is a property of
  the process and not an assumption about the protocol. An endpoint that
  has adopted writes its cell beside what it does next and not before it:
  an output on a private channel is synchronous, so a step that continued
  after one would wait for an unrelated read, and the tool could derive the
  guarded events without being able to rebuild their traces. After
  adopting, an endpoint keeps answering echoes and sealing data on that
  channel even if it later adopts another, and a responder may be confirmed
  on a channel it has since replaced; both only add behavior.
- `auth.pv` query 6 pins the model's external trust-decision wiring. Query 8
  is a named prekey-compromise impersonation specialization of the stronger
  agreement in query 4, not an
  additional independent theorem.
- The receiver's event of `auth.pv` queries 4, 5 and 8, `ReceiverOpened`,
  sits after the first record has opened: the receiver role of `ake.pvl`
  verifies the initiator's signature, derives the keys, opens the first
  record and only then records the event. Those queries therefore state
  agreement for a handshake whose first record opened. They do not state
  that the initiator is authenticated by its signature alone, before any
  record and before the one-time prekey is consumed. The one query that
  states agreement at that earlier point is `unconfirmed.pv` query 2, whose
  receiver records `ReceiverExported` after the signature check and without
  opening a record. That model has one receiver session; it holds with the
  receiver's identity key and every prekey secret disclosed, and with the
  initiator starting sessions toward any peer the attacker names. It leaves
  out several receiver sessions (its agreement is not injective), a
  disclosed initiator key, a disclosed ephemeral key and the one-time
  prekey store: the model has no consumption step, so that the signature is
  checked before a one-time prekey is consumed is held by the
  implementation's tests, not by the model.
  SPEC section 17's claim that the initiator is authenticated by
  `InitiatorSignature` before one-time prekey consumption is backed, among
  the session models, by that bounded query and by nothing else;
  `envelope.pv` query 1 states the same order for the envelope's roles in
  unbounded sessions.
- `insider.pv` query 2 is the same structural trust-wiring assertion as
  `auth.pv` query 6, for a responder whose trust table has two peers, and is
  counted with it among the structural checks. Query 1 of `insider.pv` is
  counted as an independent result.
- `envelope.pv` queries 1 and 2 and `envelopesecret.pv` query 1 are counted
  as independent results, in the sense given under "What is checked": they
  are stated for the envelope's own roles, in unbounded sessions, with
  nothing about the handshake assumed, and none is a specialization of a
  query of another model. Query 2 of `envelope.pv` is the injective form of
  its query 1, and what it adds to query 1 holds by shape: one handshake
  names one one-time prekey, and the model's recipient consumes each
  one-time prekey once, as a store that tombstones durably does. The two
  holds of `envelopecross.pv` are named specializations. Its query 1 is the
  agreement of `auth.pv` query 4 with the envelope roles running beside the
  session's, and its query 2 follows from `envelope.pv` query 1, since a
  consumed envelope was sealed as one and A draws a fresh ephemeral key for
  every handshake. Query 1 is about what opens as a session, and the event
  it is stated for follows the opening of the first record: for an
  envelope's handshake presented to a session responder it shows that
  nothing opens, and it does not place the refusal before the consumption
  of the one-time prekey, which the Go test
  `TestEnvelopeSignatureAndSessionSignatureDoNotVerifyAsEachOther` checks.

## Not modeled

- Non-canonical and small-order X25519 encodings, wire bounds, persistence
  validation and CAS record mismatches; the Go tests cover them.
- The identity-key rule of SPEC.md section 17: the refusal of small-order,
  mixed-order and non-canonical Ed25519 keys, of a small-order `R`, and of
  a signature that only the cofactored equation accepts. The symbolic rules abstract strict Ed25519 and ML-DSA verification. Go tests and the conformance vectors check encodings and rejection.
- For an Envelope the models omit the wire encoding and rejection of an impossible nonce or ciphertext length. The origin model allows the attacker to choose a ciphertext that will fail to open, but its queries end at successful consumption. The implementation tests cover these encoding rejections and the reported open failure after consumption. For the same reason the
  models say nothing of a second initiator the recipient accepts, which,
  given the public record of the one-time prekey an envelope names, can
  sign a copy of that envelope in its own name and have the one-time
  prekey consumed; and each recipient role reads one envelope per one-time
  prekey, so that the genuine envelope opens after refused copies is a
  statement of the Go tests alone. The models also leave the
  initiator's signing keys unrevealed and have no phases, so they say
  nothing about forward secrecy or about what follows a compromise of the
  initiator.
- The record Driver: its record types, its timers and retransmissions, and
  the mark that tells a rekey handshake from a new channel. It adds framing
  and scheduling around the rekey procedure modeled in `rekeyprocedure.pv`
  and no key or confirmation of its own; the Go tests, a simulation over a
  lossy and hostile network and a fuzz target cover it.
- For a Link, everything that is a matter of time or of resources:
  - every timer and backoff: the attempt deadline, the windows of a
    confirmation and of a probe, the request, confirmation and probe steps
    and their jitter;
  - therefore convergence and liveness: that a pair reaches one common
    channel, that an adoption which is not confirmed is given up, and that
    no schedule keeps two endpoints asking without end. `linkcross.pv`
    shows that two crossed adoptions are not both confirmed, not that the
    crossing ends;
  - the candidate table, its size and its eviction;
  - when a probe starts and how long it runs, and hints;
  - counts and the loss report;
  - the truncation of the channel tag to eight bytes and collisions of
    tags, and what a tag lets an observer link;
  - a restart of an endpoint inside the crossing model, which has one life
    of each endpoint: the second way into a crossed adoption, the lower-key
    endpoint restarting just after it sealed its echo, is not modeled;
  - the ready in query 1 of `linkrollback.pv`, because it repeats a nonce
    the attacker supplies;
  - the options digest and the refusal frame, the handshake purpose record,
    sequence numbers and the replay window, rekeys under a Link, a
    duplicated endpoint, and what an initiator's own confirmation
    establishes: the exchange contains it, and no query is about it.

  These rest on the Go tests of the `record` package: tests of each rule,
  two endpoints driven through the crossing sequences and through loss,
  delay, restarts and hostile input, and seeded searches over fault
  schedules (`record/link_test.go`, `record/link_sim_test.go`,
  `record/link_search_test.go`).
- Computational reductions or concrete bounds, including HKDF as a robust
  hybrid combiner. The computational note gives the reductions, and the
  CryptoVerif games mechanize selected steps with bounds over the
  interfaces they name; neither gives a numerical bound.
- Random-nonce collision bounds, timing, process crashes and physical memory
  erasure.
- Identity-directory policy, timestamp freshness and the external durability
  mechanism behind OTK tombstones.
- Of the in-band rekey: the order of attempts and superseding
  (`rekeyprocedure.pv` has them for a handshake's candidates), and the choice
  among several candidates: the model's responder takes a confirmation for an
  answer only at the attempt value of its offer, and holds no other state of the
  procedure; the one outstanding offer, the one in-band candidate and the one
  answer in progress; the cached answer to a repeated offer; a receiver's checks
  other than the tag, the epoch and attempt, and the signature; the limits on
  failed verifications and on new answers; a Driver's schedule, its timers and
  its aborts; a Link's identity-check intervals, its count of aborted rekeys,
  its key age limit, whether a seek is answered and the channels it keeps after
  it replaced them; erasure; the two composite labels and the ML-DSA context
  apart from the message labels; the lengths of the frames; and the X25519
  encodings a receiver refuses. The Go tests of the `record` package and its
  vectors cover these (SPEC section 18). The bounded TLA+ model in
  `formal/temporal/` also checks the order of in-band attempts, work limits,
  timers and the schedules of the Driver and local Link, including the Link's
  identity check. Cryptography, secrecy and refinement from Go are outside the
  temporal model.
- Most of the record rekey state machine. `rekeyconfirm.pv` covers the
  confirmation exchange: who can make a verification succeed, with the
  attempt value chosen by the attacker. `rekeyprocedure.pv` covers what the
  endpoints do with a verified confirmation, for one epoch transition (0 to
  1) and at most three initiator attempts: the initiator's single staged
  attempt, its increasing attempt counter and its one-use authorization;
  the initiator's abort before activating; the responder's candidates and
  its commitment; the rule that a confirmation with a higher attempt number
  supersedes a commitment while a lower or equal one is dropped; the
  initiator's activation as the end of its attempts in that epoch; and the
  responder's activation on a record under the committed transition's
  initiator-to-responder key. The ProVerif models omit the following:
  - a fourth or later attempt in one epoch, and exhaustion of the attempt
    counter; without the bound ProVerif does not terminate on the counter;
  - epochs beyond the first, the epoch field of a confirmation, and
    therefore the rule that a confirmation is considered only for the epoch
    after the responder's receiving epoch, an earlier one being stale and a
    later one refused; attempt numbers continuing across epochs;
  - the application's handling of a confirmation that matches no candidate:
    keeping at most one such value, the one with the highest attempt
    number, and offering it again after the next handshake;
  - the candidate limit of 4, eviction of the oldest candidate, removal of
    a candidate when it is committed, and destruction of candidates on an
    uncommitted responder abort or when a transition completes (the model
    never removes a candidate, which only gives the responder more to
    accept);
  - the responder's receive promotion and its `ActivateRekey` as separate
    steps, and the refusals between them (staging, superseding);
  - the grace counter, `ErrRekeyStalled`, and the initiator's refusal of a
    staged-epoch record before its own activation;
  - the handshake that produces the fresh root, with its role and binding
    checks: a handshake is a fresh value both endpoints hold;
  - key erasure, record sequence numbers and replay windows, error values,
    locking, and liveness (that a rekey completes once the network heals);
  - "responder follows" with the attempt number when the attacker chooses
    fresh roots (`rekeyprocedure.pv` query 9 is proved for the root only;
    see the modeling choices above).

  The procedure is application-coordinated, and outside the bounded model
  it rests on the Go tests and fuzz targets. The record
  known-answer vector pins the confirmation derivation with two different
  attempt numbers. The Go tests pin staged promotion, the initiator's
  refusal of a staged-epoch record before it activates, bounded old-epoch
  grace and `ErrRekeyStalled`, crossed or stale confirmations dropped
  without an abort, the role and commitment rules of `ActivateRekey` and
  `AbortRekey`, and the refusal to stage over a partially activated or
  initiator-side transition (`record/rekey_procedure_test.go`,
  `record/rekey_confirmation_test.go`, `record/rekey_candidates_test.go`,
  `FuzzRatchetStateMachine`, `FuzzOpenDuringRekey`). The attempt numbering
  and the candidates are pinned in `record/rekey_supersede_test.go`:
  `TestDelayedHandshakeOfOlderAttemptDoesNotDisplaceCurrent`,
  `TestLowerOrEqualAttemptDoesNotSupersede`,
  `TestAlteredAttemptNumberDoesNotMatch`,
  `TestSupersedingRefusedAfterReceivePromotion`,
  `TestConfirmationBeforeHandshakeIsAcceptedAfterAddRekeyCandidate`,
  `TestConfirmationForPastEpochIsStale`,
  `TestCandidateLimitEvictsOldestFirst`,
  `TestCandidatesAreDestroyedWithTheirSecrets`,
  `TestInitiatorAttemptNumbersOnlyIncrease`,
  `TestInitiatorAttemptNumberExhaustion` and
  `TestRekeyCompletionIsReceiveEpochEqualToEpoch`; superseding itself in
  `TestHigherAttemptConfirmationSupersedesCommitment`,
  `TestVanishedAttemptIsRecoveredByNextAttempt` and
  `TestOldEpochKeyHolderCannotSupersedeCommitment`.
  `TestRekeyProcedureModel` and `TestRekeyProcedureLiteralModel` are two
  separately written models that run both endpoints over a network that
  drops, reorders, duplicates and holds control messages and corrupts,
  delays and abandons handshakes, with initiator timeouts. They require a
  further rekey to complete after the network heals, that an endpoint
  activates only a transition its peer is committed to, and that a
  commitment is superseded only by a later attempt and never after the
  initiator activated it. `TestRekeyProcedureApplicationMistakes` adds one
  application mistake per run, including an initiator that never resends
  anything and a responder that drops a confirmation which overtook its
  handshake; none may break safety or leave the pair unable to rekey. The
  pair is rebuilt only when the initiator has activated and the responder
  never follows, which the application detects on its own timer by
  comparing `ReceiveEpoch` with `Epoch`.
