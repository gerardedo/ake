# CryptoVerif results

For how these mechanized results relate to the computational argument, the
symbolic models, conformance work and executable tests, see
[ANALYSIS.md](../../ANALYSIS.md). [README.md](README.md) says what each game
models, which interface stands for which premise of the computational note,
and what the games leave out.

CryptoVerif 2.13 proved all 32 source games in 51 positive configurations. The
91 query instances comprise 77 cryptographic and 14 structural results. The
authentication runs prove four origin correspondences separately through ML-DSA
and Ed25519, including with the post-quantum library for ML-DSA. The mixed-mode
runs prove five correspondences in each configuration for Session and Envelope
inputs competing for one take. The remaining runs cover the selected
post-quantum and classical secrecy routes, the modular post-quantum KDF, its
repeated-query aggregate interface and a bounded exact-KDF first-record bridge,
first-record and reply confirmation, accepted DH4 forward secrecy, either-input
rekey secrecy, a bounded chain, rekey-tag origin, the in-band rekey input on its
ML-KEM route and on its X25519 route at both endpoints of an exchange family,
the secrecy of a root's chain seeds, initial carried secret, admission key and
channel instance identifier beside one another, the origin of the two in-band
messages through each signature component, later Session records, selected
restored-Link and salt-trial privacy experiments, a fixed-point repeated-query
KDF equivalence and direct consumer, a selected exact-replay Link-base
replacement with an off-family root reveal, its constructive schedule witness, a
bounded reveal-free restored-fork replacement with positive-reachability,
lifecycle and predicate companions, zero-salt Extract on uniform 32-byte roots
with a direct consumer and repeated-read witness, and selected-period
statement-signature origin.

The 14 structural instances follow from the oracle structure of their games.
Three are the `TakenSlot` correspondence of the three mixed-mode configurations:
each one-time-prekey slot has one unreplicated take, and the bound contains only
the slot-identifier collision term. The fourth is the accepted-DH4 ordering
correspondence, which records the acceptance-before-compromise order that the
oracle imposes and has no probability term. Two more are the default- and
post-quantum-library schedule witnesses for the exact-replay Link game; they
establish reachability of both receiver takes and the off-family derivation and
carry no primitive advantage. Two further instances check a repeated read of a
32-byte-root Extract handle in both libraries. Four instances are the
restored-fork lifecycle and predicate witnesses in the default and post-quantum
libraries. The last two are the agreement queries of the two in-band rekey input
games: the two endpoints of an exchange family derive one input, with no
probability term, from the correctness of ML-KEM in each game and the group's
exponent law. The positive-reachability game charges its KEM and KDF interfaces
and is counted as cryptographic.

The checker ran 159 distinct negative controls. Its main path runs 137, of which
134 edit a model or a query. Each must lose the result named for its positive
source. The three static controls weaken the chaining bound's coefficient,
insert a multiplier outside its bound markers, or undercount outer evaluations
in the 32-byte-root Extract bound. Each complete-clause pin rejects its mutant.
The bounded restored-fork helper adds 22 exact-once semantic controls, pins
every positive result and reduction-time line and checks the expanded lifecycle
order, four core derivations and three decapsulations. The checker rejects
duplicate names, uses the same library as the positive source for each mutant,
and requires 51 positive configurations and 159 controls.

A model mutation is accepted only when its edit changes the model, every edit
expression changes the model on its own, and CryptoVerif's run ends in a "Could
not prove" line that includes the mutation's named query. That text must occur
in exactly one "Proved" line of the base run, so it names one query. Three
random-oracle deletions come before a Gap-DH step that needs the oracle step:
`classical-no-rom`, `accepted-fs-no-rom` and `inband-dh-no-rom`. They name that
equivalence, and `auth-injective-before-take` names the query its own edit
creates, so for those four it must occur in none. Those three deletions instead
end in a failed cryptographic transformation, and the last transformation
attempted must be the GDH step. The fourth random-oracle deletion,
`inband-kem-no-rom`, has no step after it and ends as every other mutation does.
Any other outcome fails the checker.

These results were produced against the source set identified by the manifest
digest below. A commit cannot contain its own hash, so the digest, not a
commit id, is what ties these results to the sources.

## Tool and libraries

The games were checked with a prebuilt executable of CryptoVerif 2.13; this run
did not build it. Three things were checked of it. Its `-help` output reports
version 2.13. The two libraries used with it have the digests below. Every file
under `src/` of the official 2.13 source archive is byte-identical in the source
tree examined. That comparison does not show which sources the executable was
compiled from. The SHA-512 of the archive is, in two halves:

```text
f05b70ff9ab72daf6d58fd598b89fcbf8415cf1adfd0c93be8f98c18364d7da1
c968be0a42cba7e0b17081f0bf73dd0b1c291ebc6df4306e93008a4a57e5ac61
```

The CryptoVerif 2.13 executable used for the run has SHA-256 digest:

```text
a0a9bf97c570808687027d6226b1ed17908d9042fa578f1d3d34dd7a1ab36971
```

This identifies the exact executable artifact used for the recorded run;
independently built CryptoVerif 2.13 executables need not have the same
digest.

The default library has SHA-256
`39dd24bad19b25f1e5f19433e3f96680abdb53f4d55b3643b258dce5bb850dc9`.
The post-quantum library has SHA-256
`0f08ac6754b6d14f01901d3ecc61374e8da11a8212166c8e50b824829372a73a`.
The checker copied both libraries into its private working directory and
verified both digests before any proof. Separate wrong-library override runs
exited with status 2 at this check. m4 selects the surviving signature
component and includes the primitive interfaces. The bounded-fork helper
requires Python 3.8 or newer.

## Proved queries

Each block below is copied from the `RESULT Proved` lines of the final
checker output. The arguments `time_1`, `time_2` and so on are the running
times of the reductions; CryptoVerif defines them in lines of its full
output that are not recorded here.

### ML-DSA content origin with the default library

```text
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(Taken(a, b, m)) ==> (inj-event(Started(a, b, m)) && event(PreTakeVerified(a, b, m))) up to probability (NB * NA + 3 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 3 * #PublishOTK^2 * PKEMKeyCollision + NB^2 * PEdKeyCollision
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeVerified(a, b, m)) ==> event(Started(a, b, m)) up to probability (NB * NA + 3 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + (2 * #PublishOTK^2 + #PublishOTK * NEpochs * NOTKs) * PKEMKeyCollision + NB^2 * PEdKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedOTK(p, m)) ==> event(PublishedOTK(p, m)) up to probability (NB * NA + 2 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedSPK(p, m)) ==> event(PublishedSPK(p, m)) up to probability (NB * NA + 2 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
```

### Ed25519 content origin with the default library

```text
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(Taken(a, b, m)) ==> (inj-event(Started(a, b, m)) && event(PreTakeVerified(a, b, m))) up to probability (NB * NA + 3 * NB^2) * PEdKeyCollision + NB * AdvEd25519(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvEd25519(time_1, NStarts) + 2 * NB^2 * PMLKeyCollision + 3 * #PublishOTK^2 * PKEMKeyCollision
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeVerified(a, b, m)) ==> event(Started(a, b, m)) up to probability (NB * NA + 3 * NB^2) * PEdKeyCollision + NB * AdvEd25519(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvEd25519(time_1, NStarts) + (2 * #PublishOTK^2 + #PublishOTK * NEpochs * NOTKs) * PKEMKeyCollision + 2 * NB^2 * PMLKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedOTK(p, m)) ==> event(PublishedOTK(p, m)) up to probability NB^2 * PMLKeyCollision + (NB * NA + 2 * NB^2) * PEdKeyCollision + NB * AdvEd25519(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvEd25519(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedSPK(p, m)) ==> event(PublishedSPK(p, m)) up to probability NB^2 * PMLKeyCollision + (NB * NA + 2 * NB^2) * PEdKeyCollision + NB * AdvEd25519(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvEd25519(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
```

### ML-DSA content origin with the post-quantum library

```text
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(Taken(a, b, m)) ==> (inj-event(Started(a, b, m)) && event(PreTakeVerified(a, b, m))) up to probability (NB * NA + 3 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 3 * #PublishOTK^2 * PKEMKeyCollision + NB^2 * PEdKeyCollision
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeVerified(a, b, m)) ==> event(Started(a, b, m)) up to probability (NB * NA + 3 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + (2 * #PublishOTK^2 + #PublishOTK * NEpochs * NOTKs) * PKEMKeyCollision + NB^2 * PEdKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedOTK(p, m)) ==> event(PublishedOTK(p, m)) up to probability (NB * NA + 2 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
RESULT Proved forall m: signed_input_t, p: identity_public_t; event(VerifiedSPK(p, m)) ==> event(PublishedSPK(p, m)) up to probability (NB * NA + 2 * NB^2) * PMLKeyCollision + NB * AdvMLDSA(time_2, NEpochs * NOTKs + NEpochs) + 6 * AdvSHA512Collision + NA * AdvMLDSA(time_1, NStarts) + 2 * #PublishOTK^2 * PKEMKeyCollision
```

### Mixed Session/Envelope origin through ML-DSA

```text
RESULT Proved forall otk: otk_public_t, oid: otk_id_t, b: identity_public_t; inj-event(TakenSlot(b, oid, otk)) ==> inj-event(PublishedSlot(b, oid, otk)) up to probability #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenEnvelope(a, b, m)) ==> (inj-event(StartedEnvelope(a, b, m)) && event(PreTakeEnvelope(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + 1.5 * #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenSession(a, b, m)) ==> (inj-event(StartedSession(a, b, m)) && event(PreTakeSession(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t| + 0.5 * #PublishOTK^2 / |otk_public_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeEnvelope(a, b, m)) ==> event(StartedEnvelope(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeSession(a, b, m)) ==> event(StartedSession(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
```

### Mixed Session/Envelope origin through Ed25519

```text
RESULT Proved forall otk: otk_public_t, oid: otk_id_t, b: identity_public_t; inj-event(TakenSlot(b, oid, otk)) ==> inj-event(PublishedSlot(b, oid, otk)) up to probability #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenEnvelope(a, b, m)) ==> (inj-event(StartedEnvelope(a, b, m)) && event(PreTakeEnvelope(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvEd25519(time_1, 2 * NStarts) + 1.5 * #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenSession(a, b, m)) ==> (inj-event(StartedSession(a, b, m)) && event(PreTakeSession(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvEd25519(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t| + 0.5 * #PublishOTK^2 / |otk_public_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeEnvelope(a, b, m)) ==> event(StartedEnvelope(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvEd25519(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeSession(a, b, m)) ==> event(StartedSession(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvEd25519(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
```

### Mixed Session/Envelope origin through ML-DSA with the post-quantum library

```text
RESULT Proved forall otk: otk_public_t, oid: otk_id_t, b: identity_public_t; inj-event(TakenSlot(b, oid, otk)) ==> inj-event(PublishedSlot(b, oid, otk)) up to probability #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenEnvelope(a, b, m)) ==> (inj-event(StartedEnvelope(a, b, m)) && event(PreTakeEnvelope(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + 1.5 * #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; inj-event(TakenSession(a, b, m)) ==> (inj-event(StartedSession(a, b, m)) && event(PreTakeSession(a, b, m))) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t| + 0.5 * #PublishOTK^2 / |otk_public_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeEnvelope(a, b, m)) ==> event(StartedEnvelope(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
RESULT Proved forall m: signed_input_t, b, a: identity_public_t; event(PreTakeSession(a, b, m)) ==> event(StartedSession(a, b, m)) up to probability 3 * AdvSHA512Collision + NA * AdvMLDSA(time_1, 2 * NStarts) + #PublishOTK^2 / |otk_id_t|
```

### First-record secrecy through ML-KEM, default and post-quantum libraries

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #OpenFirst * AdvAEADIntegrity(time_5, 0, 1 + NDecryptionsPerUser) + 2 * #SealFirst * AdvExpandI2R(time_4, 1) + 2 * #OpenFirst * AdvExpandI2R(time_3, 1) + 2 * #SealFirst * AdvCoreKDF(time_2, NDecryptionsPerUser + 1) + 2 * AdvKEMCCA(time_1, NUsers, #SealFirst, #OpenFirst) + 8 * NUsers^2 * PKEMKeyCollision + 2 * #SealFirst * AdvAEADIntegrity(time_6, 1, NDecryptionsPerUser) + 2 * #SealFirst * AdvAEADCPA(time_7, 1) + 22 * #OpenFirst * NChallengesPerUser * PKEMCiphertextCollision
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #OpenFirst * AdvAEADIntegrity(time_5, 0, 1 + NDecryptionsPerUser) + 2 * #SealFirst * AdvExpandI2R(time_4, 1) + 2 * #OpenFirst * AdvExpandI2R(time_3, 1) + 2 * #SealFirst * AdvCoreKDF(time_2, NDecryptionsPerUser + 1) + 2 * AdvKEMCCA(time_1, NUsers, #SealFirst, #OpenFirst) + 8 * NUsers^2 * PKEMKeyCollision + 2 * #SealFirst * AdvAEADIntegrity(time_6, 1, NDecryptionsPerUser) + 2 * #SealFirst * AdvAEADCPA(time_7, 1) + 22 * #OpenFirst * NChallengesPerUser * PKEMCiphertextCollision
```

### Repeated-query modular-to-aggregate core-KDF interface

The default and post-quantum library runs printed the same bound:

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #Derive * AdvExpandCore(time_3, 1 + NQueriesPerUser) + 2 * #Derive * AdvDPRF2(time_2, 1) + 4 * AdvDHCompressionCollision + 2 * NUsers * AdvDPRF1(time_1, NQueriesPerUser)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #Derive * AdvExpandCore(time_3, 1 + NQueriesPerUser) + 2 * #Derive * AdvDPRF2(time_2, 1) + 4 * AdvDHCompressionCollision + 2 * NUsers * AdvDPRF1(time_1, NQueriesPerUser)
```

### Fixed-point repeated-query KDF chaining equivalence

The default and post-quantum library runs printed the same bound. The table
is indexed by the exact `(C2, Info)` pair, so repeated queries return the
same root while either component changing selects an independent entry.

```text
RESULT Proved indistinguishability between game 1 and game 2 up to probability #Derive * AdvExpand(time_3, 1 + NQueries) + AdvOuter(time_2, #Derive) + NUsers * AdvInner(time_1, NQueries)
RESULT Proved indistinguishability between game 1 and game 2 up to probability #Derive * AdvExpand(time_3, 1 + NQueries) + AdvOuter(time_2, #Derive) + NUsers * AdvInner(time_1, NQueries)
```

### Direct consumer of the chaining equivalence

The default and post-quantum library runs printed the same bound:

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvInner(time_3, 1) + 2 * AdvOuter(time_2, 1) + 2 * AdvExpand(time_1, 2)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvInner(time_3, 1) + 2 * AdvOuter(time_2, 1) + 2 * AdvExpand(time_1, 2)
```

### Zero-salt Extract on independent 32-byte roots

The producer charges both multi-root advantages at `NRoots`. The inner
reduction simulates the reference reads and every repeated outer evaluation.

```text
RESULT Proved indistinguishability between game 1 and game 2 up to probability AdvRootOuter(time_2, NRoots) + AdvRootInner(time_1, NRoots)
RESULT Proved indistinguishability between game 1 and game 2 up to probability AdvRootOuter(time_2, NRoots) + AdvRootInner(time_1, NRoots)
```

### Direct Extract consumer

Both libraries applied the shared producer equivalence to one observed PRK.

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvRootInner(time_2, 1) + 2 * AdvRootOuter(time_1, 1)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvRootInner(time_2, 1) + 2 * AdvRootOuter(time_1, 1)
```

### Repeated Extract read on one handle

The first and second values agree in both worlds with probability one.

```text
RESULT Proved indistinguishability between game 1 and game 2
RESULT Proved indistinguishability between game 1 and game 2
```

### Bounded exact-KDF first-record bridge, default and post-quantum libraries

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvExpandI2R(time_12, 1) + 2 * AdvExpandI2R(time_11, 1) + 2 * AdvExpandI2R(time_10, 1) + 2 * AdvExpandI2R(time_9, 1) + 2 * AdvExpandCore(time_8, 1) + 2 * AdvExpandCore(time_7, 2) + 2 * AdvExpandCore(time_6, 1) + 2 * AdvExpandCore(time_5, 2) + 2 * AdvDPRF2(time_4, 1) + 2 * AdvDPRF2(time_3, 1) + 4 * AdvDHCompressionCollision + 2 * AdvDPRF1(time_2, 2) + 2 * PKEMCiphertextCollision + 2 / |nonce_t| + 2 * AdvKEMCCA(time_1, 1, 1, 1) + 2 * AdvAEADIntegrity(time_13, 1, 1) + 2 * AdvAEADIntegrity(time_15, 0, 1) + 2 * AdvAEADIntegrity(time_14, 0, 1) + 2 * AdvAEADIntegrity(time_16, 1, 1) + 2 * AdvAEADCPA(time_17, 1) + 2 * AdvAEADCPA(time_18, 1) + 2 * AdvAEADCPA(time_19, 1)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvExpandI2R(time_12, 1) + 2 * AdvExpandI2R(time_11, 1) + 2 * AdvExpandI2R(time_10, 1) + 2 * AdvExpandI2R(time_9, 1) + 2 * AdvExpandCore(time_8, 1) + 2 * AdvExpandCore(time_7, 2) + 2 * AdvExpandCore(time_6, 1) + 2 * AdvExpandCore(time_5, 2) + 2 * AdvDPRF2(time_4, 1) + 2 * AdvDPRF2(time_3, 1) + 4 * AdvDHCompressionCollision + 2 * AdvDPRF1(time_2, 2) + 2 * PKEMCiphertextCollision + 2 / |nonce_t| + 2 * AdvKEMCCA(time_1, 1, 1, 1) + 2 * AdvAEADIntegrity(time_13, 1, 1) + 2 * AdvAEADIntegrity(time_15, 0, 1) + 2 * AdvAEADIntegrity(time_14, 0, 1) + 2 * AdvAEADIntegrity(time_16, 1, 1) + 2 * AdvAEADCPA(time_17, 1) + 2 * AdvAEADCPA(time_18, 1) + 2 * AdvAEADCPA(time_19, 1)
```

### Modular post-quantum KDF

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #SealDerived * AdvExpandCore(time_3, 1 + NQueriesPerUser) + 2 * #SealDerived * AdvDPRF2(time_2, 1) + 4 * AdvDHCompressionCollision + 2 * NUsers * AdvDPRF1(time_1, NQueriesPerUser) + 2 * #SealDerived * AdvRootAEADCPA(time_4, 1 + NQueriesPerUser) + 2 * #SealDerived * AdvRootAEADCPA(time_5, 1 + NQueriesPerUser) + 6 * #SealDerived^2 / |nonce_t|
```

### Selected exact-replay Link-base replacement

The default and post-quantum library runs printed the same bound. The fixed
post-quantum family contains an initiator and two independent receiver
lives that decapsulate the exact ciphertext. A further receiver exposes the
real Session root for the same ciphertext and `C2` under a different
`Info`, so the replacement is not an all-input KDF idealization. The KEM
interface has perfect honest correctness; the printed bound therefore has
no concrete ML-KEM correctness term.

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvSessionExpand(time_6, 3) + 2 * AdvSessionExpand(time_5, 2) + 2 * AdvInner(time_4, 2) + 2 * AdvOuter(time_3, 2) + 4 * AdvExpand(time_2, 3) + 2 * AdvKEMCCA(time_1, 1, 1, 3)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvSessionExpand(time_6, 3) + 2 * AdvSessionExpand(time_5, 2) + 2 * AdvInner(time_4, 2) + 2 * AdvOuter(time_3, 2) + 4 * AdvExpand(time_2, 3) + 2 * AdvKEMCCA(time_1, 1, 1, 3)
```

### Exact-replay schedule witness

The default and post-quantum library runs both proved the structural
equivalence below. Its prescribed left-hand schedule, equality guards and
completion markers require both exact receiver takes and the off-family
derivation. It has no events or primitive advantage, and it also uses the
KEM interface's perfect honest correctness.

```text
RESULT Proved indistinguishability between game 1 and game 2
RESULT Proved indistinguishability between game 1 and game 2
```

### Reveal-free restored-fork Link-base replacement

The default and post-quantum library runs printed the same bound. The fixed
schedule has one initiator, a distinct-`Info` auxiliary receiver and two
receiver lives restored from one pre-take image. The game exposes the real
tag prefix and refusal sibling, public observations and the auxiliary root.
It has no selected-family reveal oracle. Its score exposes the Boolean
disclosure and alias bookkeeping decision as another adversary-visible output,
but does not gate or zero the bit-secrecy advantage. The structural companions
below check the bookkeeping itself. The complete result and reduction-time
lines are pinned in `pins/leaf.txt`.

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvSessionExpand(time_6, 3) + 2 * AdvSessionExpand(time_5, 3) + 2 * AdvInner(time_4, 2) + 2 * AdvOuter(time_3, 2) + 4 * AdvExpand(time_2, 3) + 6 / |leaf_t| + 2 * AdvKEMCCA(time_1, 1, 1, 3) + 4 / |image_t|
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvSessionExpand(time_6, 3) + 2 * AdvSessionExpand(time_5, 3) + 2 * AdvInner(time_4, 2) + 2 * AdvOuter(time_3, 2) + 4 * AdvExpand(time_2, 3) + 6 / |leaf_t| + 2 * AdvKEMCCA(time_1, 1, 1, 3) + 4 / |image_t|
```

### Restored-fork positive reachability

The prescribed successful schedule is indistinguishable from a continuation
that returns true. Its complete result and time lines are pinned in
`pins/reach.txt`.

```text
RESULT Proved indistinguishability between game 1 and game 2 up to probability AdvSessionExpand(time_6, 1) + AdvSessionExpand(time_5, 1) + 2 * AdvExpand(time_2, 3) + AdvOuter(time_3, 2) + AdvInner(time_4, 2) + AdvKEMCCA(time_1, 1, 1, 0) + 2 / |leaf_t| + 2 / |image_t|
RESULT Proved indistinguishability between game 1 and game 2 up to probability AdvSessionExpand(time_6, 1) + AdvSessionExpand(time_5, 1) + 2 * AdvExpand(time_2, 3) + AdvOuter(time_3, 2) + AdvInner(time_4, 2) + AdvKEMCCA(time_1, 1, 1, 0) + 2 / |leaf_t| + 2 / |image_t|
```

### Restored-fork lifecycle and predicate witnesses

Both libraries proved the lifecycle witness with the same leaf- and
image-space collision terms. They also proved the unrestricted admission and
raw/ordinary/effective-alias predicate witness with zero loss.

```text
RESULT Proved indistinguishability between game 1 and game 2 up to probability 2 / |leaf_t| + 2 / |image_t|
RESULT Proved indistinguishability between game 1 and game 2 up to probability 2 / |leaf_t| + 2 / |image_t|
RESULT Proved indistinguishability between game 1 and game 2
RESULT Proved indistinguishability between game 1 and game 2
```

### Selected post-quantum restored-Link route

```text
RESULT Proved forall aad: aad_t, ciphertext: ciphertext_t, nonce: nonce_t, salt: salt_t, handshake: handshake_id_t; event(LinkRecordOpened(handshake, salt, nonce, ciphertext, aad)) ==> event(LinkRecordSealed(handshake, salt, nonce, ciphertext, aad)) up to probability #SealLife * AdvRatchet(time_18, 1) + #SealOrigin * AdvRatchet(time_17, 1) + #OpenTrial * AdvRatchet(time_16, 1) + #SealLife * AdvExpandRoot(time_15, 1) + #SealOrigin * AdvExpandRoot(time_14, 1) + #OpenTrial * AdvExpandRoot(time_13, 1) + AdvRootOuter(time_11, #SealLife) + AdvRootInner(time_12, #SealLife) + AdvRootOuter(time_9, #SealOrigin) + AdvRootInner(time_10, #SealOrigin) + AdvRootOuter(time_7, #OpenTrial) + AdvRootInner(time_8, #OpenTrial) + (#SealOrigin * NLivesPerHandshake + 3 * #SealLife^2 + 27 * #OpenTrial * NLivesPerHandshake) / |salt_t| + #StartHandshake * AdvExpandRoot(time_6, NTrialsPerHandshake + NOriginsPerHandshake + NLivesPerHandshake) + AdvRootOuter(time_4, #StartHandshake) + AdvRootInner(time_5, #StartHandshake) + #StartHandshake * AdvExpandSession(time_3, 3) + #StartHandshake * AdvCoreKDF(time_2, 1) + AdvKEMCCA(time_1, NUsers, #StartHandshake, #DecapOther) + #StartHandshake^2 / |handshake_id_t| + 4 * NUsers^2 * PKEMKeyCollision + #OpenTrial * AdvLinkAEADIntegrity(time_19, NOriginsPerHandshake, 1 + NTrialsPerHandshake) + #SealOrigin * AdvLinkAEADIntegrity(time_20, 1 + NOriginsPerHandshake, NTrialsPerHandshake) + #SealLife * AdvLinkAEADIntegrity(time_21, NOriginsPerHandshake + 1, NTrialsPerHandshake) + #OpenTrial * AdvLinkAEADCPA(time_22, NOriginsPerHandshake) + #SealOrigin * AdvLinkAEADCPA(time_23, 1 + NOriginsPerHandshake) + #SealLife * AdvLinkAEADCPA(time_24, NOriginsPerHandshake + 1) + (2 * #SealOrigin * #SealLife + 5 * #SealOrigin^2) / |nonce_t|
RESULT Proved bit secrecy of challenge_bit up to probability 2 * #SealLife * AdvRatchet(time_18, 1) + 2 * #SealOrigin * AdvRatchet(time_17, 1) + 2 * #OpenTrial * AdvRatchet(time_16, 1) + 2 * #SealLife * AdvExpandRoot(time_15, 1) + 2 * #SealOrigin * AdvExpandRoot(time_14, 1) + 2 * #OpenTrial * AdvExpandRoot(time_13, 1) + 2 * AdvRootInner(time_12, #SealLife) + 2 * AdvRootOuter(time_11, #SealLife) + 2 * AdvRootInner(time_10, #SealOrigin) + 2 * AdvRootOuter(time_9, #SealOrigin) + 2 * AdvRootInner(time_8, #OpenTrial) + 2 * AdvRootOuter(time_7, #OpenTrial) + (2 * #SealOrigin * NLivesPerHandshake + 54 * #OpenTrial * NLivesPerHandshake + 6 * #SealLife^2) / |salt_t| + 2 * #StartHandshake * AdvExpandRoot(time_6, NTrialsPerHandshake + NOriginsPerHandshake + NLivesPerHandshake) + 2 * AdvRootInner(time_5, #StartHandshake) + 2 * AdvRootOuter(time_4, #StartHandshake) + 2 * #StartHandshake * AdvExpandSession(time_3, 3) + 2 * #StartHandshake * AdvCoreKDF(time_2, 1) + 2 * AdvKEMCCA(time_1, NUsers, #StartHandshake, #DecapOther) + 8 * NUsers^2 * PKEMKeyCollision + 2 * #StartHandshake^2 / |handshake_id_t| + 2 * #OpenTrial * AdvLinkAEADIntegrity(time_19, NOriginsPerHandshake, 1 + NTrialsPerHandshake) + 2 * #SealOrigin * AdvLinkAEADIntegrity(time_20, 1 + NOriginsPerHandshake, NTrialsPerHandshake) + 2 * #SealLife * AdvLinkAEADIntegrity(time_21, NOriginsPerHandshake + 1, NTrialsPerHandshake) + 2 * #OpenTrial * AdvLinkAEADCPA(time_22, NOriginsPerHandshake) + 2 * #SealOrigin * AdvLinkAEADCPA(time_23, 1 + NOriginsPerHandshake) + 2 * #SealLife * AdvLinkAEADCPA(time_24, NOriginsPerHandshake + 1) + (10 * #SealOrigin^2 + 4 * #SealOrigin * #SealLife) / |nonce_t|
```

### Link-root salt trials

```text
RESULT Proved forall aad: aad_t, ciphertext: ciphertext_t, nonce: nonce_t, salt: salt_t; event(LinkRecordOpened(salt, nonce, ciphertext, aad)) ==> event(LinkRecordSealed(salt, nonce, ciphertext, aad)) up to probability NLives * AdvRatchet(time_15, 1) + NOrigins * AdvRatchet(time_14, 1) + NTrials * AdvRatchet(time_13, 1) + NLives * AdvExpandRoot(time_12, 1) + NOrigins * AdvExpandRoot(time_11, 1) + NTrials * AdvExpandRoot(time_10, 1) + AdvRootOuter(time_8, NLives) + AdvRootInner(time_9, NLives) + AdvRootOuter(time_6, NOrigins) + AdvRootInner(time_7, NOrigins) + AdvRootOuter(time_4, NTrials) + AdvRootInner(time_5, NTrials) + (NOrigins * NLives + 5.5 * NLives^2 + 22 * NTrials * NLives) / |salt_t| + AdvExpandRoot(time_3, NTrials + NOrigins + NLives) + AdvRootOuter(time_1, 1) + AdvRootInner(time_2, 1) + NTrials * AdvLinkAEADIntegrity(time_16, NOrigins, 1 + NTrials) + NOrigins * AdvLinkAEADIntegrity(time_17, 1 + NOrigins, NTrials) + NLives * AdvLinkAEADIntegrity(time_18, NOrigins + 1, NTrials) + NTrials * AdvLinkAEADCPA(time_19, NOrigins) + NOrigins * AdvLinkAEADCPA(time_20, 1 + NOrigins) + NLives * AdvLinkAEADCPA(time_21, NOrigins + 1) + (2 * NOrigins * NLives + 5 * NOrigins^2) / |nonce_t|
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NLives * AdvRatchet(time_15, 1) + 2 * NOrigins * AdvRatchet(time_14, 1) + 2 * NTrials * AdvRatchet(time_13, 1) + 2 * NLives * AdvExpandRoot(time_12, 1) + 2 * NOrigins * AdvExpandRoot(time_11, 1) + 2 * NTrials * AdvExpandRoot(time_10, 1) + 2 * AdvRootInner(time_9, NLives) + 2 * AdvRootOuter(time_8, NLives) + 2 * AdvRootInner(time_7, NOrigins) + 2 * AdvRootOuter(time_6, NOrigins) + 2 * AdvRootInner(time_5, NTrials) + 2 * AdvRootOuter(time_4, NTrials) + (2 * NOrigins * NLives + 44 * NTrials * NLives + 11 * NLives^2) / |salt_t| + 2 * AdvExpandRoot(time_3, NTrials + NOrigins + NLives) + 2 * AdvRootInner(time_2, 1) + 2 * AdvRootOuter(time_1, 1) + 2 * NTrials * AdvLinkAEADIntegrity(time_16, NOrigins, 1 + NTrials) + 2 * NOrigins * AdvLinkAEADIntegrity(time_17, 1 + NOrigins, NTrials) + 2 * NLives * AdvLinkAEADIntegrity(time_18, NOrigins + 1, NTrials) + 2 * NTrials * AdvLinkAEADCPA(time_19, NOrigins) + 2 * NOrigins * AdvLinkAEADCPA(time_20, 1 + NOrigins) + 2 * NLives * AdvLinkAEADCPA(time_21, NOrigins + 1) + (10 * NOrigins^2 + 4 * NOrigins * NLives) / |nonce_t|
```

### Bounded three-step chain

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NChains * AdvRatchet(time_3, 2) + 2 * NChains * AdvRatchet(time_2, 2) + 2 * NChains * AdvRatchet(time_1, 2) + 2 * NChains * AdvRecordCPA(time_4, 1) + 2 * NChains * AdvRecordCPA(time_5, 1) + 2 * NChains * AdvRecordCPA(time_6, 1)
```

### Rekey-confirmation origin

```text
RESULT Proved forall tag: confirmation_tag_t, attempt: attempt_t, epoch: epoch_t, binding: binding_t, x <= NCandidates; event(InitiatorVerified(x, binding, epoch, attempt, tag)) ==> (event(ResponderIssued(x, binding, epoch, attempt, tag)) && event(InitiatorExpectedPeer(x, binding, epoch, attempt))) up to probability NCandidates * AdvConfirmationMAC(time_3, NComparisons + 1, 2 * NComparisons, 0) + AdvRootOuter(time_1, NCandidates) + AdvRootInner(time_2, NCandidates)
RESULT Proved forall tag: confirmation_tag_t, attempt: attempt_t, epoch: epoch_t, binding: binding_t, x <= NCandidates; event(ResponderCommitted(x, binding, epoch, attempt, tag)) ==> event(InitiatorStagedLocal(x, binding, epoch, attempt, tag)) up to probability NCandidates * AdvConfirmationMAC(time_3, NComparisons + 1, 2 * NComparisons, 0) + AdvRootOuter(time_1, NCandidates) + AdvRootInner(time_2, NCandidates)
```

### Later core-Session records

```text
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NSessions * AdvExpandSession(time_1, 2) + 2 * NSessions^2 / |session_id_t| + 2 * NSessions * AdvSessionRecordIntegrity(time_2, 2 * NSealsPerDirection, NOpensPerDirection) + (4 * #OpenR2I * NSealsPerDirection + 4 * #OpenI2R * NSealsPerDirection + 4 * #SealR2I * #SealOriginR2I + 2 * #SealR2I^2 + 2 * #SealOriginR2I^2 + 4 * #SealI2R * #SealOriginI2R + 2 * #SealI2R^2 + 2 * #SealOriginI2R^2) / |nonce_t| + 2 * NSessions * AdvSessionRecordIntegrity(time_3, 2 * NSealsPerDirection, NOpensPerDirection) + 2 * NSessions * AdvSessionRecordCPA(time_4, 2 * NSealsPerDirection) + 2 * NSessions * AdvSessionRecordCPA(time_5, 2 * NSealsPerDirection)
RESULT Proved forall aad: caller_aad_t, ciphertext: ciphertext_t, nonce: nonce_t, direction: direction_t, session: session_id_t; event(SessionRecordOpened(session, direction, nonce, ciphertext, aad)) ==> event(SessionRecordSealed(session, direction, nonce, ciphertext, aad)) up to probability NSessions * AdvExpandSession(time_1, 2) + NSessions^2 / |session_id_t| + NSessions * AdvSessionRecordIntegrity(time_2, 2 * NSealsPerDirection, NOpensPerDirection) + (2 * #OpenR2I * NSealsPerDirection + 2 * #OpenI2R * NSealsPerDirection + #SealOriginR2I^2 + #SealR2I^2 + 2 * #SealR2I * #SealOriginR2I + #SealOriginI2R^2 + #SealI2R^2 + 2 * #SealI2R * #SealOriginI2R) / |nonce_t| + NSessions * AdvSessionRecordIntegrity(time_3, 2 * NSealsPerDirection, NOpensPerDirection) + NSessions * AdvSessionRecordCPA(time_4, 2 * NSealsPerDirection) + NSessions * AdvSessionRecordCPA(time_5, 2 * NSealsPerDirection)
```

### Fixed classical route

```text
RESULT Proved forall context: challenge_context_t, ciphertext: ciphertext_t, nonce: nonce_t; event(ClassicalRecordOpened(nonce, ciphertext, context)) ==> event(ClassicalRecordSealed(nonce, ciphertext, context)) up to probability NChallengesPerRoute * AdvExpandI2R(time_3, 1) + NDecryptionsPerRoute * AdvExpandI2R(time_2, 1) + AdvGDH(time_1, NCoreHashQueries + NRecognitionsA + NRecognitionsB) + 2 * RouteRerandomizationDistance + NDecryptionsPerRoute * AdvAEADIntegrity(time_4, NChallengesPerRoute, 1 + NDecryptionsPerRoute) + NChallengesPerRoute * AdvAEADIntegrity(time_5, 1 + NChallengesPerRoute, NDecryptionsPerRoute) + NDecryptionsPerRoute * AdvAEADCPA(time_6, NChallengesPerRoute) + NChallengesPerRoute * AdvAEADCPA(time_7, 1 + NChallengesPerRoute) + (NChallengesPerRoute^2 + 8 * NDecryptionsPerRoute * NChallengesPerRoute) / |nonce_t|
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NChallengesPerRoute * AdvExpandI2R(time_3, 1) + 2 * NDecryptionsPerRoute * AdvExpandI2R(time_2, 1) + 4 * RouteRerandomizationDistance + 2 * AdvGDH(time_1, NCoreHashQueries + NRecognitionsA + NRecognitionsB) + 2 * NDecryptionsPerRoute * AdvAEADIntegrity(time_4, NChallengesPerRoute, 1 + NDecryptionsPerRoute) + 2 * NChallengesPerRoute * AdvAEADIntegrity(time_5, 1 + NChallengesPerRoute, NDecryptionsPerRoute) + 2 * NDecryptionsPerRoute * AdvAEADCPA(time_6, NChallengesPerRoute) + 2 * NChallengesPerRoute * AdvAEADCPA(time_7, 1 + NChallengesPerRoute) + (2 * NChallengesPerRoute^2 + 16 * NDecryptionsPerRoute * NChallengesPerRoute) / |nonce_t|
```

### Content-based confirmation

```text
RESULT Proved forall reply: reply_message_t, initial: initial_content_t, sid: session_id_t; inj-event(InitiatorAcceptedReply(sid, initial, reply)) ==> (inj-event(ResponderSealedReply(sid, initial, reply)) && inj-event(ResponderOpenedFirst(sid, initial))) up to probability AdvFirstIntegrity(time_1, 1, 1) + AdvReplyIntegrity(time_2, 1, 1)
RESULT Proved forall message: initial_content_t, sid: session_id_t; inj-event(ResponderOpenedFirst(sid, message)) ==> inj-event(InitiatorStarted(sid, message)) up to probability AdvFirstIntegrity(time_1, 1, 1) + AdvReplyIntegrity(time_2, 1, 1)
```

### Accepted DH4 forward secrecy

```text
RESULT Proved forall inputs: compromised_inputs_t, aad: effective_aad_t, ciphertext: ciphertext_t, nonce: nonce_t; event(LongTermCompromised(nonce, ciphertext, aad, inputs)) ==> event(ReceiverOpened(nonce, ciphertext, aad))
RESULT Proved bit secrecy of challenge_bit up to probability 2 * AdvExpandI2R(time_2, 1) + 4 * RouteRerandomizationDistance + 2 * AdvGDH(time_1, NCoreHashQueries) + 2 * NCoreHashQueries / |compromised_inputs_t| + 2 * AdvAEADCPA(time_3, 1)
```

### Carried-secret rekey route

```text
RESULT Proved secrecy of next_rekey_secret up to probability 2 * NRekeys * AdvExpandEpoch(time_5, 2) + 2 * AdvRootInner(time_4, NRekeys) + 2 * AdvRootOuter(time_3, NRekeys) + 2 * NRekeys * AdvCombinedMAC(time_2, 2) + 6 * PExposedCollision + 2 * AdvHiddenMAC(time_1, NRekeys + 1) + 2 * NRekeys * AdvRecordCPA(time_6, 1)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NRekeys * AdvExpandEpoch(time_5, 2) + 2 * AdvRootInner(time_4, NRekeys) + 2 * AdvRootOuter(time_3, NRekeys) + 2 * NRekeys * AdvCombinedMAC(time_2, 2) + 6 * PExposedCollision + 2 * AdvHiddenMAC(time_1, NRekeys + 1) + 2 * NRekeys * AdvRecordCPA(time_6, 1)
```

### Fresh-input rekey route

```text
RESULT Proved secrecy of next_rekey_secret up to probability 2 * NRekeys * AdvExpandEpoch(time_5, 2) + 2 * AdvRootInner(time_4, NRekeys) + 2 * AdvRootOuter(time_3, NRekeys) + 2 * NRekeys * AdvCombinedMAC(time_2, 2) + 6 * PExposedCollision + 2 * AdvHiddenMAC(time_1, 2 * NRekeys) + 2 * NRekeys * AdvRecordCPA(time_6, 1)
RESULT Proved bit secrecy of challenge_bit up to probability 2 * NRekeys * AdvExpandEpoch(time_5, 2) + 2 * AdvRootInner(time_4, NRekeys) + 2 * AdvRootOuter(time_3, NRekeys) + 2 * NRekeys * AdvCombinedMAC(time_2, 2) + 6 * PExposedCollision + 2 * AdvHiddenMAC(time_1, 2 * NRekeys) + 2 * NRekeys * AdvRecordCPA(time_6, 1)
```

### In-band rekey input on the ML-KEM route

The game has one offer slot, whose ML-KEM key every answer slot encapsulates to,
and one completion. The first line is the agreement of the two endpoints of an
exchange family. It has no probability term, because the library's KEM is
perfectly correct. For the same reason, and because the transcript hash is an
injective constructor, the two bounds have no term for the note's decapsulation
failure or transcript collision. The IND-CCA advantage is for `NAnswers`
challenge encapsulations under one key. The term in the size of the ML-KEM
secret has two parts. `2 * NInbandKDFQueries * NAnswers` is for a random-oracle
query of the adversary that carries a hidden secret. `2 * NAnswers^2` is for two
honest evaluations that carry one hidden secret, and stands when the adversary
makes no query.

```text
RESULT Proved event(InputsDiffer) ==> false
RESULT Proved secrecy of initiator_input up to probability (2 * NAnswers^2 + 2 * NInbandKDFQueries * NAnswers) / |kem_secret_t| + (4 * NAnswers + 8 * NAnswers^2) * PKEMCiphertextCollision + 2 * AdvKEMCCA(time_1, 1, NAnswers, 1)
RESULT Proved secrecy of answer_input up to probability (2 * NAnswers^2 + 2 * NInbandKDFQueries * NAnswers) / |kem_secret_t| + (4 * NAnswers + 8 * NAnswers^2) * PKEMCiphertextCollision + 2 * AdvKEMCCA(time_1, 1, NAnswers, 1)
```

### In-band rekey input on the X25519 route

The game has one offer slot, whose X25519 value every answer slot uses, and one
completion. The Gap-DH advantage is that of `assumptions/prime-order-gdh.ocvl`,
for a group of prime order with curve inputs only. Its coefficient is `2 *
NAnswers`: the interface charges the product of the two key populations, one
offer slot and `NAnswers` answer slots, and a secrecy bound doubles it. Each
charge is at two decision queries for each random-oracle query. ML-KEM is a set
of public functions with a perfect-correctness equation, and the transcript hash
is an injective constructor: the agreement line has no probability term, and the
two bounds have no term for a decapsulation failure or a transcript collision.

```text
RESULT Proved event(InputsDiffer) ==> false
RESULT Proved secrecy of initiator_input up to probability (2 + 2 * NAnswers) * XDHRerandomizationDistance + 2 * NAnswers * AdvGDH(time_1, 2 * NInbandKDFQueries) + (6 * NAnswers^2 + 2 * NAnswers) * XDHPublicCollision1 + (2 * NAnswers^2 + 4 * NAnswers + 2 * NAnswers * NInbandKDFQueries) * XDHPublicCollision2
RESULT Proved secrecy of answer_input up to probability (2 + 2 * NAnswers) * XDHRerandomizationDistance + 2 * NAnswers * AdvGDH(time_1, 2 * NInbandKDFQueries) + (6 * NAnswers^2 + 2 * NAnswers) * XDHPublicCollision1 + (2 * NAnswers^2 + 4 * NAnswers + 2 * NAnswers * NInbandKDFQueries) * XDHPublicCollision2
```

### Admission key and channel instance identifier

Each query gives the adversary the other four values. The admission key and the
identifier are those of the roots for which the adversary did not ask for them,
and only those roots have confirmation values; a root for which it receives both
has no further oracle. That loses no case. The queries on the seeds and on the
carried secret give out a withheld root's admission key and identifier as public
variables, so such a root gives the adversary everything a root with both handed
out would, and the confirmation values beside.

```text
RESULT Proved secrecy of withheld_instance_id with public variables i2r_seed, r2i_seed, carried_secret, withheld_admit_key up to probability 2 * NChannelRoots * AdvExpandRoot(time_3, NConfirmations + 5) + 2 * AdvRootInner(time_2, NChannelRoots) + 2 * AdvRootOuter(time_1, NChannelRoots)
RESULT Proved secrecy of withheld_admit_key with public variables i2r_seed, r2i_seed, carried_secret, withheld_instance_id up to probability 2 * NChannelRoots * AdvExpandRoot(time_3, NConfirmations + 5) + 2 * AdvRootInner(time_2, NChannelRoots) + 2 * AdvRootOuter(time_1, NChannelRoots)
RESULT Proved secrecy of carried_secret with public variables i2r_seed, r2i_seed, withheld_admit_key, withheld_instance_id up to probability 2 * NChannelRoots * AdvExpandRoot(time_3, NConfirmations + 5) + 2 * AdvRootInner(time_2, NChannelRoots) + 2 * AdvRootOuter(time_1, NChannelRoots)
RESULT Proved secrecy of r2i_seed with public variables i2r_seed, carried_secret, withheld_admit_key, withheld_instance_id up to probability 2 * NChannelRoots * AdvExpandRoot(time_3, NConfirmations + 5) + 2 * AdvRootInner(time_2, NChannelRoots) + 2 * AdvRootOuter(time_1, NChannelRoots)
RESULT Proved secrecy of i2r_seed with public variables r2i_seed, carried_secret, withheld_admit_key, withheld_instance_id up to probability 2 * NChannelRoots * AdvExpandRoot(time_3, NConfirmations + 5) + 2 * AdvRootInner(time_2, NChannelRoots) + 2 * AdvRootOuter(time_1, NChannelRoots)
```

### In-band message origin through ML-DSA

```text
RESULT Proved forall a, o: core_t, c: instance_t, b: binding_t, p: identity_public_t; event(AnswerAccepted(p, b, c, o, a)) ==> event(AnswerSigned(p, b, c, o, a)) up to probability 3 * AdvSHA512Collision + NIdentities * AdvMLDSA(time_1, NOtherSignatures + NAnswerSignatures + NOfferSignatures)
RESULT Proved forall o: core_t, c: instance_t, b: binding_t, p: identity_public_t; event(OfferAccepted(p, b, c, o)) ==> event(OfferSigned(p, b, c, o)) up to probability 3 * AdvSHA512Collision + NIdentities * AdvMLDSA(time_1, NOtherSignatures + NAnswerSignatures + NOfferSignatures)
```

### In-band message origin through Ed25519

```text
RESULT Proved forall a, o: core_t, c: instance_t, b: binding_t, p: identity_public_t; event(AnswerAccepted(p, b, c, o, a)) ==> event(AnswerSigned(p, b, c, o, a)) up to probability 3 * AdvSHA512Collision + NIdentities * AdvEd25519(time_1, NOtherSignatures + NAnswerSignatures + NOfferSignatures)
RESULT Proved forall o: core_t, c: instance_t, b: binding_t, p: identity_public_t; event(OfferAccepted(p, b, c, o)) ==> event(OfferSigned(p, b, c, o)) up to probability 3 * AdvSHA512Collision + NIdentities * AdvEd25519(time_1, NOtherSignatures + NAnswerSignatures + NOfferSignatures)
```

### Selected-period forward-secure statement signature

```text
RESULT Proved forall input: statement_input_t; event(PeriodAccepted(input)) ==> event(PeriodSigned(input)) up to probability AdvSelectedXMSS(time_2, 1) + AdvFSGen(time_1, 2)
```

This game reveals the next evolving state, then permits zero or one signing
query under the selected leaf and multiple verification queries. Its ideal
verification key stands for binding through the concrete WOTS+, authentication
path, shared Merkle root and public randomizer; those concrete reductions and
the state backend are outside this result.

The checker's last line was:

```text
CryptoVerif 2.13 proved all models and selected PQ configurations with pq.ocvl; 159 negative controls failed.
```

## Manifest

The checked source set is pinned by `SHA256SUMS`, which lists both checkers,
every game, every assumption interface and every pinned fork result. It lists
neither README.md nor this file, which holds the manifest's digest. The
SHA-256 of that 46-entry manifest is:

```text
c167707c131988dcddc4cb7c579ab54bcc657a9167f4c119105d1074b8e8b8f9
```

The checker verified this manifest at the start of the recorded run.

The manifest digest above is host-independent: another system checking the
same source bytes gets the same manifest and digest. Raw logs are not assigned a
published digest, because CryptoVerif's output can include environment- or
version-specific details; the proved queries and bounds above are the
contract.

## Reproducing

Run with CryptoVerif 2.13, m4 and Python 3.8 or newer:

```sh
CRYPTOVERIF=/path/to/cryptoverif formal/cryptoverif/check.sh
```

The checker reads `default.ocvl` and `pq.ocvl` from the directory of the
CryptoVerif executable; elsewhere, set `CRYPTOVERIF_DEFAULT_LIB` and
`CRYPTOVERIF_PQ_LIB` to their absolute paths.
