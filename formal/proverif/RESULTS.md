# ProVerif results

For how these symbolic results relate to the computational argument, the
mechanized games, conformance work and executable tests, see
[ANALYSIS.md](../../ANALYSIS.md).

## Recorded run

The suite uses a single ideal hash constructor for Envelope associated data,
ciphertext and ordinary protocol hashes. ProVerif 2.05 matched all 408 outcomes
on the current source set, 204 in typed mode and 204 in default untyped mode.

Current source manifest SHA-256:

```text
03461c5a49ca582b0c0dbf5b925df6504196798c1cd7644c77bbb5f4f84c2c0a
```

Current replay plan SHA-256:

```text
9c1149767c8917cab17486a159d12c5203d27a2888286f5585d90e8c0b245cbb
```

Current shared model library SHA-256:

```text
6c512278f4f1e0a8062788e8b9fcaed7c6d7fda8827ea484ecb1986cc88ad779
```

The twenty-nine models contain 108 security queries and 96 reachability guards.
Of the security queries, 85 hold and twenty-three deliberately find attacks at
documented trust boundaries. Seventy-one of the holds are structural, bounded
or named specializations, leaving fourteen independent positive security
results. [README.md](README.md) lists the seventy-one and says what
"independent" means there.

The recorded replay used the ProVerif 2.05 executable with SHA-256
`1f9b071deedfc45404fc0f4f05866df968eda11ce71a939914f8bc5943c5a484`.
The recorded inputs and shared library matched the pinned bytes for every
result. The Envelope-origin experiment discloses one sender signing seed chosen
by the attacker before any signing. Its first two queries cover both choices.
Each choice has its own signing-and-consumption reachability guard. The typed
and untyped runs each proved origin and injective origin and reconstructed both
single-component disclosure traces. Each `match` records a completed replay of
every query in that mode against the current model and library.

The 72 outcomes of `inband.pv` come from a separate replay, which applied the
plan, input, executable and result checks of `replay.py` to the runs of that
model. The plan rows of the other models are byte for byte those of the replay
that produced their outcomes, with the same inputs, arguments, shared library
and replay driver; that replay was not repeated for them. The run used a
prebuilt executable and checked three things: its SHA-256, which is the value
above; the SHA-256 of its source archive, which is the archive digest given
under "Executables, inputs and checkers"; and the banner the executable prints
for `-help`, which names ProVerif 2.05. These checks do not show what the
executable was compiled from.

| Model | Current expectation | Current untyped | Current typed |
|---|---|---|---|
| `auth.pv` | `true false true true true true true true false false false false` | match | match |
| `dualrole.pv` | `true true false false` | match | match |
| `envelope.pv` | `true true false false` | match | match |
| `envelopecross.pv` | `true true false false` | match | match |
| `envelopesecret.pv` | `true false` | match | match |
| `fs.pv` | `true false` | match | match |
| `fs_x25519.pv` | `true false` | match | match |
| `hndl.pv` | `true` | match | match |
| `hndl_kemleak.pv` | `false` | match | match |
| `inband.pv` | `true true true true true true true true true true true true true false false false false false false false false false false false false false false false false false false false false false false false` | match | match |
| `insider.pv` | `true true false false false` | match | match |
| `linkabandon.pv` | `true true false false` | match | match |
| `linkadopt.pv` | `true true true true false false false false` | match | match |
| `linkadoptinj.pv` | `true false` | match | match |
| `linkadoptnested.pv` | `true true false false false` | match | match |
| `linkconfirm.pv` | `true true false false false` | match | match |
| `linkcontrol.pv` | `false false false false false` | match | match |
| `linkcross.pv` | `true true false false false false false false false` | match | match |
| `linkrollback.pv` | `true true true false false false false false false` | match | match |
| `linksecret.pv` | `true true true false false` | match | match |
| `record.pv` | `true true true true true true true false false false false false false false false true` | match | match |
| `rekeyconfirm.pv` | `true true true true true true false false false false false false false false` | match | match |
| `rekeyprocedure.pv` | `true true true true true true true true true true false false false false false false false false false false false false false` | match | match |
| `rollback.pv` | `false true` | match | match |
| `secrecy.pv` | `true true false` | match | match |
| `statement.pv` | `true true false false false` | match | match |
| `statementrollback.pv` | `false true false false` | match | match |
| `statementsuccessor.pv` | `true true false false` | match | match |
| `unconfirmed.pv` | `true true false false false false false false` | match | match |

Each current plan row records the model, mode, query number, input kind, search setting, expected result, input SHA-256, full argument list following the executable name, shared library SHA-256, replay driver SHA-256, ProVerif version, source archive SHA-256 and accepted executable SHA-256 values. The driver checks the executable digest before starting ProVerif. The three approved builds are identified below. The manifest lists every model, the shared library, the shell checker and `replay.py` itself.

## Expected attacks and model notes

The expected attacks are:

- authentication after disclosure of the responder's complete identity
  secret;
- recovery of a recorded first message after the release event enables disclosure of both one-time private contributions in addition to the long-term material. Its paired secrecy query requires the release to precede plaintext knowledge;
- failure of the harvest-now-decrypt-later claim after ML-KEM compromise too;
- recovery of a next-epoch record after both the carried record rekey secret
  and the fresh handshake root are disclosed;
- a forged rekey confirmation after both of those rekey inputs are disclosed;
- in the rekey procedure, a responder commitment released by a delayed
  confirmation of an earlier attempt and then activated by the initiator,
  once the responder no longer compares attempt numbers;
- in the rekey procedure, an initiator activating an attempt the responder
  never committed to after both rekey inputs are disclosed;
- in the in-band rekey, a holder of a Channel's active state reading the epoch
  whose keys it holds, and a frame of its own making reaching the responder's
  signature check;
- an in-band offer of that holder's making accepted by the responder, and the
  next epoch read, once the holder also has the use of the initiator's in-band
  signer;
- the epoch of a disclosed in-band rekey candidate read, from the whole
  candidate and from its epoch root alone, and the epoch after it read once the
  whole candidate and the secrets of the further exchange are disclosed;
- a second opening after rollback restores pre-consumption OTK state;
- two statement transactions using one XMSS position after rollback restores
  the same authoritative statement state;
- disclosure of a Link's channel data if the Link root label were not
  reserved and an application exported under it;
- an initiator of a Link adopting on an application record although no
  responder adopted, when the peer's session secret is held by the attacker;
- a responder of a Link adopting without an echo from the initiator, under
  the same disclosure;
- two plaintexts sealed under one message key and position by two lives of
  a Link's responder that drew the same salt for one handshake (each record
  still draws its own IV);
- those two lives adopting the same channel, each on its own echo. Both
  attacks follow from the salt alone, as do the first two queries of that
  model, which hold with distinct salts: two lives that draw one salt
  derive one channel root, and two lives that draw distinct salts share no
  root or key;
- two endpoints of a Link each adopting, as responder, the other's channel
  once an attempt deadline can pass, the two adoptions not both confirmed;
- the same crossing with no deadline involved, once the lower-key endpoint
  no longer decides between the two channels.

The rollback model orders the trace causally: the original receiver opens the
message, a private restore channel enables the restored receiver, and the
restored receiver opens the replay. Its second query proves non-injective
agreement still holds, distinguishing replay from impersonation; it is the
agreement of `auth.pv` query 4 for the receiver role the model mirrors, and
is counted among the named specializations.

In `envelope.pv` the sender discloses its X25519 identity scalar, ephemeral scalar, encapsulation coins and record nonce. With the public payload, AAD and commitment fields the attacker can generate the honest ciphertext or choose any other `c1`. The sender signs that exact selected content before recording its origin event. The sender and receiver events agree on the entire handshake commitment, including the SPK and OTK identifiers, as well as the nonce, AAD and ciphertext. The abstraction includes every concrete honest ciphertext trace and adds chosen-ciphertext signing. The secrecy and crossing models use the concrete symbolic AEAD.

The second query of `envelope.pv` is the injective form of its first. That
one envelope does not have two one-time prekeys consumed follows from the
first query already, since an envelope names its one-time prekey; what the
injective form adds holds by the shape of the model, whose recipient
models only the successful take of each one-time prekey. Concurrent signature checks in the implementation can all verify before this take.

## Executables, inputs and checkers

One ProVerif 2.05 executable has SHA-256 digest:

```text
dc8fd9e7b8e4ecc6697555520196d8658a42c96f434442905d80b1db80cfe344
```

A second, independently built ProVerif 2.05 executable has SHA-256 `b095af8ce67d43fa97d81961874b55613d5d8fc87ccec3179964cb8fad2c44a4`. The build used for the recorded replay has SHA-256 `1f9b071deedfc45404fc0f4f05866df968eda11ce71a939914f8bc5943c5a484`. All three builds used the same ProVerif 2.05 source archive, SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`; the first two also ran the models and independent queries in parallel.

The full `auth.pv` input supplied queries 1–3 in untyped mode and 1–4 in
typed mode. The remaining authentication queries, plus all four queries of
`envelopecross.pv` and all eight of `unconfirmed.pv` in each mode, used
41 single-query inputs. These retain the selected query, complete process
and shared library. In both modes `auth.pv` query 5, `envelopecross.pv`
query 1 and `unconfirmed.pv` query 2 used `-set redundancyElim no`, which
retains redundant Horn clauses. Every other query, including every
reachability guard, used default search settings. Each reported outcome is
a proof or a reconstructed trace.

The replay plan is a tab-separated file with one LF-terminated row per
outcome and no header. Rows list the model filename in ASCII order, mode
(`u` then `t`), query number in numerical order starting at 1, input kind
(`full` or `single`), search setting (`default` or `redundancyElim=no`),
expected result and SHA-256 of the exact input passed to ProVerif.

`check.sh` refuses to run if a `*.pv` model in this directory is missing
from `MODEL-SHA256SUMS`, and pins the current `ake.pvl` digest given above
because seven models
hold their own copy of a role of the shared model: `rollback.pv` mirrors
the shared receiver logic to add its causal restore barrier, and the
responder that publishes its prekeys
(`ResponderRolledBack`); `unconfirmed.pv` mirrors both handshake roles,
and that responder, which also discloses its prekey secrets
(`ExportResponder`);
`insider.pv` mirrors the receiver logic and that responder
(`TrustedAcceptTail`, `SharedResponder`); `dualrole.pv` mirrors that
responder (`ResponderOnce`); and `envelope.pv`, `envelopesecret.pv` and
`envelopecross.pv` mirror both handshake roles as the two Envelope roles,
and each mirrors that responder as its own `EnvelopeRecipient`, outside
the description the three share.
A changed shared model must therefore trigger explicit review of every mirror.
It also compares the description of a Link's exchange that seven models
share. For the three Envelope roles it checks the one intended ciphertext-selection difference and compares the remaining logic.
After these static checks it runs every model whole with default settings and
compares each result with the model's expectation. That is not how these results
were produced, and it is not expected to finish for `auth.pv`,
`envelopecross.pv` or `unconfirmed.pv`; `replay.py` is the reproduction of
record. A run that names those three in `FORMAL_SKIP` leaves them out and
finishes: such a run matched the expectation of each of the other twenty-six
models in both modes.

To check or execute the replay plan with ProVerif 2.05, run from the
repository root.

```sh
python3 -I formal/proverif/replay.py --check-plan > plan.tsv
python3 -I formal/proverif/replay.py
```
