# AGENTS.md

Guidance for AI coding agents working on this repository. Humans: see
CONTRIBUTING.md. This guide contains the complete verification procedure and
the non-negotiable implementation rules agents must follow.

## What this is
ake is a small, security-sensitive, signed hybrid 4DH authenticated key
exchange library. Correctness and misuse resistance matter more than velocity.
It is not a secure-messaging protocol. The record package adds an in-memory
symmetric ratchet and replay window, but there is no durable replay state,
per-message DH ratchet, or identity trust model — those belong to the caller.
Without an in-band signer nothing rekeys by itself. With one, a record `Driver`
or `Link` runs signed X25519 + ML-KEM-1024 rekeys on a schedule, and each that
completes heals a compromise of the channel's state against a party that holds
neither identity key and cannot use either signer; SPEC.md section 17 states the
exact limits. When unsure, stop and ask rather than guess.

## Where the analysis lives

- `SPEC.md` is the sole normative source of protocol claims and
  qualifications.
- `ANALYSIS.md` maps the computational argument, mechanized computational
  games, symbolic and temporal models, byte conformance and executable tests
  without adding claims.
- `formal/proverif/` contains the executable ProVerif models and their
  recorded results.
- `formal/cryptoverif/` contains the CryptoVerif games, their assumption
  interfaces, the checker, the manifest `SHA256SUMS` and the recorded
  results.
- `formal/temporal/` contains the bounded TLA+ models of Link convergence,
  statement state and in-band rekeying with Driver and local Link scheduling,
  their configurations, checker, manifest `SHA256SUMS` and recorded results.
- `formal/computational/` contains the handwritten conditional argument. Its
  TeX and bibliography files are canonical; `ake.pdf` is derived.

## Non-negotiables
- Do not move the vectors. The known-answer tests pin real cryptographic
  output. The vector files and their second sources are:
  - testdata/kat.json (kat_test.go), whose deterministic ML-DSA-87 keys
    and signatures are reproduced with CIRCL in conformance, and whose
    representatives, Ed25519, X25519, transcript, key schedule, records
    and encodings are re-derived by testdata/crosscheck/ake_crosscheck.py;
  - testdata/kat-kem-bridge.json (kat_test.go, kem_acvp_test.go,
    kem_bridge_encapsulation_test.go), reproduced independently with CIRCL
    in the conformance module;
  - testdata/nist-acvp-mlkem1024-keygen.json and
    testdata/nist-acvp-mlkem1024-encap.json (NIST ACVP data for this suite);
  - testdata/kat-signatures.json (signature_vectors_test.go), strict
    Ed25519 component vectors over fixed messages, named in SPEC.md. The
    Python cross-check verifies two of the three sets, the bundle and the
    initial message;
  - record/testdata/kat.json (record/kat_test.go and
    record/kat_framing_test.go), produced by record/testdata/generate.py;
  - record/testdata/inband-mldsa.json (inband_signer_test.go), the ML-DSA-87
    components of the record vectors' in-band identities and signatures,
    which record/testdata/generate.py takes as inputs and the test
    reproduces by deterministic signing;
  - prekey/testdata/replenishment-batch-id.json
    (prekey/batch_id_vector_test.go), the identifiers of replenishment
    batches, which have no second source: the test computes each from the
    vector's own fields as SPEC.md section 16 writes the construction.
  - testdata/statement-xmss-kat.json
    (statement_xmss_kat_test.go), produced from a separate Python
    implementation by testdata/generate_statement_xmss.py.
  Never regenerate them to make a test pass — a changed vector is a bug or an
  intentional, reviewed re-baseline, never a quiet fix. If you re-baseline,
  update the matching Python cross-check or generator too.
- Do not rewrite the stored forms. testdata/stored-*.json and
  testdata/stored-*.gob (stored_form_test.go), and the same under
  prekey/testdata (prekey/stored_form_test.go), are what deployments hold on
  disk. A file that a tagged release holds is never rewritten and never
  removed. A field added to a stored type gets a new pair of files beside the
  earlier ones, `<name>.2.json` and `<name>.2.gob`, then `.3`: run the test
  with `-update-stored`, which only creates files that do not exist. The test
  decodes the pairs for the current protocol. The hybrid v1 suite requires
  new trust pins, prekeys and stored forms. Its tests retain the earlier
  fixtures for inspection. A field belonging to an earlier suite must
  never be adapted into a missing hybrid key.
- Give every fixed-size byte value of a wire, restore or stored form, and
  every fixed-size public value the API returns, a text form, but the
  signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, which are
  byte slices: the nonces are Envelope.Nonce and the nonce Session.Seal,
  record.SealHandshakePurpose, record.SealLinkPurpose and
  record.Link.SealPurpose return (json_forms_test.go). In encoding/json and
  encoding/json/v2 every fixed-size key, digest, tag and identifier with a text
  form is one string of lower-case hexadecimal; the byte-slice exceptions,
  including IdentityPrivateKey, are base64. encoding/gob writes the bytes. A
  fixed-size byte array is therefore never a bare `[N]byte` there: it is a
  named type with String, MarshalText and UnmarshalText, as PublicIdentity,
  X25519PublicKey, the digest types and SessionBinding, a public value,
  have (text.go). SignedPreKeyPair.Private returns an X25519PrivateKey.
  OneTimePreKeyPair.Private returns an X25519PrivateKey and an MLKEMSeed.
  The secrets handed out for use at once, the exports, stay bare arrays,
  and guard_fields_test.go lists them (fixedSizeSecrets).
  That test parses the three packages and fails for a fixed-size byte
  array without MarshalText and UnmarshalText in a field of an exported
  struct, through pointers, slices, arrays, maps, a struct written in the
  field, a struct type of the package (an embedded one whose name is not
  exported included) and an instance of a generic type; for an array of a
  type parameter; and in a parameter or result of an exported function or
  method or of a method of an exported interface. It does not look into
  types of other packages, function types, or values reached through an
  interface. Print such a value with %v or %s; %x formats its text, so
  print its bytes as v[:]. An X25519PrivateKey prints as
  "X25519PrivateKey(…)" with every verb but %p and %w; only MarshalText
  writes its text. An ML-KEM seed in an exported struct is an MLKEMSeed,
  a byte slice with no text form that prints as "MLKEMSeed(…)" with every
  verb but %p (its address) and %w, so that fmt of a restore or stored
  form shows no private byte, except where a caller holds the form, a key
  or a seed in a field that is not exported, a private state there, or fmt reaches a
  pointer to a struct that holds a key or a seed, a form or the caller's
  own, with a verb that does not apply to a pointer
  (print_raw_shapes_test.go). fmt applies %p and %w
  without calling a method, and both print the bytes of a key, of an array
  that holds a seed and of a restore or stored form; go vet's printf check
  reports %w with any of them and %p with a form, and not %p with a key
  or such an array (print_exceptions_test.go). log/slog masks these
  values only when the value of an attribute is one of them or a pointer
  to one: X25519PrivateKey, MLKEMSeed and StatementPrivateState have a
  LogValue that returns the
  mask, and the five restore and stored forms one that returns a group of
  their fields with the masks, built without reading a private byte
  (slog_test.go in the root and in `prekey`, which also compare every
  field of each group with its value and count the copies of a scalar
  left on the heap). The documents tell a caller to log a pointer to
  these values: a value given to slog is copied into its attribute on
  the heap, where nobody can clear it, and fmt copies a form's scalar
  even through a pointer; a nil pointer makes slog write "LogValue
  panicked" and a stack. Any other shape, a slice, a map or a
  caller's struct, slog.TextHandler formats with fmt and slog.JSONHandler
  with encoding/json, which writes the keys and seeds in full.
  encoding/json/v2 names the key of a map value it refuses in its error,
  for an UnmarshalText refusal as well, and encoding/json built with
  GOEXPERIMENT=jsonv2, as Go 1.27 builds it, names it for a value the Go
  type cannot hold, so a private key is never a map key; the package
  documentation has the exact cases (json_map_key_test.go, which holds
  each of them in each build).
- Keep every type that holds a private key, or a key derived from one,
  printing as its name alone. Identity, SignedPreKeyPair,
  OneTimePreKeyPair, PendingSession, Session, StatementProvisioning,
  StatementSigner, record.Channel,
  record.Driver, record.Link, prekey.Manager, prekey.Rotation and
  prekey.Replenishment, and internal/reference's Cluster, Party and
  Delivery, statementBackend and statementEntry, have a Format on the pointer
  receiver that writes "Name(…)",
  or "<nil>", for every verb but %p and %w, which fmt applies without
  calling it, and reads no field, so that printing one
  never waits for its lock or races with a call that uses it
  (print_name_alone_test.go in each package, which also prints them while
  another goroutine uses them, and which the -short run under the race
  detector checks). A new type of that kind gets the same Format and a case in that
  test. reference.PartyState and reference.PrekeyRecords, and the records
  behind them (identityRecord, prekeyRecords and epochRecord), have it on
  the value receiver instead, so that a copy held by value prints its name
  too; they hold no lock, and the two exported types keep their keys two
  pointers away, behind identityHolder and prekeyRecordHolder. The records
  behind those holders keep their private material inline, so %w, or %p
  of a record held by value, prints it from inside the package.
  fmt calls no method of a value it reaches through a field that is
  not exported of a caller's struct: it prints the value's fields, and
  follows a pointer there once for a verb that does not apply to a
  pointer, such as %s, %q or %t. So each of these types keeps every secret it
  holds (keys, chains, scalars, seeds, the plaintext a Delivery holds and
  the Backend a Manager calls) behind a pointer in its
  own struct (channelKeys, partyKeys, clusterKeys, deliveryHeld,
  managerBackend, and the state pointer of each root type), which fmt
  prints as an address; a new secret field goes there too. In the root
  types, record.Channel, record.Link, record.Driver and prekey.Manager
  that pointer sits inside a state the type itself points to, so that a
  copy of the type, whose first pointer fmt follows, still shows only
  addresses. The same test prints each in such a field, by pointer, two
  levels down and as a copy. What still prints raw
  there are the keys, the seeds and the restore and stored forms:
  X25519PrivateKey, MLKEMSeed, StatementPrivateState, SignedPreKeyRestoreParams,
  OneTimePreKeyRestoreParams, prekey.PrivateEpoch,
  prekey.PrivateOneTimePreKey and prekey.PrivateReplenishment, held by
  value with every verb and by pointer with %s, %q, %t and every other
  verb that does not apply to a pointer, since the masks of X25519PrivateKey
  and MLKEMSeed are methods fmt does not call there; slog.TextHandler
  prints them the same way
  (TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported,
  TestFmtPrintsARestoreFormRawInAFieldThatIsNotExported and
  TestFmtPrintsAStoredFormRawInAFieldThatIsNotExported). What
  Identity.Private returns and the exports are bytes the caller must not
  log.
- Keep struct literals keyed. Every exported struct that has an exported
  field begins with a blank field, `_ struct{}`, so that a composite literal
  of it compiles in another package only with its fields named and a field
  can be added without breaking a caller. In the root package those structs
  are Bundle, OneTimePreKey, InitialMessage, Envelope, SignParams,
  VerifyOptions, InitiateOptions, AcceptOptions, SignedPreKeyRestoreParams
  OneTimePreKeyRestoreParams, StatementKeyParams, StatementKeyPin and
  StatementKeyCertificate (guard_fields_test.go); in `record`,
  ChannelOptions, RekeyConfirmation, DriverOptions, DriverOutput,
  LinkOptions, LinkOutput, LinkStatus and RecordPosition
  (record/guard_fields_test.go); in
  `prekey`, PrivateEpoch, PrivateOneTimePreKey, PrivateReplenishment,
  PublicEpoch and RestoreState (prekey/guard_fields_test.go). Each of the
  three tests finds the structs in its package's source and fails for one
  without the field, and guard_fields_test.go holds this list to them. Give
  a new such struct the blank field and add it here and to its package's
  documentation, never remove the field, and write keyed literals of these
  types inside the module too. Whether one of those structs can be compared
  is not part of that promise: the field that is added may be one that is
  not comparable. A caller does not compare such a struct with `==`, use it
  as a map key, or embed it in a type that is compared or used as a map key.
  The documentation of each package names the structs the compiler lets a
  caller compare as they are declared, and the same three tests hold those
  lists to the source. Only RekeyConfirmation and RecordPosition, and the
  identifiers SignedPreKeyID and OneTimePreKeyID, which have no exported
  field, are promised to stay comparable: promise comparability of no other
  struct, and do not hold back a field for the sake of a comparison.
- Fail closed. Invalid encodings, non-canonical or low-order keys, and
  inconsistent arguments are rejected before any secret-dependent computation.
  Keep it that way.
- Treat StatementBackend as authoritative security state. Its Stage/Activate
  publication, Transact replacement plus receipt, Discard and Retire are
  linearized and fenced across every process. Never expose an uncommitted
  receipt, restore a superseded state, activate an orphaned staged key, or let
  journals, replicas, snapshots or backups bypass its tombstones and monotonic
  fence. Every signing operation id is durable before its first call, and an
  exact retry returns the committed receipt. The reserved final XMSS leaf
  authorizes one exact successor certificate; persist that certificate,
  operation id and transition intent before using it.
- Keep FIPS 140-only mode working. Only X25519 calls run inside
  x25519Operation, the one place the module calls
  crypto/fips140.WithoutEnforcement, and every X25519 call of crypto/ecdh
  goes through it; no non-test file of another package of the module
  imports crypto/ecdh or crypto/fips140. No AES-GCM outside the tests takes
  a nonce from its caller: every one is made with
  cipher.NewGCMWithRandomNonce, whose nonce Go's cryptographic module
  draws. The test
  TestFIPSDocumentsStateWhatIsApprovedAndWhatRunsWithoutEnforcement holds
  these rules on the source of the root package and on the imports of
  prekey, record, internal/reference and internal/xmss, and the FIPS 140-only tests below
  fail for an AES-GCM of any package that takes its nonce from the caller,
  since that mode refuses one. Each package of the root module that has
  tests has one test that runs a copy of itself with GODEBUG=fips140=only
  and goes through the package's API there, and its name ends in
  FIPS140OnlyMode, which the -run pattern of those runs selects;
  TestTheWorkflowRunsEveryFIPS140OnlyTest fails for a package without one
  and for such a test with another name. Such a test fails unless its copy
  skips nothing, finds that each of its exercises (the functions of its
  test file that call done as their last statement before they return)
  reached that call as often as the test requires, and logs, as the last
  statement of the test function (deferred calls run after it), that
  fips140.Enforced() reported true and the copy ran to its end, and unless
  a second copy, run with GODEBUG=fips140=on, fails at that check. done
  records only that an exercise reached that call: an early return in a
  helper an exercise calls, or after done, is not seen. The test then logs
  one line that names its package, and the two CI steps that run these
  tests require exactly one such line for each package, so a test, its
  copy or an exercise of it that is skipped or returns early fails the
  step for its package. Do not widen what runs
  without enforcement. The package's FIPS 140-3 claims are made only in
  the paragraphs that TestFIPSDocumentsSayWhichClaimsRestOnApprovedAlgorithms
  holds word for word: the "FIPS 140-3" section of doc.go, the FIPS 140-3
  paragraph of README.md, and the paragraphs of SPEC.md sections 7, 9 and
  17 that the test names; any other document, and any code comment, refers
  to them and does not restate them, and a change to one of them changes
  the test with it, deliberately. Saying where a nonce, an IV or a secret
  is drawn is not such a claim: a code comment or another document may say
  it.
- Keep it small. The library has one external dependency
  (filippo.io/edwards25519). Do not add dependencies or widen the public API
  without an explicit request.
- The library and its docs are self-contained. Library code, comments and docs
  do not refer to any particular deployment.
- Security issues go through SECURITY.md (private reporting), never a public
  issue or PR.
- A change to a canonical input under `formal/computational/` rebuilds
  `ake.pdf` with the pinned Tectonic version and updates `SHA256SUMS` in the
  same commit. The note's theorem and assumption labels stay inside
  `formal/computational/` and the guide of `formal/cryptoverif/`; public API
  documentation uses ordinary protocol language.
- `ANALYSIS.md` records three digests: those of the note's PDF, of its
  manifest `formal/computational/SHA256SUMS` and of the CryptoVerif manifest
  `formal/cryptoverif/SHA256SUMS`. Each changes in the same commit as the
  file it pins.
- After a change to a game, an assumption interface or the checker under
  `formal/cryptoverif/`, run `check.sh` with CryptoVerif 2.13 and update
  `SHA256SUMS`, `RESULTS.md` and the manifest digest in `ANALYSIS.md` in the
  same commit. The games' own names
  stay inside that directory, as the note's labels do.
- Change a model module, a configuration or the checker under
  `formal/temporal/` only together with a run of every configuration through
  `check.sh` with TLA+ tools 1.7.3 and updated `SHA256SUMS` and `RESULTS.md`,
  all in the same commit. The models' own names stay inside that directory.
- The internal/reference/ package is illustrative, not production. Keep its stated
  limits accurate; do not present it as a deployable service.

## Verify before claiming done (Go 1.27.4+)
    go build ./... && go vet ./... && gofmt -l .   # gofmt must print nothing
    AKE_CROSSCHECK=1 go test -race -short -count=1 -timeout 60m ./...
    AKE_CROSSCHECK=1 go test -count=1 -timeout 60m ./...
    (cd conformance && go test -race -short -count=1 -timeout 60m ./... && go test -count=1 -timeout 60m ./...)
    go test -count=1 -timeout 20m -v -run 'FIPS140OnlyMode$' ./...
    GOFIPS140=v1.26.0 go test -count=1 -timeout 20m -v -run 'FIPS140OnlyMode$' ./...
    AKE_EXPECT_MLDSA_UNAVAILABLE=1 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 -v -run '^TestFrozenFIPSModuleRefusesHybridAuthentication$' .
    GOARCH=386 go test -short -count=1 -timeout 30m ./...

The first two test lines are the two test runs of CI in the root module, and
the third line is the same two in conformance. The fourth and fifth run the
FIPS 140-only tests alone, as two steps of CI do: in the default build, and
in one with GOFIPS140=v1.26.0, which selects an ML-DSA-capable frozen Go
Cryptographic Module. The sixth line proves that v1.0.0, which predates
ML-DSA, refuses generation, restoration and bundle verification in
FIPS 140-only mode. The race run uses -short:
under the race detector the randomized and simulated tests of package record
are several times slower, and without -short that package does not finish
within the default timeout of go test. Even with -short, record and
internal/reference take more than that on a hosted runner, so the race run
sets -timeout 60m. -short cuts their iteration counts
and the spans of virtual time they simulate, and some of them hold the
figures the documents state only at full size. -short skips seven tests,
which run only in the full run: two in the root package and three in
package prekey, which write dumps of the heap, and two in
internal/reference, which measure a Delivery over long traffic. A test
skips itself under -short only through the helper skipInShortMode of its
package, called as a statement of its own body, whose reason begins with
"skipped under -short: ". A test may also cut its work under -short, with
smaller sizes or a return once part of it is done: that is not a skip.
TestTestsUseShortModeAsDocumented holds the form of the helper and of its
calls, and TestDocumentsCountTheTestsThatShortSkips counts the callers of
the helper against the numbers above. The ci step "test (short
skips)" runs the short suite of the root module's packages with -v, on the
Go 1.27 line and linux/amd64, and fails unless it reports as many skips as
the helper's callers built there, each with the reason of the helper: a
test of those packages that skips there in another way, without that
reason, fails it. It does not see the conformance module, another Go line
or platform, or a skip whose reason copies the helper's. The full sizes
run once, without the race detector, with -timeout 60m: at
full size one package takes several minutes on a fast machine, and the
default limit of go test is ten for each package; on a hosted runner record
and internal/reference each take about thirty. AKE_CROSSCHECK=1 makes
both runs include TestPythonCrossCheck, which needs python3. The last line
runs the short suite for a 32-bit target, as CI does on its 64-bit runner:
go vet for that target type-checks only, and a length converted to an int
before it is bounded fails when the code runs there. The 32-bit gate is the
short suite only: the full suites need a 64-bit host, because at full size
the tests of record and internal/reference exhaust a 32-bit address space.

The figures internal/reference's documents state for a Delivery are ranges
over three sets of seeds, except the figures of reordering, which are over
the eight seeds of deliveryReorderingSeeds in set 0. A run that is not
short holds set 0 to them;
AKE_DELIVERY_SEED_SET=1 and =2 run the same tests on the other two sets,
which log what they measure and hold no figure. A change that moves a
figure is measured on all three, and the range written in the tables of
delivery_figures_test.go and in the documents.

Run staticcheck 2026.2 under the Go 1.27 line. CI takes the latest patch of
that line; GOTOOLCHAIN has to name one release, and 1.27.4 is of that line:
    GOTOOLCHAIN=go1.27.4 go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...
    (cd conformance && GOTOOLCHAIN=go1.27.4 go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...)

CI runs more than this; .github/workflows/ci.yml is the list. In both
modules it also runs go vet, go vet for a 32-bit target (it type-checks
every package and its tests, and an int constant above 2^31 fails there),
go mod verify, govulncheck (needs the network)
and one iteration of every benchmark, and in the root module it fuzzes each
target named in the workflow for twenty seconds and, on the Go 1.27 line,
runs the short suite under the retained encoding/json v1 implementation:
    (cd conformance && go vet ./...)
    GOOS=linux GOARCH=386 go vet ./... && (cd conformance && GOOS=linux GOARCH=386 go vet ./...)
    go mod verify && (cd conformance && go mod verify)
    go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...
    (cd conformance && go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...)
    go test -run '^$' -bench . -benchtime 1x ./...
    (cd conformance && go test -run '^$' -bench . -benchtime 1x ./...)
    go test ./record -run '^$' -fuzz '^FuzzDriverInbandFrames$' -fuzztime 20s -fuzzminimizetime 1x
    go test ./record -run '^$' -fuzz '^FuzzLinkHostilePeer$' -fuzztime 20s -fuzzminimizetime 1x
    GOEXPERIMENT=nojsonv2 go test -short -count=1 -timeout 30m ./...

Seven more of its gates run offline; run them too. Each package synopsis is
one complete sentence beginning with "Package" and the package's name:
    for pkg in . ./record ./prekey; do
      doc="$(go list -f '{{.Name}}|{{.Doc}}' "$pkg")"
      case "${doc#*|}" in
        "Package ${doc%%|*} "*.) ;;
        *) echo "$pkg: package synopsis is '${doc#*|}'"; exit 1 ;;
      esac
    done

formal/proverif/MODEL-SHA256SUMS lists every model, the shared library, the shell checker and the Python replay driver with their current hashes.
The recorded results also pin the replay plan for both modes. To reproduce
the proofs with ProVerif 2.05, run `python3 -I formal/proverif/replay.py`
from the repository root. The offline CI check is
    cd formal/proverif
    sha256sum -c MODEL-SHA256SUMS
    for f in ake.pvl *.pv check.sh replay.py; do
      grep -q "  $f\$" MODEL-SHA256SUMS || { echo "$f is not in MODEL-SHA256SUMS"; exit 1; }
    done
    grep -qx "$(sha256sum MODEL-SHA256SUMS | cut -d' ' -f1)" RESULTS.md
    plan=$(mktemp)
    python3 -I replay.py --check-plan > "$plan"
    grep -qx "$(sha256sum "$plan" | cut -d' ' -f1)" RESULTS.md

formal/cryptoverif/SHA256SUMS lists the checker, every game and every
assumption interface with its current hash, and formal/cryptoverif/RESULTS.md
names that manifest. CI cannot run CryptoVerif, which has to be built from
source; run the games by hand with CryptoVerif 2.13 when one of them, an
interface or the protocol changes. The manifest check:
    cd formal/cryptoverif
    sha256sum -c SHA256SUMS
    for f in check.sh check-fork.py *.ocv assumptions/*.ocvl pins/*.txt; do
      grep -q "  $f\$" SHA256SUMS || { echo "$f is not in SHA256SUMS"; exit 1; }
    done
    grep -qx "$(sha256sum SHA256SUMS | cut -d' ' -f1)" RESULTS.md

formal/temporal/SHA256SUMS lists the bounded TLA+ models, every configuration,
its scope README and its checker, and formal/temporal/RESULTS.md names that
manifest. CI does not run TLC. To reproduce the run, execute
`TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh` in formal/temporal with
TLA+ tools 1.7.3 when those files, the Link rules, the statement-state
contract or the modeled in-band exchange and scheduling rules change. The
offline CI check requires the manifest to list exactly those files:
    cd formal/temporal
    sha256sum -c SHA256SUMS
    expected="$(printf '%s\n' *.tla *.cfg README.md check.sh | sort -u)"
    listed="$(awk '{print $2}' SHA256SUMS | sed 's/^\*//' | sort)"
    test "$expected" = "$listed"
    grep -qx "$(sha256sum SHA256SUMS | cut -d' ' -f1)" RESULTS.md

The computational note pins every canonical build input and the rendered PDF:
    cd formal/computational
    sha256sum -c SHA256SUMS
    expected="$(printf '%s\n' Makefile references.bib *.tex ake.pdf | sort)"
    listed="$(awk '{print $2}' SHA256SUMS | sed 's/^\*//' | sort)"
    test "$expected" = "$listed"

ANALYSIS.md records the digests of the committed note, its manifest and the
CryptoVerif manifest. Each must be current, and it records no other digest,
from the repository root:
    current="$(sha256sum formal/computational/ake.pdf formal/computational/SHA256SUMS formal/cryptoverif/SHA256SUMS | cut -d' ' -f1)"
    for digest in $current; do
      grep -qF "$digest" ANALYSIS.md || { echo "ANALYSIS.md does not record $digest"; exit 1; }
    done
    for digest in $(grep -oiE '[0-9a-f]{64}' ANALYSIS.md); do
      printf '%s\n' "$current" | grep -qx "$digest" || { echo "ANALYSIS.md records the stale digest $digest"; exit 1; }
    done

The record vectors equal the output of their generator, from the repository
root:
    python3 -I record/testdata/generate.py | cmp - record/testdata/kat.json

One more gate rebuilds the computational note and requires the rebuilt
bytes to match SHA256SUMS. It needs Tectonic 0.17.0, which the Makefile
requires, and network access for Tectonic's bundle on first use:
    cd formal/computational && make clean && make && sha256sum -c SHA256SUMS
