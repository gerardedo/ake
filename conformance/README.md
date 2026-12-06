# Conformance tests and benchmarks

This nested module tests the public `edo.dev/ake` API, compares ML-KEM-1024
and ML-DSA-87 with CIRCL, and runs benchmarks. The CIRCL dependency is
confined to this module.

The composite-signature test reads all seven root `testdata/kat.json` cases.
It reconstructs the signed statements from the stored wire objects and uses
RFC 10073 framing with ake’s private label for the unregistered ML-DSA-87
and Ed25519 combination. CIRCL derives each ML-DSA public key from its
test seed and reproduces the deterministic signature at each bundle,
one-time prekey, initial message and envelope. The test also checks the
Ed25519 components and requires CIRCL to refuse an altered ML-DSA signature,
an empty ML-DSA context and a signature checked against the raw statement.
A second test does the same for the two in-band rekey cases of
`record/testdata/kat.json`: it rebuilds each offer's and answer's signed
message, reproduces the ML-DSA-87 component under the in-band composite
label as its context, and requires CIRCL to refuse it under the handshake's
label, the other kind's label or an empty context.
The root module tests the fixed Ed25519 component vectors
(`testdata/kat-signatures.json`) and the record package's vectors
separately.

This is the project's own verification work, not an independent third-party
audit — see [SECURITY.md](../SECURITY.md) for audit status.

This is a separate module, so `go test ./...` from the repository root does not
run it. From `conformance/`, run the conformance tests with:

```sh
go test ./...
go test -race ./...
```

and the benchmarks with:

```sh
go test -run '^$' -bench=. -benchmem -count=10
```

The tests cover:

- signed-prekey transcript framing: a context/party-id boundary alias does not
  verify;
- a substituted one-time prekey (OTK) record failing signature verification,
  and `Initiate` refusing to proceed without an OTK;
- a forged initiator signature rejected before the OTK is consumed;
- rejection of a low-order identity key;
- concurrent `Seal` and `Open` on one session pair;
- CIRCL reproducing the NIST ACVP ML-KEM-1024 encapsulation vector, and the
  linked key-generation, encapsulation and decapsulation bridge recorded in
  the root module's `testdata/kat-kem-bridge.json`;
- the other direction: CIRCL decapsulating ciphertexts that `crypto/mlkem`
  encapsulated at random to a one-time prekey the library generated, to the
  secret each encapsulation gave, and the ciphertext of a handshake
  `Initiate` made, to the secret `crypto/mlkem` decapsulates it to, after
  which the responder opens the initiator's first record.

The repository-only `internal/reference` package demonstrates the surrounding
integration patterns without adding public module API.

The root module separately re-derives the initiator-to-responder key and
transcript-bound AAD against a live `Session.Seal` record. That test is in the
root package so it can inspect the private session secret without exposing raw
key material as public API.
