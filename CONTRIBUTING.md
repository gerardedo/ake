# Contributing to ake

`ake` is a small, security-sensitive cryptography library currently maintained
by one person. Detailed reports and design feedback are usually more useful than
pull requests.

## Issues

Please report bugs, confusing behavior, interoperability problems and practical
integration experience. Include the intended outcome or use case, relevant
environment details, and a minimal reproduction when possible.

For a substantial change, open an issue before writing code. The protocol,
wire format and public API are deliberately narrow, and a well-implemented
change may still be outside the project's scope.

Do not report security issues publicly. Follow [SECURITY.md](SECURITY.md).

## Pull requests

Small fixes, tests and documentation improvements are welcome. Pull requests
are also useful for demonstrating a problem, but they are not required.

A proposed change may be edited or reimplemented by the maintainer rather than
merged directly. Credit will be preserved where appropriate; please do not take
this as a judgment of the contribution.

Changes should:

- be focused and explain the reason for the change;
- include tests for changed behavior;
- avoid new dependencies or public API without prior discussion;
- preserve strict input validation and fail-closed behavior;
- explain and independently regenerate any intentional vector or wire-format
  change.

Before submitting, run:

```sh
gofmt -w .
go vet ./...
go test -timeout 60m ./...
go test -race -short -timeout 60m ./...
(cd conformance && go test -timeout 60m ./...)
```

CI runs the complete test, conformance, FIPS, static-analysis and fuzz-smoke
gates on ubuntu-latest, with a short run for 32-bit x86 (GOARCH=386). The
32-bit gate is the short suite only: the full suites need a 64-bit host,
because at full size the record and internal/reference tests exhaust a 32-bit
address space. You do not need to reproduce every CI job locally.

## License

By submitting a contribution, you agree that it may be distributed under the
[Apache License 2.0](LICENSE), as described by Section 5 of that license. Only
submit work you have the right to contribute.

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
