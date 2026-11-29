# Security

`ake` is cryptographic software that has not had an independent security
audit. Its security properties, limits, and integration responsibilities are
documented in the [README](README.md) and [SPEC](SPEC.md).

Please email me privately at gerard@edo.dev to report a potential security
issue. If you are not sure whether something is a security issue, ask anyway.
You should expect a reply within a week.

To encrypt a report, use the PGP key with fingerprint
`5F59 DAFC 43CC D728 8FCE 5A38 528F 6BAC FABB 2CE1`, published at
[keys.openpgp.org](https://keys.openpgp.org/search?q=gerard%40edo.dev).
Plain email is fine if you prefer it.

Standard 90-day disclosure timelines are fine, as are embargoes of up to nine
months. I publish a security advisory and request a CVE for every issue I
consider a security issue, and fixes land on the latest release. Reports are
a contribution I appreciate, but I do not offer bug bounties.

## Verifying releases

Release tags and commits are signed with the same key. After importing it,
check a release with `git verify-tag` and the tag's name.

## On security scanners

I do not raise the Go version requirement or update dependencies just to
silence scanner reports of vulnerabilities that do not affect `ake`.
Standard-library fixes come from your toolchain, not from this module. Use
[govulncheck](https://go.dev/blog/vuln), which reports only vulnerabilities
your code can actually reach.
