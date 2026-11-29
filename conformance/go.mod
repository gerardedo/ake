module edo.dev/ake/conformance

go 1.27.0

toolchain go1.27.4

require edo.dev/ake v0.0.0

require golang.org/x/sys v0.46.0 // indirect

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/cloudflare/circl v1.6.4
)

replace edo.dev/ake => ..
