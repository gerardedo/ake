// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
)

var (
	// ErrInvalidKey reports a key or point of the wrong size or encoding.
	ErrInvalidKey = errors.New("ake: invalid key")
	// ErrSmallOrderKey reports a small-order Curve25519 point, rejected to
	// enforce contributory key-agreement behavior.
	ErrSmallOrderKey = errors.New("ake: small-order point rejected")
	// ErrInvalidSignature reports an invalid signed-prekey or one-time-prekey
	// signature. Accept deliberately reports an invalid initiator signature as
	// ErrAuthentication so it cannot be used as an OTK-state oracle.
	ErrInvalidSignature = errors.New("ake: invalid signature")
	// ErrSessionClosed reports use of a Session after Zero, or of a
	// PendingSession that has been zeroed, promoted by Open, or consumed by
	// ExportUnconfirmed.
	ErrSessionClosed = errors.New("ake: session closed")
	// ErrZeroed reports use of an Identity or key pair after Zero.
	ErrZeroed = errors.New("ake: key material zeroed")
	// ErrUsage reports an API-misuse condition (inconsistent arguments).
	ErrUsage = errors.New("ake: invalid usage")
	// ErrWire reports malformed or oversized wire-format input.
	ErrWire = errors.New("ake: malformed wire data")
	// ErrInvalidMessage reports a structurally invalid or unacceptable peer
	// message after decoding. Unlike ErrUsage, it is caused by untrusted
	// protocol input rather than by inconsistent caller arguments.
	ErrInvalidMessage = errors.New("ake: invalid peer message")
	// ErrKeyMismatch reports authenticated key material or identity information
	// that does not match the caller's expected peer, public record, or restored
	// private key.
	ErrKeyMismatch = errors.New("ake: key or authenticated identity mismatch")
	// ErrStaleBundle reports a bundle older than VerifyOptions.MaxAge or below
	// VerifyOptions.MinTimestamp. Fetch a newer bundle; do not lower a durable
	// rollback floor merely to accept it.
	ErrStaleBundle = errors.New("ake: stale bundle")
	// ErrAuthentication reports cryptographic authentication failure. Accept
	// also returns it for a definitely unavailable OTK during its pre-signature
	// lookup. The value and display text do not distinguish OTK state. The
	// early rejection builds a same-shaped transcript around a placeholder
	// record and runs the same verifier over the sender's own key and
	// signature, so the two paths take the same steps, but they are not
	// constant-time: the store behaves differently for a live record, and the
	// verifier's time depends on the bytes it verifies, which differ between
	// the two paths (OneTimePreKeyStore).
	//
	// The record package's ErrAuthentication is a separate value for a failed
	// record; errors.Is does not match one against the other.
	ErrAuthentication = errors.New("ake: authentication failed")
	// ErrStore reports failure of the authoritative one-time-prekey store.
	// Its displayed text never includes the backend's error text. To support
	// request cancellation without exposing backend-specific sentinels,
	// errors.Is matches only context.Canceled or context.DeadlineExceeded from
	// an underlying cause. The text of that context error, and nothing else
	// of the cause, follows the error's own text, as in
	// "ake: one-time-prekey store operation failed: context canceled".
	ErrStore = errors.New("ake: one-time-prekey store operation failed")
	// ErrOneTimePreKeyUnavailable reports that an authenticated initial message
	// lost the atomic race to consume its one-time prekey, to another Accept
	// of the same message or to the retirement of the key's epoch. Before
	// initiator authentication, definite absence is deliberately reported
	// only as ErrAuthentication.
	ErrOneTimePreKeyUnavailable = errors.New("ake: authenticated one-time prekey is unavailable")
	// ErrOneTimePreKeySpent reports a second attempt to initiate with the same
	// verified one-time-prekey capability. Retransmit the original initial
	// message and first record, or fetch and verify a fresh one-time prekey.
	ErrOneTimePreKeySpent = errors.New("ake: verified one-time prekey already used for initiation")
	// ErrSessionExhausted reports that a Session has sealed as many messages
	// as its random-nonce budget safely allows. It is not an error condition
	// in the session's peer or input: re-handshake for a new Session, or use
	// Export to seed a caller-owned ratchet.
	ErrSessionExhausted = errors.New("ake: session seal budget exhausted")
	// ErrStatementUnavailable reports that the statement-signature service is
	// unavailable in the current process. It is returned while FIPS 140-only
	// enforcement is active because ake's software XMSS signer is not an
	// approved SP 800-208 service,
	// and by statement-key provisioning if crypto/rand.Reader was replaced
	// before ake initialized or a future Go toolchain changes the recognized
	// default-reader representation.
	ErrStatementUnavailable = errors.New("ake: statement signatures unavailable in the current process")
	// ErrStatementClosed reports use of a closed StatementSigner or of a
	// published, abandoned or zeroed StatementProvisioning.
	ErrStatementClosed = errors.New("ake: statement signer closed")
	// ErrStatementExhausted reports that no ordinary XMSS leaf remains, or that
	// the reserved final leaf has already authorized a successor. Rotate with
	// SignStatementSuccessor while the reserved leaf remains.
	ErrStatementExhausted = errors.New("ake: statement key exhausted")
	// ErrStatementConflict reports reuse of one StatementOperationID with a
	// different request or an incompatible existing private state.
	ErrStatementConflict = errors.New("ake: statement transaction conflict")
	// ErrStatementState reports damaged or otherwise inconsistent authoritative
	// statement private state or receipt. A well-formed old state is detected
	// only by the backend's monotonic fence, not by the state's checksum.
	ErrStatementState = errors.New("ake: invalid statement private state")
	// ErrStatementBusy reports a conflicting local lifecycle operation: a
	// retirement requested while signing is in flight, a second retirement, or
	// Close while retirement still needs a possible retry. New signing calls
	// are refused after retirement begins; retry Retire after the active call
	// returns.
	ErrStatementBusy = errors.New("ake: statement operation in progress")
)

type storeError struct{ contextErr error }

// Error returns ErrStore's text, followed by the text of the context error
// it wraps when it wraps one, so that a log line tells a store that timed
// out or was cancelled from one that failed on its own.
func (e storeError) Error() string {
	if e.contextErr == nil {
		return ErrStore.Error()
	}
	return ErrStore.Error() + ": " + e.contextErr.Error()
}

func (e storeError) Unwrap() []error {
	if e.contextErr == nil {
		return []error{ErrStore}
	}
	return []error{ErrStore, e.contextErr}
}

func newStoreError(cause error) error {
	switch {
	case errors.Is(cause, context.DeadlineExceeded):
		return storeError{contextErr: context.DeadlineExceeded}
	case errors.Is(cause, context.Canceled):
		return storeError{contextErr: context.Canceled}
	default:
		return storeError{}
	}
}
