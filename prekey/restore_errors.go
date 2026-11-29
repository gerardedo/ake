// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"edo.dev/ake"
)

// restoreCauseError reports restored state refused for a cause that has an
// error of its own: ErrEpochFuture for a timestamp too far ahead of the
// clock, ErrEpochRollback for a current epoch older than the timestamp
// floor. It matches both ErrRestoreState and that cause, and its text
// carries the package prefix once.
type restoreCauseError struct {
	cause error
	text  string
}

func (e restoreCauseError) Error() string { return e.text }

func (e restoreCauseError) Unwrap() []error { return []error{ErrRestoreState, e.cause} }

// restoreFutureError reports a restored timestamp too far ahead of the
// clock. Its text begins with that of ErrEpochFuture and does not call the
// state inconsistent: the clock may be the one at fault.
func restoreFutureError(detail string) error {
	return restoreCauseError{ErrEpochFuture, ErrEpochFuture.Error() + ": restored " + detail}
}

// restoreRollbackError reports a restored current epoch older than the
// timestamp floor.
func restoreRollbackError(detail string) error {
	return restoreCauseError{ErrEpochRollback, ErrRestoreState.Error() + ": " + strings.TrimPrefix(ErrEpochRollback.Error(), "ake/prekey: ") + ": " + detail}
}

// restoreForeignKeyError reports a restored signed prekey that another
// identity signed. It matches both ErrRestoreState and ake.ErrInvalidSignature
// while printing one package prefix and no detail of how the key was checked.
type restoreForeignKeyError struct{ epoch string }

func (e restoreForeignKeyError) Error() string {
	return ErrRestoreState.Error() + ": " + e.epoch + " signed prekey was signed by another identity"
}

func (restoreForeignKeyError) Unwrap() []error {
	return []error{ErrRestoreState, ake.ErrInvalidSignature}
}

// restoredKeyError classifies the error err of ake.NewBundle for identity
// and a signed prekey spk of a RestoreState. A key that another identity
// signed is inconsistent restored state. Anything else, such as a zeroed
// identity or key, is not a property of the restored state and keeps its
// own error with the epoch as context. NewManager refuses an initial that
// another identity signed before it calls ake.NewBundle.
//
// ake.NewBundle reports another identity's signed prekey with ake.ErrUsage,
// as it reports the caller's other mistakes, so that cause is established
// here by checking the signature of spk under identity, and not read from
// the error.
func restoredKeyError(identity *ake.Identity, spk *ake.SignedPreKeyPair, epoch string, err error) error {
	if errors.Is(err, ake.ErrUsage) && signedByAnother(identity, spk) {
		return restoreForeignKeyError{epoch}
	}
	return fmt.Errorf("%w: restoring %s signed prekey", err, epoch)
}

// signedByAnother reports whether the signature of spk does not verify under
// the public key of identity. It verifies the bundle that identity and spk
// make, at the bundle's own time, so that only its signature can refuse it:
// the party, the identity key and the time are the bundle's own.
func signedByAnother(identity *ake.Identity, spk *ake.SignedPreKeyPair) bool {
	public, signature := spk.Public()
	params := spk.Params()
	bundle := ake.Bundle{
		PartyID:      params.PartyID,
		IdentityKey:  identity.Public(),
		SignedPreKey: public,
		Signature:    signature,
		Timestamp:    params.Timestamp,
	}
	_, err := bundle.Verify(ake.VerifyOptions{
		Context:          params.Context,
		ExpectedPartyID:  params.PartyID,
		ExpectedIdentity: identity.Public(),
		Now:              params.Timestamp,
		MaxAge:           time.Second,
	})
	return errors.Is(err, ake.ErrInvalidSignature)
}
