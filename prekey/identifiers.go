// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"fmt"
	"unicode/utf8"

	"edo.dev/ake"
)

// signParamsFault returns what ake.Identity.NewSignedPreKey refuses in p,
// with ake.ErrUsage, in the words of its error, and "" for params it signs.
// PrepareRotation refuses such params with it before it looks at the
// Manager's state. The two stay in step: a fault this misses is still
// refused by NewSignedPreKey, after the checks of the Manager's state.
func signParamsFault(p ake.SignParams) string {
	if fault := identifierFault("SignParams", p.Context, p.PartyID); fault != "" {
		return fault
	}
	if p.Timestamp.IsZero() {
		return "SignParams.Timestamp must not be zero"
	}
	// A timestamp is signed as its whole second, and the first second of the
	// year 1 is the second of the zero time, which is never signed.
	seconds := p.Timestamp.Unix()
	if seconds == firstSecondOfYear1 {
		return "SignParams.Timestamp falls within the first second of the year 1, which is not signed"
	}
	if seconds < firstSecondOfYear1 || seconds > lastSecondOfYear9999 {
		return "SignParams.Timestamp falls outside the years 1 to 9999 UTC"
	}
	return ""
}

// identifierFault returns what ake.Identity.NewSignedPreKey refuses in a
// context and a party identifier: an empty one, one longer than
// ake.MaxContextLen or ake.MaxPartyIDLen bytes, or one that is not valid
// UTF-8. It names the fields as those of holder, the type that carries the
// pair: with "SignParams" its words are those of NewSignedPreKey's error.
// It returns "" for a pair it signs.
func identifierFault(holder, signingContext, partyID string) string {
	switch {
	case signingContext == "":
		return holder + ".Context must not be empty"
	case len(signingContext) > ake.MaxContextLen:
		return fmt.Sprintf("context is %d bytes, max %d", len(signingContext), ake.MaxContextLen)
	case !utf8.ValidString(signingContext):
		return holder + ".Context must be valid UTF-8"
	case partyID == "":
		return holder + ".PartyID must not be empty"
	case len(partyID) > ake.MaxPartyIDLen:
		return fmt.Sprintf("party id is %d bytes, max %d", len(partyID), ake.MaxPartyIDLen)
	case !utf8.ValidString(partyID):
		return holder + ".PartyID must be valid UTF-8"
	}
	return ""
}

// storedIdentifiersError refuses the Context and PartyID of a RestoreState
// that no signed prekey can carry, one given without the other included:
// with them every later PrepareRotation would fail. It returns nil for a
// state that gives neither and for one that gives both as NewSignedPreKey
// takes them.
func storedIdentifiersError(state RestoreState) error {
	if state.Context == "" && state.PartyID == "" {
		return nil
	}
	if fault := identifierFault("RestoreState", state.Context, state.PartyID); fault != "" {
		return fmt.Errorf("%w: stored context and party: %s", ErrRestoreState, fault)
	}
	return nil
}

// identifiersDiffer reports whether params were signed for another context
// or party than the ones kept, signingContext and partyID. Nothing is kept
// when signingContext is empty, and then no params differ.
func identifiersDiffer(signingContext, partyID string, params ake.SignParams) bool {
	return signingContext != "" && (params.Context != signingContext || params.PartyID != partyID)
}
