// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"strings"
	"testing"

	"edo.dev/ake/record"
)

func testRekeyChannels(t *testing.T) (*Party, *Party, *record.Channel, *record.Channel) {
	t.Helper()
	dir := NewDirectory()
	initiator, err := NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = initiator.Close() })
	responder, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = responder.Close() })
	if err := initiator.Trust("bob", responder.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := responder.Trust("alice", initiator.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := responder.Publish(4); err != nil {
		t.Fatal(err)
	}
	initiatorRecords, responderRecords, _, err := EstablishRecordChannels(initiator, responder, "failure-path")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiatorRecords.Zero)
	t.Cleanup(responderRecords.Zero)
	return initiator, responder, initiatorRecords, responderRecords
}

func requireClosedRecordChannels(t *testing.T, channels ...*record.Channel) {
	t.Helper()
	for i, channel := range channels {
		if _, err := channel.Epoch(); !errors.Is(err, record.ErrClosed) {
			t.Errorf("channel %d Epoch after failed rekey = %v, want ErrClosed", i, err)
		}
	}
}

func TestRekeyRecordChannelsZerosBothAfterActivationFailure(t *testing.T) {
	initiator, responder, initiatorRecords, responderRecords := testRekeyChannels(t)
	wantErr := errors.New("injected post-activation failure")
	hookCalled := false
	_, err := rekeyRecordChannels(
		initiator,
		responder,
		initiatorRecords,
		responderRecords,
		"failure-path",
		rekeyRecordChannelsHooks{afterActivation: func() error {
			hookCalled = true
			for i, channel := range []*record.Channel{initiatorRecords, responderRecords} {
				epoch, epochErr := channel.Epoch()
				if epochErr != nil || epoch != 1 {
					t.Errorf("channel %d active epoch at hook = %d, %v; want 1", i, epoch, epochErr)
				}
			}
			return wantErr
		}},
	)
	if !hookCalled {
		t.Fatal("post-activation hook was not called")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("RekeyRecordChannels = %v, want injected error", err)
	}
	requireClosedRecordChannels(t, initiatorRecords, responderRecords)
}

func TestRekeyRecordChannelsAbortsInitiatorWhenResponderCannotStage(t *testing.T) {
	initiator, responder, initiatorRecords, responderRecords := testRekeyChannels(t)
	wantErr := errors.New("injected responder stage failure")
	_, err := rekeyRecordChannels(
		initiator,
		responder,
		initiatorRecords,
		responderRecords,
		"failure-path",
		rekeyRecordChannelsHooks{stageResponder: func(record.RekeyConfirmation, func() error) error {
			return wantErr
		}},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("RekeyRecordChannels = %v, want injected error", err)
	}
	// The initiator withdrew and stays on its current epoch, so the pair
	// remains usable and a later rekey succeeds.
	for i, channel := range []*record.Channel{initiatorRecords, responderRecords} {
		if epoch, err := channel.Epoch(); err != nil || epoch != 0 {
			t.Errorf("channel %d epoch after aborted rekey = %d, %v; want 0", i, epoch, err)
		}
	}
	if epoch, err := RekeyRecordChannels(initiator, responder, initiatorRecords, responderRecords, "failure-path"); err != nil || epoch != 1 {
		t.Fatalf("rekey after aborted attempt = %d, %v; want 1", epoch, err)
	}
}

func TestRekeyRecordChannelsZerosBothWhenAbortFails(t *testing.T) {
	initiator, responder, initiatorRecords, responderRecords := testRekeyChannels(t)
	wantErr := errors.New("injected responder stage failure")
	_, err := rekeyRecordChannels(
		initiator,
		responder,
		initiatorRecords,
		responderRecords,
		"failure-path",
		rekeyRecordChannelsHooks{stageResponder: func(confirmation record.RekeyConfirmation, stage func() error) error {
			if err := stage(); err != nil {
				t.Errorf("stage responder rekey: %v", err)
				return wantErr
			}
			reply, err := responderRecords.AcceptRekeyConfirmation(confirmation)
			if err != nil {
				t.Errorf("accept initiator confirmation: %v", err)
			}
			if err := initiatorRecords.VerifyRekeyConfirmation(reply); err != nil {
				t.Errorf("verify responder reply: %v", err)
			}
			// Activation makes the initiator's staged epoch impossible to abort.
			if _, err := initiatorRecords.ActivateRekey(); err != nil {
				t.Errorf("activate initiator rekey: %v", err)
			}
			return wantErr
		}},
	)
	if !errors.Is(err, wantErr) || !errors.Is(err, record.ErrRekeyState) {
		t.Fatalf("RekeyRecordChannels = %v, want injected error and ErrRekeyState", err)
	}
	requireClosedRecordChannels(t, initiatorRecords, responderRecords)
}

// A confirmation or a reply that does not match is dropped by its receiver.
// The initiator then withdraws the attempt and sends nothing. The responder
// is left with a candidate nothing names, or committed to the withdrawn
// attempt; in both cases the current epoch stays in use and the next rekey
// succeeds, its confirmation superseding the commitment.
func TestRekeyRecordChannelsWithdrawsOnConfirmationMismatch(t *testing.T) {
	cases := map[string]struct {
		rewrite            func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation)
		want               error
		responderCommitted bool
	}{
		"confirmation tag, responder uncommitted": {
			rewrite: func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation) {
				confirmation.Tag[0] ^= 1
				return confirmation, reply
			},
			want: record.ErrRekeyState,
		},
		"confirmation attempt number, responder uncommitted": {
			rewrite: func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation) {
				confirmation.Attempt++
				return confirmation, reply
			},
			want: record.ErrRekeyState,
		},
		"reply tag, responder committed": {
			rewrite: func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation) {
				reply.Tag[0] ^= 1
				return confirmation, reply
			},
			want:               record.ErrRekeyConfirmation,
			responderCommitted: true,
		},
		"reply attempt number, responder committed": {
			rewrite: func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation) {
				reply.Attempt++
				return confirmation, reply
			},
			want:               record.ErrRekeyConfirmation,
			responderCommitted: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			initiator, responder, initiatorRecords, responderRecords := testRekeyChannels(t)
			_, err := rekeyRecordChannels(
				initiator,
				responder,
				initiatorRecords,
				responderRecords,
				"failure-path",
				rekeyRecordChannelsHooks{rewriteConfirmations: tc.rewrite},
			)
			if err == nil || !strings.Contains(err.Error(), "rekey confirmations differ") || !errors.Is(err, tc.want) {
				t.Fatalf("RekeyRecordChannels = %v, want confirmation-mismatch error matching %v", err, tc.want)
			}
			for i, channel := range []*record.Channel{initiatorRecords, responderRecords} {
				if epoch, epochErr := channel.Epoch(); epochErr != nil || epoch != 0 {
					t.Errorf("channel %d epoch after mismatched rekey = %d, %v; want 0", i, epoch, epochErr)
				}
			}
			if abortErr := initiatorRecords.AbortRekey(); !errors.Is(abortErr, record.ErrRekeyState) || errors.Is(abortErr, record.ErrRekeyCommitted) {
				t.Errorf("initiator AbortRekey after mismatched rekey = %v; want nothing staged", abortErr)
			}
			if tc.responderCommitted {
				// The responder cannot withdraw; the retry below releases it.
				if abortErr := responderRecords.AbortRekey(); !errors.Is(abortErr, record.ErrRekeyCommitted) {
					t.Errorf("responder AbortRekey after a mismatched reply = %v; want ErrRekeyCommitted", abortErr)
				}
			}
			if epoch, retryErr := RekeyRecordChannels(initiator, responder, initiatorRecords, responderRecords, "failure-path"); retryErr != nil || epoch != 1 {
				t.Fatalf("rekey after mismatched attempt = %d, %v; want 1", epoch, retryErr)
			}
		})
	}
}
