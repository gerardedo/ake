// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

// VectorSession is the initiator's Session of one known-answer vector, for
// the tests outside this package that give it to a record.Link.
type VectorSession struct {
	Name    string
	Session *Session
	// Local and Peer are the initiator's and the responder's identity keys.
	Local, Peer PublicIdentity
	// ChannelTagExport is the vector's channel-tag export.
	ChannelTagExport []byte
}

// VectorSessions rebuilds the initiator's Session of every known-answer
// vector whose handshake can go to a Link, which leaves out the envelope's.
func VectorSessions(t *testing.T) []VectorSession {
	t.Helper()
	var out []VectorSession
	for _, c := range loadKATCases(t) {
		if strings.HasPrefix(c.Info, envelopeAppInfoPrefix) {
			continue
		}
		v := VectorSession{Name: c.Name, Session: katInitiator(t, c), ChannelTagExport: mustHex(t, c.ChannelTagExport)}
		copy(v.Local[:], mustHex(t, c.InitiatorIdentity))
		copy(v.Peer[:], mustHex(t, c.ResponderIdentity))
		out = append(out, v)
	}
	if len(out) == 0 {
		t.Fatal("no vector holds a handshake for a Link")
	}
	return out
}

func loadKATCases(t *testing.T) []katCase {
	t.Helper()
	var file katFile
	loadJSONFixture(t, filepath.Join("testdata", "kat.json"), &file)
	if len(file.Cases) == 0 {
		t.Fatal("no KAT cases")
	}
	return file.Cases
}

// katInitiator rebuilds the initiator's Session of one known-answer vector
// from the vector's fixed inputs, in the way TestKAT derives the vector. The
// Session is zeroed when the test ends.
func katInitiator(t *testing.T, c katCase) *Session {
	t.Helper()
	kemSeed, _, kemCT, kemSS := loadKATBridge(t)
	initID := testIdentityFromSeed(t, mustHex(t, c.InitiatorSeed))
	t.Cleanup(initID.Zero)
	recvID := testIdentityFromSeed(t, mustHex(t, c.ReceiverSeed))
	t.Cleanup(recvID.Zero)
	params := SignParams{Context: c.Context, PartyID: c.ResponderID, Timestamp: time.Unix(c.Timestamp, 0).UTC()}

	public := func(private []byte) (out [32]byte) {
		raw, err := dh(private, basepoint())
		if err != nil {
			t.Fatal(err)
		}
		copy(out[:], raw)
		return out
	}
	spkPub := public(mustHex(t, c.SPKPriv))
	spkInput, err := signedPreKeyInput(params, recvID.Public(), spkPub)
	if err != nil {
		t.Fatal(err)
	}
	spk := &SignedPreKeyPair{
		state: &signedPreKeyState{x25519Priv: privateScalar(mustHex(t, c.SPKPriv))}, x25519Pub: spkPub, params: params,
		signature: testSignDeterministic(t, recvID, spkInput), signer: recvID.Public(),
	}
	t.Cleanup(spk.Zero)
	bundle, err := NewBundle(recvID, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(VerifyOptions{Context: c.Context, ExpectedPartyID: c.ResponderID, ExpectedIdentity: recvID.Public(), Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	kem, err := kemPrivateFromSeed(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	mlkemPublic, err := kem.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	otkID, err := ParseOneTimePreKeyID(c.OTKID)
	if err != nil {
		t.Fatal(err)
	}
	record := OneTimePreKey{ID: otkID, X25519: public(mustHex(t, c.OTKPriv)), MLKEM: mlkemPublic, SignedPreKeyID: spk.ID()}
	otkInput, err := oneTimePreKeyInput(params, recvID.Public(), spkPub, &record)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature = testSignDeterministic(t, recvID, otkInput)
	otk, err := record.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}

	ephPriv := mustHex(t, c.EphPriv)
	ephPub := public(ephPriv)
	// The Envelope vector's handshake seals and signs the vector's record.
	var sealed *envelopeRecord
	if strings.HasPrefix(c.Info, envelopeAppInfoPrefix) {
		sealed = katEnvelopeRecord(t, mustHex(t, c.EnvelopeCallerAAD))
	}
	session, message, err := initiateExchange(initID, peer, otk, InitiateOptions{InitiatorID: c.InitiatorID, AppInfo: c.Info},
		func() ([32]byte, []byte, error) { return ephPub, append([]byte(nil), ephPriv...), nil },
		func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
			return append([]byte(nil), kemSS...), kemCT, nil
		},
		sealed, dh,
		func(state *identityState, message []byte) ([]byte, error) { return signComposite(state, message, true) },
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Zero)
	// The handshake is the vector's, so the Session is.
	wire, err := message.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(wire); got != c.InitialMessageWire {
		t.Fatalf("%s: the rebuilt handshake is not the vector's", c.Name)
	}
	return session
}

// What the seam hands a Link is what the known-answer vectors pin: the three
// exports each under its own label, the Session's binding and its role.
func TestLinkSeamMaterialIsTheVectors(t *testing.T) {
	for _, c := range loadKATCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			if c.ChannelTagExport == c.LinkRefusalExport || c.ChannelTagExport == c.LinkRootExport || c.LinkRefusalExport == c.LinkRootExport {
				t.Fatal("two of the vector's three exports are equal")
			}
			session := katInitiator(t, c)
			tag, initiator, err := linkseam.Tag(session)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(tag[:]); got != c.ChannelTagExport || !initiator {
				t.Fatalf("Tag = %s, initiator=%v; want %s from the initiator", got, initiator, c.ChannelTagExport)
			}
			var m linkseam.Material
			if err := linkseam.Consume(session, &m); err != nil {
				t.Fatal(err)
			}
			defer m.Zero()
			for _, field := range []struct {
				name string
				got  []byte
				want string
			}{
				{"channel tag export", m.Tag[:], c.ChannelTagExport},
				{"refusal export", m.Refusal[:], c.LinkRefusalExport},
				{"root export", m.Root[:], c.LinkRootExport},
				{"binding", m.Binding[:], c.SessionBinding},
			} {
				if got := hex.EncodeToString(field.got[:]); got != field.want {
					t.Errorf("%s = %s, want %s", field.name, got, field.want)
				}
			}
			if !m.Initiator {
				t.Error("the initiator's Session gave the responder's role")
			}
		})
	}
}

var linkLabels = []string{
	linkseam.ChannelTagExport,
	linkseam.RefusalExport,
	linkseam.RootExport,
}

// The three labels a record.Link keys its channels from cannot be exported
// by an application, in any of the three ways, and a refusal consumes
// nothing.
func TestLinkExportLabelsAreReserved(t *testing.T) {
	session, _ := testSessions(t)
	_, pending := pendingReceiver(t)
	for _, label := range linkLabels {
		if !linkseam.Reserved(label) {
			t.Fatalf("%q is not reported as reserved", label)
		}
		if _, err := session.Export(label); !errors.Is(err, ErrUsage) {
			t.Fatalf("Export(%q) = %v, want ErrUsage", label, err)
		}
		if _, err := session.ConsumeExport(label); !errors.Is(err, ErrUsage) {
			t.Fatalf("ConsumeExport(%q) = %v, want ErrUsage", label, err)
		}
		if _, err := pending.ExportUnconfirmed(label); !errors.Is(err, ErrUsage) {
			t.Fatalf("ExportUnconfirmed(%q) = %v, want ErrUsage", label, err)
		}
	}
	if !linkseam.Reserved(linkseam.RekeyInputExport) {
		t.Fatalf("%q is not reported as reserved", linkseam.RekeyInputExport)
	}
	if linkseam.Reserved("ake-record-root-v1") || linkseam.Reserved("application-label") {
		t.Fatal("a label that is neither a Link's nor the rekey input is reported as reserved")
	}
	if _, err := session.Export("still-live"); err != nil {
		t.Fatalf("a refused label consumed the Session: %v", err)
	}
	if _, err := pending.ExportUnconfirmed("external-record-root-v1"); err != nil {
		t.Fatalf("a refused label consumed the pending session: %v", err)
	}
}

// The seam gives package record the same three values at both ends, with
// each end's role, and closes the Session it takes them from.
func TestLinkSeamTakesTheSameMaterialAtBothEnds(t *testing.T) {
	a, b := testSessions(t)
	bindingA, err := a.Binding()
	if err != nil {
		t.Fatal(err)
	}

	tagA, initiatorA, err := linkseam.Tag(a)
	if err != nil {
		t.Fatal(err)
	}
	tagB, initiatorB, err := linkseam.Tag(b)
	if err != nil {
		t.Fatal(err)
	}
	if tagA != tagB || !initiatorA || initiatorB {
		t.Fatalf("tags equal=%v, roles initiator=%v/%v", tagA == tagB, initiatorA, initiatorB)
	}
	if _, err := a.Export("still-live"); err != nil {
		t.Fatalf("reading the tag consumed the Session: %v", err)
	}

	var ma, mb linkseam.Material
	if err := linkseam.Consume(a, &ma); err != nil {
		t.Fatal(err)
	}
	if err := linkseam.Consume(b, &mb); err != nil {
		t.Fatal(err)
	}
	if ma.Tag != tagA || ma.Tag != mb.Tag || ma.Refusal != mb.Refusal || ma.Root != mb.Root {
		t.Fatal("the two ends took different material")
	}
	if ma.Binding != bindingA || ma.Binding != mb.Binding {
		t.Fatal("the material does not carry the Session binding")
	}
	if !ma.Initiator || mb.Initiator {
		t.Fatalf("roles initiator=%v/%v", ma.Initiator, mb.Initiator)
	}
	if ma.Root == ma.Refusal || ma.Root == ma.Tag || ma.Refusal == ma.Tag {
		t.Fatal("two of the three values are equal")
	}
	if _, err := a.Export("x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Session after Consume: %v, want ErrSessionClosed", err)
	}
	again := linkseam.Material{Tag: [32]byte{1}, Refusal: [32]byte{2}, Root: [32]byte{3}, Initiator: true}
	if err := linkseam.Consume(a, &again); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("second Consume = %v, want ErrSessionClosed", err)
	}
	if again != (linkseam.Material{}) {
		t.Fatal("a refused Consume left what its material held")
	}
	ma.Zero()
	if ma.Root != ([32]byte{}) || ma.Refusal != ([32]byte{}) {
		t.Fatal("Zero left a secret")
	}
}

// The record root the seam writes for record.NewChannel is the export
// ConsumeExport gives under that label, and taking it closes the Session; a
// refusal leaves the root clear.
func TestLinkSeamConsumesTheRecordRoot(t *testing.T) {
	a, b := testSessions(t)
	root := [32]byte{9}
	if err := linkseam.ConsumeRecordRoot(a, &root); err != nil {
		t.Fatal(err)
	}
	want, err := b.ConsumeExport(labels.RecordRootExport)
	if err != nil {
		t.Fatal(err)
	}
	if root != want || root == ([32]byte{}) {
		t.Fatal("the seam's record root is not the export ConsumeExport gives")
	}
	if _, err := a.Export("x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Session after ConsumeRecordRoot: %v, want ErrSessionClosed", err)
	}
	for _, c := range []struct {
		name    string
		session any
		want    error
	}{
		{"a consumed Session", a, ErrSessionClosed},
		{"a nil Session", (*Session)(nil), ErrUsage},
		{"another type", "not a session", ErrUsage},
	} {
		root = [32]byte{9}
		if err := linkseam.ConsumeRecordRoot(c.session, &root); !errors.Is(err, c.want) {
			t.Fatalf("ConsumeRecordRoot of %s = %v, want %v", c.name, err, c.want)
		}
		if root != ([32]byte{}) {
			t.Fatalf("ConsumeRecordRoot of %s left the root it was given", c.name)
		}
	}
}

// The rekey input the seam writes for StageRekey and AddRekeyCandidate is
// the export under its reserved label, the same at both ends and unlike the
// record root, and taking it closes the Session; a refusal leaves the input
// clear and does not consume a PendingSession passed in a Session's place.
func TestLinkSeamConsumesTheRekeyInput(t *testing.T) {
	a, b := testSessions(t)
	want, err := exportLocked(a.state, linkseam.RekeyInputExport)
	if err != nil {
		t.Fatal(err)
	}
	input := [32]byte{9}
	if err := linkseam.ConsumeRekeyInput(a, &input); err != nil {
		t.Fatal(err)
	}
	if input != want || input == ([32]byte{}) {
		t.Fatal("the seam's rekey input is not the export under its label")
	}
	if _, err := a.Export("x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Session after ConsumeRekeyInput: %v, want ErrSessionClosed", err)
	}
	var peer [32]byte
	if err := linkseam.ConsumeRekeyInput(b, &peer); err != nil {
		t.Fatal(err)
	}
	if peer != input {
		t.Fatal("the two ends took different rekey inputs")
	}

	// The two ends of one handshake: one takes the record root, the other
	// the rekey input.
	c, d := testSessions(t)
	defer d.Zero()
	root, err := c.ConsumeExport(labels.RecordRootExport)
	if err != nil {
		t.Fatal(err)
	}
	var dInput [32]byte
	if err := linkseam.ConsumeRekeyInput(d, &dInput); err != nil {
		t.Fatal(err)
	}
	if dInput == root {
		t.Fatal("the rekey input of a handshake equals its record root")
	}

	_, pending := pendingReceiver(t)
	for _, c := range []struct {
		name    string
		session any
		want    error
	}{
		{"a consumed Session", a, ErrSessionClosed},
		{"a nil Session", (*Session)(nil), ErrUsage},
		{"a PendingSession", pending, ErrUsage},
		{"another type", "not a session", ErrUsage},
	} {
		input = [32]byte{9}
		if err := linkseam.ConsumeRekeyInput(c.session, &input); !errors.Is(err, c.want) {
			t.Fatalf("ConsumeRekeyInput of %s = %v, want %v", c.name, err, c.want)
		}
		if input != ([32]byte{}) {
			t.Fatalf("ConsumeRekeyInput of %s did not clear the input", c.name)
		}
	}
	if _, err := pending.ExportUnconfirmed("external-record-root-v1"); err != nil {
		t.Fatalf("a refused ConsumeRekeyInput consumed the pending session: %v", err)
	}
}

// The seam reports the two identity keys a handshake authenticated, each
// end's own first, for a Session and for a PendingSession, and consumes
// neither.
func TestLinkSeamReportsTheAuthenticatedIdentities(t *testing.T) {
	initiator, pending := pendingReceiver(t)
	localI, peerI, err := linkseam.Identities(initiator)
	if err != nil {
		t.Fatal(err)
	}
	localR, peerR, err := linkseam.Identities(pending)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(localI, peerI) || !bytes.Equal(localI, peerR) || !bytes.Equal(peerI, localR) {
		t.Fatal("the two ends do not report each other's identity keys")
	}
	if len(localI) == 0 || len(localR) == 0 {
		t.Fatal("an identity key is not set")
	}
	if _, err := initiator.Export("still-live"); err != nil {
		t.Fatalf("reading the identities consumed the Session: %v", err)
	}
	if _, err := pending.ExportUnconfirmed("external-record-root-v1"); err != nil {
		t.Fatalf("reading the identities consumed the pending session: %v", err)
	}
	if _, _, err := linkseam.Identities(pending); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("a spent pending session: %v, want ErrSessionClosed", err)
	}
	if _, _, err := linkseam.Identities((*PendingSession)(nil)); !errors.Is(err, ErrUsage) {
		t.Fatalf("a nil pending session: %v, want ErrUsage", err)
	}
	if _, _, err := linkseam.Identities(nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil: %v, want ErrUsage", err)
	}
}

// Taking a Link's material is one step under the Session's lock, like
// ConsumeExport: of the callers that try at once exactly one gets it, and a
// goroutine that still seals with the Session, exports from it or reads its
// tag sees it either whole or closed. Under the race detector this test fails
// if Consume reads or closes the Session without that lock.
func TestLinkSeamConsumeDuringOtherUse(t *testing.T) {
	for range 20 {
		session, _ := testSessions(t)
		start := make(chan struct{})
		var workers sync.WaitGroup
		var taken atomic.Int32
		problems := make(chan error, 8)
		closedOrNil := func(err error) {
			if err != nil && !errors.Is(err, ErrSessionClosed) {
				problems <- err
			}
		}
		for worker := range 8 {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				switch worker % 4 {
				case 0:
					var m linkseam.Material
					err := linkseam.Consume(session, &m)
					if err == nil {
						taken.Add(1)
						m.Zero()
					}
					closedOrNil(err)
				case 1:
					_, _, err := linkseam.Tag(session)
					closedOrNil(err)
				case 2:
					_, err := session.Export("application-export-v1")
					closedOrNil(err)
				case 3:
					_, _, err := session.Seal([]byte("record"), nil)
					closedOrNil(err)
				}
			}()
		}
		close(start)
		workers.Wait()
		close(problems)
		for err := range problems {
			t.Fatalf("use of the Session while its material was taken: %v", err)
		}
		if got := taken.Load(); got != 1 {
			t.Fatalf("%d of 2 concurrent Consume calls took the material, want 1", got)
		}
		if _, err := session.Export("application-export-v1"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("the Session after Consume: %v, want ErrSessionClosed", err)
		}
	}
}

func TestLinkSeamRefusesWhatIsNotALiveSession(t *testing.T) {
	if _, _, err := linkseam.Tag(nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("Tag(nil) = %v, want ErrUsage", err)
	}
	var m linkseam.Material
	if err := linkseam.Consume("not a session", &m); !errors.Is(err, ErrUsage) {
		t.Fatalf("Consume of another type = %v, want ErrUsage", err)
	}
	if err := linkseam.Consume((*Session)(nil), &m); !errors.Is(err, ErrUsage) {
		t.Fatalf("Consume of a nil Session = %v, want ErrUsage", err)
	}
	if _, _, err := linkseam.Tag(&Session{}); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Tag of an unconstructed Session = %v, want ErrSessionClosed", err)
	}
}

// Package ake sets the five seams that carry the hybrid primitives of an
// in-band rekey to package record when it is initialized.
func TestLinkseamHybridInstalled(t *testing.T) {
	for name, set := range map[string]bool{
		"X25519Generate":    linkseam.X25519Generate != nil,
		"X25519":            linkseam.X25519 != nil,
		"X25519CheckPublic": linkseam.X25519CheckPublic != nil,
		"KEMGenerate":       linkseam.KEMGenerate != nil,
		"KEMEncapsulate":    linkseam.KEMEncapsulate != nil,
	} {
		if !set {
			t.Errorf("linkseam.%s is not set", name)
		}
	}
}
