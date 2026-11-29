// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

var update = flag.Bool("update", false, "regenerate testdata/kat.json")

const katExportLabel = "ake-kat-export-v1"

// katComment is the _comment of testdata/kat.json: what a reader of the file
// needs to reproduce it that the field names do not say.
const katComment = "Known-answer vectors for ake-pq-v1: signed hybrid one-time prekeys, 4DH, explicit initiator signatures and canonical 128-bit lowercase-hex one-time prekey identifiers. " +
	"The ML-KEM contribution comes from the fixed testdata/kat-kem-bridge.json. The initiator_seed and receiver_seed are test inputs: SHA-256 of each of the ASCII labels ake-test-mldsa-v1, ake-test-ed25519-v1 and ake-test-x25519-v1 followed by the seed gives the three private components, with the X25519 scalar clamped. " +
	"Each public identity is ML-DSA-87 || Ed25519 || X25519. Each signature is deterministic ML-DSA-87 || Ed25519 over the corresponding ake-specific RFC 10073-style representative. CIRCL reproduces the ML-DSA keys and signatures. Python takes those components as fixed inputs and independently derives the Ed25519 signatures, X25519 values, representatives, transcripts, key schedule, records and wire encodings. " +
	"The field export is the session's export under the label \"" + katExportLabel + "\". " +
	"info is the application info (AppInfo) of the handshake, and session_secret is the session secret SK of section 7 of SPEC.md. " +
	"Every case's one-time ML-KEM key is the one the bridge's d||z derives, and its ML-KEM ciphertext and shared secret are the encapsulation of the bridge's m to that key. " +
	"purpose_aad and link_purpose_aad are the caller associated data each purpose record is sealed with, a bare label, not the associated data the AEAD takes, which frames the transcript hash and that label. " +
	"The purpose records and the envelope's record are sealed under fixed nonces so that their ciphertexts can be pinned; a real record has a random one. " +
	"link_purpose_plaintext is the purpose byte 02, the first 8 bytes of channel_tag_export and, in place of a Link's options digest, the 48 bytes d0 to ff; the record package pins the digest itself. " +
	"The case strict-4dh-multibyte-ids has a context, an application info and party identifiers with characters of two, three and four bytes in UTF-8: every length in what is signed, hashed and sent counts bytes. " +
	"The case " + katBefore1970Case + " has a timestamp before 1970, which is signed and sent as the two's complement of its negative number of seconds, and in place of the purpose records one first record sealed with no caller associated data: empty_aad_effective_aad is the 56 bytes of the transcript hash framed with an empty second field. " +
	"The last two cases are Envelopes: the application info carries the envelope prefix, the transcript hash is taken under the envelope's label over the handshake commitment alone, the initiator signature covers that commitment and the record, and there is no purpose record. " +
	"The case " + katEnvelopeEmptyAADCase + " is sealed with no caller associated data, so its envelope_aad is the envelope's label framed with an empty second field. " +
	"envelope_digest is SHA-384 of envelope_wire, the wire encoding of the Envelope."

// The two cases that hold an empty caller associated data, and with the
// first a timestamp before 1970.
const (
	katBefore1970Case       = "strict-4dh-before-1970"
	katEnvelopeEmptyAADCase = "envelope-empty-aad"
)

type katCase struct {
	Name          string `json:"name"`
	InitiatorSeed string `json:"initiator_seed"`
	ReceiverSeed  string `json:"receiver_seed"`
	SPKPriv       string `json:"spk_priv"`
	OTKPriv       string `json:"otk_priv"`
	EphPriv       string `json:"eph_priv"`
	Context       string `json:"context"`
	InitiatorID   string `json:"initiator_id"`
	ResponderID   string `json:"responder_id"`
	Timestamp     int64  `json:"timestamp"`
	OTKID         string `json:"otk_id"`
	Info          string `json:"info"`

	OTKMLKEMPublic          string `json:"otk_mlkem_public"`
	MLKEMCiphertext         string `json:"kem_ciphertext"`
	KEMSharedSecret         string `json:"kem_shared_secret"`
	DH1                     string `json:"dh1"`
	DH2                     string `json:"dh2"`
	DH3                     string `json:"dh3"`
	DH4                     string `json:"dh4"`
	IKM                     string `json:"ikm"`
	InitiatorIdentity       string `json:"initiator_identity"`
	ResponderIdentity       string `json:"responder_identity"`
	SPKPublic               string `json:"spk_public"`
	SPKSignature            string `json:"spk_signature"`
	SPKRepresentative       string `json:"spk_representative"`
	SPKID                   string `json:"spk_id"`
	OTKPublic               string `json:"otk_public"`
	OTKSignature            string `json:"otk_signature"`
	OTKRepresentative       string `json:"otk_representative"`
	OTKDigest               string `json:"otk_digest"`
	EphemeralPublic         string `json:"ephemeral_public"`
	InitiatorSignature      string `json:"initiator_signature"`
	InitiatorRepresentative string `json:"initiator_representative"`
	SessionSecret           string `json:"session_secret"`
	TranscriptHash          string `json:"transcript_hash"`
	SessionBinding          string `json:"session_binding"`
	DirI2R                  string `json:"dir_i2r"`
	DirR2I                  string `json:"dir_r2i"`
	Export                  string `json:"export"`
	RecordRootExport        string `json:"record_root_export"`
	RekeyInputExport        string `json:"rekey_input_export"`
	BundleWire              string `json:"bundle_wire"`
	OTKWire                 string `json:"otk_wire"`
	InitialMessageWire      string `json:"initial_message_wire"`

	// The three exports a record.Link takes from a Session.
	ChannelTagExport  string `json:"channel_tag_export"`
	LinkRefusalExport string `json:"link_refusal_export"`
	LinkRootExport    string `json:"link_root_export"`

	// First records of a handshake that the record package defines, sealed
	// by the initiator under the session's own key with a fixed nonce. An
	// envelope case has none: its only record is the envelope's.
	PurposeAAD            string `json:"purpose_aad"`
	PurposeNonce          string `json:"purpose_nonce"`
	PurposePlaintext      string `json:"purpose_plaintext"`
	PurposeCiphertext     string `json:"purpose_ciphertext"`
	LinkPurposeAAD        string `json:"link_purpose_aad"`
	LinkPurposeNonce      string `json:"link_purpose_nonce"`
	LinkPurposePlaintext  string `json:"link_purpose_plaintext"`
	LinkPurposeCiphertext string `json:"link_purpose_ciphertext"`

	// An Envelope, in a case whose Info carries the envelope prefix.
	// EnvelopeAppInfo is the caller's application info, which the wire
	// carries behind that prefix and Envelope.AppInfo returns without it.
	// EnvelopeCallerAAD is an input: the caller's associated data, which one
	// case leaves empty.
	EnvelopeAppInfo    string `json:"envelope_app_info"`
	EnvelopeCallerAAD  string `json:"envelope_caller_aad"`
	EnvelopeAAD        string `json:"envelope_aad"`
	EnvelopeNonce      string `json:"envelope_nonce"`
	EnvelopePlaintext  string `json:"envelope_plaintext"`
	EnvelopeCiphertext string `json:"envelope_ciphertext"`
	EnvelopeWire       string `json:"envelope_wire"`
	EnvelopeDigest     string `json:"envelope_digest"`

	// A first record sealed with no caller associated data, in the case
	// whose input sets EmptyAADPlaintext. It stands where the other
	// handshakes have their purpose records. EmptyAADEffectiveAAD is what
	// the record is authenticated with: AAD(TH, "").
	EmptyAADNonce        string `json:"empty_aad_nonce"`
	EmptyAADPlaintext    string `json:"empty_aad_plaintext"`
	EmptyAADEffectiveAAD string `json:"empty_aad_effective_aad"`
	EmptyAADCiphertext   string `json:"empty_aad_ciphertext"`
}

// katInputFields returns the fields of c that katInputs sets: what a case is
// derived from.
func katInputFields(c katCase) katCase {
	return katCase{
		Name: c.Name, InitiatorSeed: c.InitiatorSeed, ReceiverSeed: c.ReceiverSeed,
		SPKPriv: c.SPKPriv, OTKPriv: c.OTKPriv, EphPriv: c.EphPriv,
		Context: c.Context, InitiatorID: c.InitiatorID, ResponderID: c.ResponderID,
		Timestamp: c.Timestamp, OTKID: c.OTKID, Info: c.Info,
		EnvelopeCallerAAD: c.EnvelopeCallerAAD, EmptyAADPlaintext: c.EmptyAADPlaintext,
	}
}

// The labels and fixed inputs of the first-record vectors. The two purpose
// labels belong to the record package, which this package cannot import; a
// test there checks that its constants and its record layout are these.
const (
	katPurposeLabel     = "ake-record-handshake-purpose-v1"
	katLinkPurposeLabel = "ake-record-link-purpose-v1"
	katEnvelopeCaller   = "ake-kat-envelope-aad"
	katEnvelopeText     = "ake-kat-envelope-plaintext"
	katEmptyAADText     = "ake-kat-empty-aad-plaintext"
)

// katNonce returns the fixed nonce of one first-record vector. A real record
// has a random nonce; these exist so that a fixed ciphertext can be opened.
func katNonce(b byte) []byte { return bytes.Repeat([]byte{b}, 12) }

// katLinkOptions stands in for a Link's options digest in the Link purpose
// record. The record package pins the digest itself.
func katLinkOptions() []byte {
	out := make([]byte, 48)
	for i := range out {
		out[i] = 0xd0 + byte(i)
	}
	return out
}

// katSeal seals plaintext as s would, under a nonce the vector fixes.
func katSeal(t *testing.T, s *Session, nonce, plaintext, aad []byte) []byte {
	t.Helper()
	effective, err := s.effectiveAAD(aad)
	if err != nil {
		t.Fatal(err)
	}
	return fixedNonceAEAD(t, s.state.keys.send).Seal(nil, nonce, plaintext, effective)
}

// fixedNonceAEAD returns the AES-256-GCM of a Session's directional key as
// cipher.NewGCM gives it, which takes its nonce from the caller. A Session
// seals with the AEAD of cipher.NewGCMWithRandomNonce, whose nonce Go's
// cryptographic module draws; the vectors seal under nonces they fix, and this
// is the only way to do so. It is test code: no call of the package's API
// reaches it, and FIPS 140-only mode refuses it.
func fixedNonceAEAD(t *testing.T, key []byte) cipher.AEAD {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func katExport(t *testing.T, s *Session, label string) string {
	t.Helper()
	out, err := exportLocked(s.state, label)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(out[:])
}

type katFile struct {
	Comment string    `json:"_comment"`
	Cases   []katCase `json:"cases"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkKATCommentHolds holds one case of testdata/kat.json to what its
// _comment says of it. info is the AppInfo of the case's initial message,
// and session_secret is SK, HKDF-SHA384 of ikm under the info of section 7
// of SPEC.md. The ML-KEM key, ciphertext and shared secret are the
// bridge's. The purpose records open under the associated data that frames
// the transcript hash and the bare label purpose_aad and link_purpose_aad
// hold, and not under that label alone.
func checkKATCommentHolds(t *testing.T, c katCase, bridgeKey, bridgeCiphertext, bridgeSecret []byte) {
	t.Helper()
	msg, err := UnmarshalInitialMessage(mustHex(t, c.InitialMessageWire))
	if err != nil {
		t.Fatalf("the case %s: initial_message_wire: %v", c.Name, err)
	}
	if msg.AppInfo != c.Info {
		t.Errorf("the case %s has info %q, and its initial message carries the AppInfo %q", c.Name, c.Info, msg.AppInfo)
	}
	th := mustHex(t, c.TranscriptHash)
	info := buildAAD([]byte("ake-kdf-v1"), []byte(Suite), []byte(c.Context), []byte(c.Info), th)
	sk, err := hkdf.Key(sha512.New384, mustHex(t, c.IKM), make([]byte, 48), string(info), 48)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk) != c.SessionSecret {
		t.Errorf("the case %s: session_secret is not SK, HKDF-SHA384 of ikm under the info of section 7", c.Name)
	}
	if c.OTKMLKEMPublic != hex.EncodeToString(bridgeKey) || c.MLKEMCiphertext != hex.EncodeToString(bridgeCiphertext) || c.KEMSharedSecret != hex.EncodeToString(bridgeSecret) {
		t.Errorf("the case %s has another ML-KEM key, ciphertext or shared secret than the bridge's", c.Name)
	}
	if c.PurposeCiphertext == "" {
		return
	}
	block, err := aes.NewCipher(mustHex(t, c.DirI2R))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range []struct{ aad, label, nonce, ciphertext string }{
		{c.PurposeAAD, katPurposeLabel, c.PurposeNonce, c.PurposeCiphertext},
		{c.LinkPurposeAAD, katLinkPurposeLabel, c.LinkPurposeNonce, c.LinkPurposeCiphertext},
	} {
		label := mustHex(t, record.aad)
		if string(label) != record.label {
			t.Errorf("the case %s holds the purpose associated data %q, want the bare label %q", c.Name, label, record.label)
		}
		nonce, ciphertext := mustHex(t, record.nonce), mustHex(t, record.ciphertext)
		if _, err := gcm.Open(nil, nonce, ciphertext, buildAAD(th, label)); err != nil {
			t.Errorf("the case %s: the record of %q does not open under the transcript hash and that label", c.Name, label)
		}
		if _, err := gcm.Open(nil, nonce, ciphertext, label); err == nil {
			t.Errorf("the case %s: the record of %q opens under the bare label, which is then the AEAD's associated data", c.Name, label)
		}
	}
}

func basepoint() []byte {
	b := make([]byte, 32)
	b[0] = 9
	return b
}

func loadKATBridge(t *testing.T) (seed []byte, ek [MLKEMEncapsulationKeySize]byte, ct [MLKEMCiphertextSize]byte, ss []byte) {
	t.Helper()
	var v kemBridgeVector
	loadJSONFixture(t, filepath.Join("testdata", "kat-kem-bridge.json"), &v)
	seed = append(mustHex(t, v.D), mustHex(t, v.Z)...)
	copy(ek[:], mustHex(t, v.Ek))
	copy(ct[:], mustHex(t, v.Ct))
	ss = mustHex(t, v.Ss)
	return seed, ek, ct, ss
}

func katInputs() []katCase {
	seed := func(b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	return []katCase{
		{Name: "strict-4dh-basic", InitiatorSeed: seed(0x01), ReceiverSeed: seed(0x02), SPKPriv: seed(0x03), OTKPriv: seed(0x04), EphPriv: seed(0x05), Context: "ake-kat-v1", InitiatorID: "kat-initiator", ResponderID: "kat-receiver", Timestamp: 1_750_000_000, OTKID: "0123456789abcdef0123456789abcdef", Info: "ake-kat-info-v1"},
		{Name: "strict-4dh-distinct-domains", InitiatorSeed: seed(0x21), ReceiverSeed: seed(0x22), SPKPriv: seed(0x23), OTKPriv: seed(0x24), EphPriv: seed(0x25), Context: "another-app-ctx-v7", InitiatorID: "a", ResponderID: "b", Timestamp: 1, OTKID: "ffffffffffffffffffffffffffffffff", Info: "x"},
		{Name: "strict-4dh-long-ids", InitiatorSeed: seed(0x31), ReceiverSeed: seed(0x32), SPKPriv: seed(0x33), OTKPriv: seed(0x34), EphPriv: seed(0x35), Context: "ake-kat-v1", InitiatorID: "initiator-with-a-long-identifier-0123456789", ResponderID: "party-with-a-much-longer-identifier-string-0123456789", Timestamp: 4_102_444_800, OTKID: "abcdef0123456789abcdef0123456789", Info: "ake-kat-info-v1"},
		// Identifiers with characters of two, three and four bytes in UTF-8:
		// every length that frames the context, the application info or a
		// party identifier, in what is signed, hashed and sent, counts bytes,
		// and an implementation that counts characters derives none of this
		// case's values.
		{Name: "strict-4dh-multibyte-ids", InitiatorSeed: seed(0x51), ReceiverSeed: seed(0x52), SPKPriv: seed(0x53), OTKPriv: seed(0x54), EphPriv: seed(0x55), Context: "ake-kat-é€😀-v1", InitiatorID: "initiator-ü→🔑", ResponderID: "responder-ß✓🌍", Timestamp: 1_750_000_000, OTKID: "fedcba9876543210fedcba9876543210", Info: "ake-kat-info-ø∑🚀-v1"},
		// A timestamp before 1970 is a negative number of seconds, signed and
		// sent in two's complement, and the first record of this handshake
		// is sealed with no caller associated data.
		{Name: katBefore1970Case, InitiatorSeed: seed(0x61), ReceiverSeed: seed(0x62), SPKPriv: seed(0x63), OTKPriv: seed(0x64), EphPriv: seed(0x65), Context: "ake-kat-v1", InitiatorID: "kat-initiator", ResponderID: "kat-receiver", Timestamp: -1_000_000_000, OTKID: "89abcdef0123456789abcdef01234567", Info: "ake-kat-info-v1", EmptyAADPlaintext: hex.EncodeToString([]byte(katEmptyAADText))},
		// A handshake whose application info carries the envelope prefix is
		// an Envelope's: it has one record, opened by OpenEnvelope.
		{Name: "envelope", InitiatorSeed: seed(0x41), ReceiverSeed: seed(0x42), SPKPriv: seed(0x43), OTKPriv: seed(0x44), EphPriv: seed(0x45), Context: "ake-kat-v1", InitiatorID: "kat-sender", ResponderID: "kat-recipient", Timestamp: 1_750_000_000, OTKID: "00112233445566778899aabbccddeeff", Info: envelopeAppInfoPrefix + "ake-kat-envelope-info-v1", EnvelopeCallerAAD: hex.EncodeToString([]byte(katEnvelopeCaller))},
		// An Envelope sealed with no caller associated data.
		{Name: katEnvelopeEmptyAADCase, InitiatorSeed: seed(0x71), ReceiverSeed: seed(0x72), SPKPriv: seed(0x73), OTKPriv: seed(0x74), EphPriv: seed(0x75), Context: "ake-kat-v1", InitiatorID: "kat-sender", ResponderID: "kat-recipient", Timestamp: 1_750_000_000, OTKID: "ffeeddccbbaa99887766554433221100", Info: envelopeAppInfoPrefix + "ake-kat-envelope-info-v1"},
	}
}

func runKATCase(t *testing.T, c *katCase, kemSeed []byte, ek [MLKEMEncapsulationKeySize]byte, kemCT [MLKEMCiphertextSize]byte, kemSS []byte) {
	t.Helper()
	initID := testIdentityFromSeed(t, mustHex(t, c.InitiatorSeed))
	defer initID.Zero()
	recvID := testIdentityFromSeed(t, mustHex(t, c.ReceiverSeed))
	defer recvID.Zero()
	params := SignParams{Context: c.Context, PartyID: c.ResponderID, Timestamp: time.Unix(c.Timestamp, 0).UTC()}

	spkPriv := mustHex(t, c.SPKPriv)
	spkPubBytes, err := dh(spkPriv, basepoint())
	if err != nil {
		t.Fatal(err)
	}
	var spkPub [32]byte
	copy(spkPub[:], spkPubBytes)
	spkInput, err := signedPreKeyInput(params, recvID.Public(), spkPub)
	if err != nil {
		t.Fatal(err)
	}
	spkSignature := testSignDeterministic(t, recvID, spkInput)
	spk := &SignedPreKeyPair{
		state: &signedPreKeyState{x25519Priv: privateScalar(spkPriv)}, x25519Pub: spkPub, params: params, signature: spkSignature,
		signer: recvID.Public(),
	}
	defer spk.Zero()

	otkPriv := mustHex(t, c.OTKPriv)
	otkPubBytes, err := dh(otkPriv, basepoint())
	if err != nil {
		t.Fatal(err)
	}
	var otkPub [32]byte
	copy(otkPub[:], otkPubBytes)
	kem, err := kemPrivateFromSeed(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	mlkemPublic, err := kem.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	if mlkemPublic != ek {
		t.Fatal("ML-KEM bridge seed does not reproduce its public key")
	}
	otkID, err := ParseOneTimePreKeyID(c.OTKID)
	if err != nil {
		t.Fatal(err)
	}
	record := OneTimePreKey{ID: otkID, X25519: otkPub, MLKEM: mlkemPublic, SignedPreKeyID: spk.ID()}
	otkInput, err := oneTimePreKeyInput(params, recvID.Public(), spkPub, &record)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature = testSignDeterministic(t, recvID, otkInput)
	otk := &OneTimePreKeyPair{state: &oneTimePreKeyState{x25519Priv: privateScalar(otkPriv), kem: kem}, record: record}
	defer otk.Zero()

	bundle, err := NewBundle(recvID, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(VerifyOptions{Context: c.Context, ExpectedPartyID: c.ResponderID, ExpectedIdentity: recvID.Public(), Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	verifiedOTK, err := record.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}

	ephPriv := mustHex(t, c.EphPriv)
	ephPubBytes, err := dh(ephPriv, basepoint())
	if err != nil {
		t.Fatal(err)
	}
	var ephPub [32]byte
	copy(ephPub[:], ephPubBytes)
	// The handshake of an Envelope seals its one record before it is signed,
	// here under the nonce the vector fixes.
	callerInfo, isEnvelope := strings.CutPrefix(c.Info, envelopeAppInfoPrefix)
	envelopeCallerAAD := mustHex(t, c.EnvelopeCallerAAD)
	emptyAADPlaintext := mustHex(t, c.EmptyAADPlaintext)
	var sealed *envelopeRecord
	if isEnvelope {
		sealed = katEnvelopeRecord(t, envelopeCallerAAD)
	}
	// The four shared values are scrubbed by the handshake, so the vector
	// takes its copies as they are computed. The input keying material of
	// section 7 is the four of them in order and the ML-KEM shared secret.
	var shared [][]byte
	var initiatorRepresentative []byte
	sessA, msg, err := initiateExchange(initID, peer, verifiedOTK, InitiateOptions{InitiatorID: c.InitiatorID, AppInfo: c.Info},
		func() ([32]byte, []byte, error) { return ephPub, append([]byte(nil), ephPriv...), nil },
		func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
			return append([]byte(nil), kemSS...), kemCT, nil
		},
		sealed,
		func(scalar, point []byte) ([]byte, error) {
			out, err := dh(scalar, point)
			if err == nil {
				shared = append(shared, bytes.Clone(out))
			}
			return out, err
		},
		func(state *identityState, message []byte) ([]byte, error) {
			initiatorRepresentative = compositeRepresentative(message)
			return signComposite(state, message, true)
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer sessA.Zero()
	if len(shared) != 4 {
		t.Fatalf("the handshake computed %d shared values, want 4", len(shared))
	}
	var ikm []byte
	for _, value := range shared {
		ikm = append(ikm, value...)
	}
	ikm = append(ikm, kemSS...)
	store := newMemoryPreKeyStore(otk)
	exportKey, err := sessA.Export(katExportLabel)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := sessA.Binding()
	if err != nil {
		t.Fatal(err)
	}
	var first katCase
	if isEnvelope {
		first = runKATEnvelope(t, msg, sealed, callerInfo, envelopeCallerAAD, func(env *Envelope, aad []byte) ([]byte, error) {
			return OpenEnvelope(context.Background(), recvID, spk, store, env, AcceptOptions{
				ExpectedInitiatorID: c.InitiatorID,
				ExpectedIdentity:    initID.Public(),
				ExpectedAppInfo:     callerInfo,
			}, aad)
		})
	} else {
		pending, err := Accept(context.Background(), recvID, spk, store, msg, AcceptOptions{
			ExpectedInitiatorID: c.InitiatorID,
			ExpectedIdentity:    initID.Public(),
			ExpectedAppInfo:     c.Info,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sessA.state.keys.secret, pending.state.s.state.keys.secret) || !bytes.Equal(sessA.state.transcript(), pending.state.s.state.transcript()) {
			t.Fatal("initiator and receiver derivations disagree")
		}
		peerBinding, err := pending.state.s.Binding()
		if err != nil {
			t.Fatal(err)
		}
		if binding != peerBinding {
			t.Fatal("initiator and receiver session bindings disagree")
		}
		if len(emptyAADPlaintext) > 0 {
			first = runKATEmptyAAD(t, sessA, pending, emptyAADPlaintext)
		} else {
			first = runKATPurposes(t, sessA, pending)
		}
	}
	channelTagExport := katExport(t, sessA, linkseam.ChannelTagExport)
	linkRefusalExport := katExport(t, sessA, linkseam.RefusalExport)
	linkRootExport := katExport(t, sessA, linkseam.RootExport)
	rekeyInputExport := katExport(t, sessA, linkseam.RekeyInputExport)
	sessionSecret := append([]byte(nil), sessA.state.keys.secret...)
	defer clear(sessionSecret)
	transcriptHash := append([]byte(nil), sessA.state.transcript()...)
	dirI2R := append([]byte(nil), sessA.state.keys.send...)
	dirR2I := append([]byte(nil), sessA.state.keys.recv...)
	defer clear(transcriptHash)
	defer clear(dirI2R)
	defer clear(dirR2I)
	recordRoot, err := sessA.ConsumeExport(labels.RecordRootExport)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recordRoot[:])
	bundleWire, _ := bundle.Marshal()
	otkWire, _ := record.Marshal()
	messageWire, _ := msg.Marshal()
	otkDigest := record.Digest()
	initPub := initID.Public()
	recvPub := recvID.Public()
	*c = katCase{
		Name: c.Name, InitiatorSeed: c.InitiatorSeed, ReceiverSeed: c.ReceiverSeed,
		SPKPriv: c.SPKPriv, OTKPriv: c.OTKPriv, EphPriv: c.EphPriv,
		Context: c.Context, InitiatorID: c.InitiatorID, ResponderID: c.ResponderID,
		Timestamp: c.Timestamp, OTKID: c.OTKID, Info: c.Info,
		OTKMLKEMPublic: hex.EncodeToString(mlkemPublic[:]), MLKEMCiphertext: hex.EncodeToString(kemCT[:]), KEMSharedSecret: hex.EncodeToString(kemSS),
		DH1: hex.EncodeToString(shared[0]), DH2: hex.EncodeToString(shared[1]),
		DH3: hex.EncodeToString(shared[2]), DH4: hex.EncodeToString(shared[3]),
		IKM:               hex.EncodeToString(ikm),
		InitiatorIdentity: hex.EncodeToString(initPub[:]), ResponderIdentity: hex.EncodeToString(recvPub[:]),
		SPKPublic: hex.EncodeToString(spkPub[:]), SPKSignature: hex.EncodeToString(spkSignature), SPKID: spk.ID().String(),
		OTKPublic: hex.EncodeToString(otkPub[:]), OTKSignature: hex.EncodeToString(record.Signature),
		SPKRepresentative:       hex.EncodeToString(compositeRepresentative(spkInput)),
		OTKRepresentative:       hex.EncodeToString(compositeRepresentative(otkInput)),
		InitiatorRepresentative: hex.EncodeToString(initiatorRepresentative),
		OTKDigest:               hex.EncodeToString(otkDigest[:]),
		EphemeralPublic:         hex.EncodeToString(ephPub[:]), InitiatorSignature: hex.EncodeToString(msg.InitiatorSignature),
		SessionSecret: hex.EncodeToString(sessionSecret), TranscriptHash: hex.EncodeToString(transcriptHash),
		SessionBinding: hex.EncodeToString(binding[:]),
		DirI2R:         hex.EncodeToString(dirI2R), DirR2I: hex.EncodeToString(dirR2I), Export: hex.EncodeToString(exportKey[:]),
		RecordRootExport: hex.EncodeToString(recordRoot[:]), RekeyInputExport: rekeyInputExport,
		BundleWire: hex.EncodeToString(bundleWire), OTKWire: hex.EncodeToString(otkWire), InitialMessageWire: hex.EncodeToString(messageWire),

		ChannelTagExport: channelTagExport, LinkRefusalExport: linkRefusalExport, LinkRootExport: linkRootExport,

		PurposeAAD: first.PurposeAAD, PurposeNonce: first.PurposeNonce,
		PurposePlaintext: first.PurposePlaintext, PurposeCiphertext: first.PurposeCiphertext,
		LinkPurposeAAD: first.LinkPurposeAAD, LinkPurposeNonce: first.LinkPurposeNonce,
		LinkPurposePlaintext: first.LinkPurposePlaintext, LinkPurposeCiphertext: first.LinkPurposeCiphertext,

		EnvelopeAppInfo: first.EnvelopeAppInfo, EnvelopeCallerAAD: first.EnvelopeCallerAAD,
		EnvelopeAAD: first.EnvelopeAAD, EnvelopeNonce: first.EnvelopeNonce,
		EnvelopePlaintext: first.EnvelopePlaintext, EnvelopeCiphertext: first.EnvelopeCiphertext,
		EnvelopeWire: first.EnvelopeWire, EnvelopeDigest: first.EnvelopeDigest,

		EmptyAADNonce: first.EmptyAADNonce, EmptyAADPlaintext: first.EmptyAADPlaintext,
		EmptyAADEffectiveAAD: first.EmptyAADEffectiveAAD, EmptyAADCiphertext: first.EmptyAADCiphertext,
	}
}

// runKATEmptyAAD seals one first record with no caller associated data under
// a fixed nonce and opens it through the pending session, which it confirms.
// The record is authenticated with AAD(TH, ""), 56 bytes, whether the caller
// passes nil or an empty slice, and with nothing else.
func runKATEmptyAAD(t *testing.T, initiator *Session, pending *PendingSession, plaintext []byte) katCase {
	t.Helper()
	nonce := katNonce(0x53)
	transcript := initiator.state.transcript()
	effective := binary.BigEndian.AppendUint32(nil, uint32(len(transcript)))
	effective = append(effective, transcript...)
	effective = binary.BigEndian.AppendUint32(effective, 0)
	if len(effective) != 56 {
		t.Fatalf("AAD(TH, \"\") is %d bytes, want 56", len(effective))
	}
	sealed := katSeal(t, initiator, nonce, plaintext, nil)
	if other := katSeal(t, initiator, nonce, plaintext, []byte{}); !bytes.Equal(other, sealed) {
		t.Fatal("an empty caller AAD and an absent one seal differently")
	}
	if want := fixedNonceAEAD(t, initiator.state.keys.send).Seal(nil, nonce, plaintext, effective); !bytes.Equal(sealed, want) {
		t.Fatalf("the record sealed with no caller AAD is not sealed under AAD(TH, \"\"):\n got %x\nwant %x", sealed, want)
	}
	// One zero byte is not the empty associated data.
	if _, _, err := pending.Open(nonce, sealed, []byte{0}); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("the record under a caller AAD of one byte: %v", err)
	}
	responder, opened, err := pending.Open(nonce, sealed, nil)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("the record with no caller AAD = %x, %v", opened, err)
	}
	responder.Zero()
	return katCase{
		EmptyAADNonce: hex.EncodeToString(nonce), EmptyAADPlaintext: hex.EncodeToString(plaintext),
		EmptyAADEffectiveAAD: hex.EncodeToString(effective), EmptyAADCiphertext: hex.EncodeToString(sealed),
	}
}

// runKATPurposes seals the two first records the record package defines,
// each under a fixed nonce, and opens them as the responder does: the first
// through the pending session, which it confirms, and the second through the
// Session that yields. It returns the fields of both.
func runKATPurposes(t *testing.T, initiator *Session, pending *PendingSession) katCase {
	t.Helper()
	tagExport := mustHex(t, katExport(t, initiator, linkseam.ChannelTagExport))
	purpose := []byte{0x01}
	linkPurpose := append([]byte{0x02}, tagExport[:8]...)
	linkPurpose = append(linkPurpose, katLinkOptions()...)
	purposeNonce, linkNonce := katNonce(0x50), katNonce(0x51)
	purposeCT := katSeal(t, initiator, purposeNonce, purpose, []byte(katPurposeLabel))
	linkCT := katSeal(t, initiator, linkNonce, linkPurpose, []byte(katLinkPurposeLabel))

	// Neither record opens under the other's label, and a changed byte
	// opens nowhere. A failed Open leaves the pending session usable.
	if _, _, err := pending.Open(purposeNonce, purposeCT, []byte(katLinkPurposeLabel)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("purpose record under the Link's label: %v", err)
	}
	damaged := append([]byte(nil), purposeCT...)
	damaged[0] ^= 1
	if _, _, err := pending.Open(purposeNonce, damaged, []byte(katPurposeLabel)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("damaged purpose record: %v", err)
	}
	responder, opened, err := pending.Open(purposeNonce, purposeCT, []byte(katPurposeLabel))
	if err != nil || !bytes.Equal(opened, purpose) {
		t.Fatalf("purpose record = %x, %v", opened, err)
	}
	defer responder.Zero()
	if _, err := responder.Open(linkNonce, linkCT, []byte(katPurposeLabel)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Link purpose record under the one-byte record's label: %v", err)
	}
	damaged = append([]byte(nil), linkCT...)
	damaged[len(damaged)-1] ^= 1
	if _, err := responder.Open(linkNonce, damaged, []byte(katLinkPurposeLabel)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("damaged Link purpose record: %v", err)
	}
	opened, err = responder.Open(linkNonce, linkCT, []byte(katLinkPurposeLabel))
	if err != nil || !bytes.Equal(opened, linkPurpose) {
		t.Fatalf("Link purpose record = %x, %v", opened, err)
	}
	return katCase{
		PurposeAAD: hex.EncodeToString([]byte(katPurposeLabel)), PurposeNonce: hex.EncodeToString(purposeNonce),
		PurposePlaintext: hex.EncodeToString(purpose), PurposeCiphertext: hex.EncodeToString(purposeCT),
		LinkPurposeAAD: hex.EncodeToString([]byte(katLinkPurposeLabel)), LinkPurposeNonce: hex.EncodeToString(linkNonce),
		LinkPurposePlaintext: hex.EncodeToString(linkPurpose), LinkPurposeCiphertext: hex.EncodeToString(linkCT),
	}
}

// katEnvelopeRecord returns the one record of an Envelope vector for its
// handshake to seal: the vector's plaintext and the caller's associated
// data, and a seal that uses the vector's nonce where SealEnvelope draws a
// random one.
func katEnvelopeRecord(t *testing.T, callerAAD []byte) *envelopeRecord {
	t.Helper()
	effective, err := envelopeAAD(callerAAD)
	if err != nil {
		t.Fatal(err)
	}
	return &envelopeRecord{
		plaintext: []byte(katEnvelopeText),
		aad:       effective,
		seal: func(s *Session, plaintext, aad []byte) ([]byte, []byte, error) {
			nonce := katNonce(0x52)
			return nonce, katSeal(t, s, nonce, plaintext, aad), nil
		},
	}
}

// runKATEnvelope takes the handshake of an Envelope and the record it sealed
// under a fixed nonce and signed, encodes the Envelope, and opens it through
// open, which calls OpenEnvelope. It returns the envelope fields.
func runKATEnvelope(t *testing.T, msg *InitialMessage, sealed *envelopeRecord, callerInfo string, callerAAD []byte, open func(*Envelope, []byte) ([]byte, error)) katCase {
	t.Helper()
	plaintext, nonce, effective := sealed.plaintext, sealed.nonce, sealed.aad
	if len(callerAAD) == 0 {
		// No caller associated data: the label framed with an empty field.
		want := binary.BigEndian.AppendUint32(nil, uint32(len(envelopeAADLabel)))
		want = append(want, envelopeAADLabel...)
		want = binary.BigEndian.AppendUint32(want, 0)
		if !bytes.Equal(effective, want) {
			t.Fatalf("the associated data of an envelope with no caller AAD is %x, want %x", effective, want)
		}
	}
	env := &Envelope{Message: msg, Nonce: nonce, Ciphertext: sealed.ciphertext}
	if got := env.AppInfo(); got != callerInfo {
		t.Fatalf("Envelope.AppInfo = %q, want %q", got, callerInfo)
	}
	wire, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if wire[0] != wireVersion || wire[1] != kindEnvelope {
		t.Fatalf("envelope starts %x", wire[:2])
	}
	digest, err := env.Digest()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	// What the wire carries is what opens. A changed kind does not decode,
	// and other associated data does not open and consumes nothing, so the
	// envelope opens afterwards.
	wrongKind := append([]byte(nil), wire...)
	wrongKind[1] = kindInitialMessage
	if _, err := UnmarshalEnvelope(wrongKind); !errors.Is(err, ErrWire) {
		t.Fatalf("envelope under another kind byte: %v", err)
	}
	if _, err := UnmarshalEnvelope(wire[:len(wire)-1]); !errors.Is(err, ErrWire) {
		t.Fatalf("truncated envelope: %v", err)
	}
	if _, err := open(decoded, []byte("other associated data")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("envelope under other associated data: %v", err)
	}
	opened, err := open(decoded, callerAAD)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("envelope = %q, %v", opened, err)
	}
	return katCase{
		EnvelopeAppInfo: callerInfo, EnvelopeCallerAAD: hex.EncodeToString(callerAAD),
		EnvelopeAAD: hex.EncodeToString(effective), EnvelopeNonce: hex.EncodeToString(nonce),
		EnvelopePlaintext: hex.EncodeToString(plaintext), EnvelopeCiphertext: hex.EncodeToString(env.Ciphertext),
		EnvelopeWire: hex.EncodeToString(wire), EnvelopeDigest: hex.EncodeToString(digest[:]),
	}
}

func TestKAT(t *testing.T) {
	path := filepath.Join("testdata", "kat.json")
	kemSeed, ek, kemCT, kemSS := loadKATBridge(t)
	if *update {
		cases := katInputs()
		for i := range cases {
			runKATCase(t, &cases[i], kemSeed, ek, kemCT, kemSS)
		}
		file := katFile{Comment: katComment, Cases: cases}
		out, err := json.MarshalIndent(file, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file katFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	// The file holds exactly the cases katInputs defines, in that order: a
	// case that went missing from it must not pass for want of being run.
	var names, wantNames []string
	for _, c := range file.Cases {
		names = append(names, c.Name)
	}
	for _, c := range katInputs() {
		wantNames = append(wantNames, c.Name)
	}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("KAT cases in %s:\n got %q\nwant %q", path, names, wantNames)
	}
	// The comment names what the field names leave out, and the stand-in it
	// describes is the one the vectors were made with.
	if file.Comment != katComment {
		t.Errorf("the _comment of %s is not the one the generator writes:\n got %q\nwant %q", path, file.Comment, katComment)
	}
	// Each case of the file is derived from the inputs katInputs gives it.
	for i, c := range katInputs() {
		if got := katInputFields(file.Cases[i]); got != c {
			t.Errorf("the inputs of the case %s in %s:\n got %+v\nwant %+v", c.Name, path, got, c)
		}
	}
	// The two clauses that only these cases hold: a timestamp before 1970
	// with a first record that has no caller associated data, and an
	// Envelope that has none.
	for _, c := range file.Cases {
		switch c.Name {
		case katBefore1970Case:
			bundleWire := mustHex(t, c.BundleWire)
			if c.Timestamp >= 0 || len(bundleWire) < 8 || bundleWire[len(bundleWire)-8]&0x80 == 0 {
				t.Errorf("the case %s has the timestamp %d and a bundle ending %x: want a time before 1970 with the top bit set on the wire", c.Name, c.Timestamp, bundleWire[max(0, len(bundleWire)-8):])
			}
			if len(c.EmptyAADEffectiveAAD) != 2*56 || c.EmptyAADCiphertext == "" || c.PurposeCiphertext != "" {
				t.Errorf("the case %s does not hold one first record under the 56 bytes AAD(TH, \"\")", c.Name)
			}
		case katEnvelopeEmptyAADCase:
			if c.EnvelopeCallerAAD != "" || c.EnvelopeCiphertext == "" {
				t.Errorf("the case %s is not an Envelope sealed with no caller AAD", c.Name)
			}
		}
	}
	// The comment says what info, session_secret, the ML-KEM values and the
	// purpose fields hold, in these words, and each case holds it.
	for _, said := range []string{
		katExportLabel, "d0 to ff", "SHA-384 of envelope_wire",
		"info is the application info (AppInfo) of the handshake, and session_secret is the session secret SK of section 7 of SPEC.md.",
		"Every case's one-time ML-KEM key is the one the bridge's d||z derives, and its ML-KEM ciphertext and shared secret are the encapsulation of the bridge's m to that key.",
		"purpose_aad and link_purpose_aad are the caller associated data each purpose record is sealed with, a bare label, not the associated data the AEAD takes, which frames the transcript hash and that label.",
	} {
		if !strings.Contains(katComment, said) {
			t.Errorf("the _comment of %s does not say %q", path, said)
		}
	}
	_, bridgeKey, bridgeCiphertext, bridgeSecret := loadKATBridge(t)
	for _, c := range file.Cases {
		checkKATCommentHolds(t, c, bridgeKey[:], bridgeCiphertext[:], bridgeSecret)
	}
	if options := katLinkOptions(); len(options) != 48 || options[0] != 0xd0 || options[47] != 0xff {
		t.Errorf("the stand-in options digest is %x, and the _comment says the 48 bytes d0 to ff", options)
	}
	// The multi-byte case holds what it is for: in each of its four text
	// inputs, characters of two, three and four bytes.
	for _, c := range katInputs() {
		if c.Name != "strict-4dh-multibyte-ids" {
			continue
		}
		for _, text := range []string{c.Context, c.InitiatorID, c.ResponderID, c.Info} {
			widths := map[int]bool{}
			for _, r := range text {
				widths[utf8.RuneLen(r)] = true
			}
			if !widths[2] || !widths[3] || !widths[4] {
				t.Errorf("the multi-byte case's %q lacks a character of two, three or four bytes", text)
			}
		}
	}
	for _, want := range file.Cases {
		t.Run(want.Name, func(t *testing.T) {
			got := want
			runKATCase(t, &got, kemSeed, ek, kemCT, kemSS)
			if got != want {
				t.Fatalf("KAT mismatch:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}
