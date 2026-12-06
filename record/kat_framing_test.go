// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// The vectors read here pin what a Driver and a Link put on the wire. The
// "driver" and "link" blocks of testdata/kat.json come from the Python
// script beside it, which derives every key and seals every record without
// this package; the purpose records come from the root package's vectors,
// which that package seals under a session of its own and a second
// implementation re-derives.

type framingKAT struct {
	InitialRoot string           `json:"initial_root"`
	Binding     string           `json:"binding"`
	Plaintext   string           `json:"plaintext"`
	Rekeys      []recordKATRekey `json:"rekeys"`
	Driver      struct {
		ChannelAAD        string `json:"channel_aad"`
		RecordAAD         string `json:"record_aad"`
		DataI2R           string `json:"data_i2r"`
		DataR2I           string `json:"data_r2i"`
		UnassignedTypeR2I string `json:"unassigned_type_r2i"`
		OpenerCount       uint64 `json:"opener_count"`
		OpenerI2R         string `json:"opener_i2r"`
		ConfirmationFrame string `json:"confirmation_frame"`
		ReplyFrame        string `json:"reply_frame"`
		InbandOfferWire   string `json:"inband_offer_wire"`
		InbandOfferFrame  string `json:"inband_offer_frame"`
		InbandAnswerFrame string `json:"inband_answer_frame"`
	} `json:"driver"`
	Link struct {
		LinkRoot   string `json:"link_root"`
		RefusalKey string `json:"refusal_key"`
		TagExport  string `json:"tag_export"`
		ChannelTag string `json:"channel_tag"`
		Salt       string `json:"salt"`
		EchoNonce  string `json:"echo_nonce"`
		Options    []struct {
			ResendIntervalNS int64  `json:"resend_interval_ns"`
			RekeyTimeoutNS   int64  `json:"rekey_timeout_ns"`
			MaxSkip          uint   `json:"max_skip"`
			ReplayWindow     uint   `json:"replay_window"`
			ChannelAAD       string `json:"channel_aad"`
			Digest           string `json:"digest"`
			DriverAAD        string `json:"driver_aad"`
			RecordAAD        string `json:"record_aad"`
			DigestWithSigner string `json:"digest_with_signer"`
		} `json:"options"`
		EpochRoot         string `json:"epoch_root"`
		AnswerFrame       string `json:"answer_frame"`
		EchoFrame         string `json:"echo_frame"`
		ReadyFrame        string `json:"ready_frame"`
		DataFrame         string `json:"data_frame"`
		AbandonedFrame    string `json:"abandoned_frame"`
		RefusalMAC        string `json:"refusal_mac"`
		RefusalFrame      string `json:"refusal_frame"`
		ControlFrame      string `json:"control_frame"`
		ChannelInstance   string `json:"channel_instance"`
		InbandOfferFrame  string `json:"inband_offer_frame"`
		InbandAnswerFrame string `json:"inband_answer_frame"`
	} `json:"link"`
}

func loadFramingKAT(t *testing.T) framingKAT {
	t.Helper()
	raw, err := os.ReadFile("testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector framingKAT
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// flipped returns frame with one bit of the byte at index changed. A
// negative index counts from the end.
func flipped(frame []byte, index int) []byte {
	out := bytes.Clone(frame)
	if index < 0 {
		index += len(out)
	}
	out[index] ^= 1
	return out
}

func TestDriverFramingKnownAnswer(t *testing.T) {
	vector := loadFramingKAT(t)
	root := decodeKATArray32(t, vector.InitialRoot)
	binding := decodeKATArray48(t, vector.Binding)
	plaintext := decodeKATBytes(t, vector.Plaintext)
	channelAAD := decodeKATBytes(t, vector.Driver.ChannelAAD)
	if len(channelAAD) == 0 {
		t.Fatal("the vector's channel associated data is empty")
	}
	now := time.Unix(1_750_000_000, 0)
	driver := func(role ake.SessionRole) *Driver {
		channel, err := newFromRoot(role, binding, ChannelOptions{}, func(out *[32]byte) error { *out = root; return nil })
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewDriver(channel, DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second, AAD: channelAAD})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Zero)
		return d
	}
	receive := func(d *Driver, frame []byte) DriverOutput {
		t.Helper()
		out, err := d.Receive(now, frame)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	dataI2R := decodeKATBytes(t, vector.Driver.DataI2R)
	dataR2I := decodeKATBytes(t, vector.Driver.DataR2I)

	a, b := driver(ake.RoleInitiator), driver(ake.RoleResponder)
	assertKATBytes(t, "record associated data", a.aad, vector.Driver.RecordAAD)

	// What each endpoint seals under the vector's IV is the vector's frame,
	// and the vector's frame is what the other delivers. A record frame is
	// its kind byte and the record.
	var frame []byte
	var err error
	sealUnderIV(t, recordIV(dataI2R[1:]), func() { frame, err = a.Seal(plaintext) })
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "initiator's data frame", frame, vector.Driver.DataI2R)
	if out := receive(b, dataI2R); !out.Delivered || out.Dropped != nil || !bytes.Equal(out.Plaintext, plaintext) {
		t.Fatalf("responder on the data frame: delivered=%v dropped=%v %q", out.Delivered, out.Dropped, out.Plaintext)
	}
	sealUnderIV(t, recordIV(dataR2I[1:]), func() { frame, err = b.Seal(plaintext) })
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "responder's data frame", frame, vector.Driver.DataR2I)
	if out := receive(a, dataR2I); !out.Delivered || out.Dropped != nil || !bytes.Equal(out.Plaintext, plaintext) {
		t.Fatalf("initiator on the data frame: delivered=%v dropped=%v %q", out.Delivered, out.Dropped, out.Plaintext)
	}

	// A record of a type nobody assigned opens and is reported, not
	// delivered.
	unassigned := decodeKATBytes(t, vector.Driver.UnassignedTypeR2I)
	sealUnderIV(t, recordIV(unassigned[1:]), func() { frame, err = b.sealInner(9, []byte("x")) })
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "record of an unassigned type", frame, vector.Driver.UnassignedTypeR2I)
	if out := receive(a, unassigned); out.Delivered || !errors.Is(out.Dropped, ErrDriverRecord) {
		t.Fatalf("record of an unassigned type: delivered=%v dropped=%v", out.Delivered, out.Dropped)
	}

	// The control frames carry the vector's confirmation and reply.
	if len(vector.Rekeys) == 0 || vector.Rekeys[0].Epoch != 1 {
		t.Fatal("the vector has no rekey into epoch 1")
	}
	confirmation, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, vector.Rekeys[0].InitiatorConfirmationWire))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, vector.Rekeys[0].ResponderConfirmationWire))
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "confirmation frame", controlFrame(controlConfirmation, confirmation), vector.Driver.ConfirmationFrame)
	assertKATBytes(t, "reply frame", controlFrame(controlReply, reply), vector.Driver.ReplyFrame)
	confirmationFrame := decodeKATBytes(t, vector.Driver.ConfirmationFrame)
	replyFrame := decodeKATBytes(t, vector.Driver.ReplyFrame)
	if len(confirmationFrame) != controlFrameSize || len(replyFrame) != controlFrameSize {
		t.Fatalf("control frames are %d and %d bytes", len(confirmationFrame), len(replyFrame))
	}

	// The rekey into epoch 1, carried out by the two Drivers on the vector's
	// frames. A Session's export would supply the rekey input; here each
	// Channel is given the vector's, as the state its handshake step leaves:
	// a candidate on the responder, the staged attempt on the initiator.
	// Everything from there on is the Drivers' own.
	var rekeySecret, nextRoot, nextSecret [32]byte
	if err := deriveInitialRekeySecret(&root, binding, &rekeySecret); err != nil {
		t.Fatal(err)
	}
	input := decodeKATArray32(t, vector.Rekeys[0].RekeyInput)
	if err := deriveRekeyMaterial(&rekeySecret, &input, binding, 1, &nextRoot, &nextSecret); err != nil {
		t.Fatal(err)
	}
	// The opener states the initiator's count of application records. One
	// was sealed and delivered above; the rest are sealed now and lost.
	if vector.Driver.OpenerCount < 2 {
		t.Fatalf("the vector's opener counts %d records, which leaves none to report lost", vector.Driver.OpenerCount)
	}
	for sealed := uint64(1); sealed < vector.Driver.OpenerCount; sealed++ {
		if _, err := a.Seal(plaintext); err != nil {
			t.Fatal(err)
		}
	}
	var send, receiveChain, admitKey [32]byte
	if err := deriveChains(&nextRoot, ake.RoleResponder, 1, &send, &receiveChain); err != nil {
		t.Fatal(err)
	}
	if err := deriveAdmitKey(&nextRoot, binding, 1, &admitKey); err != nil {
		t.Fatal(err)
	}
	b.ch.candidates = append(b.ch.candidates, &rekeyCandidate{epoch: 1, root: nextRoot, send: send, receive: receiveChain, rekeySecret: nextSecret, admitKey: admitKey})
	if err := deriveChains(&nextRoot, ake.RoleInitiator, 1, &send, &receiveChain); err != nil {
		t.Fatal(err)
	}
	staged := nextSecret
	a.ch.installPending(1, &send, &receiveChain, &staged, &admitKey)
	a.ch.attempt = confirmation.Attempt
	a.ch.localConfirmation, a.ch.peerConfirmation, a.ch.peerConfirmationLive = confirmation, reply, true
	a.phase, a.confirmation = driverAwaitingReply, confirmation
	a.deadline, a.nextResend = now.Add(a.timeout), now.Add(a.resend)

	// The initiator resends the vector's confirmation, the responder answers
	// it with the vector's reply, and on that reply the initiator activates:
	// the first record of its new epoch is the vector's opener, count
	// included.
	resent, err := a.Tick(now.Add(a.resend))
	if err != nil || len(resent.Send) != 1 {
		t.Fatalf("resend of the confirmation: %d frames, %v", len(resent.Send), err)
	}
	assertKATBytes(t, "confirmation the initiator resends", resent.Send[0], vector.Driver.ConfirmationFrame)
	out := receive(b, confirmationFrame)
	if out.Dropped != nil || len(out.Send) != 1 {
		t.Fatalf("confirmation at the responder: dropped=%v frames=%d", out.Dropped, len(out.Send))
	}
	assertKATBytes(t, "reply the responder sends", out.Send[0], vector.Driver.ReplyFrame)
	opener := decodeKATBytes(t, vector.Driver.OpenerI2R)
	sealUnderIV(t, recordIV(opener[1:]), func() { out = receive(a, replyFrame) })
	if out.Dropped != nil || len(out.Send) != 1 {
		t.Fatalf("reply at the initiator: dropped=%v frames=%d", out.Dropped, len(out.Send))
	}
	assertKATBytes(t, "epoch opener", out.Send[0], vector.Driver.OpenerI2R)

	// The vector's opener at the responder: it opens, delivers nothing, and
	// its count less the one record that arrived is what was lost. The
	// responder follows, and its own opener reports nothing lost: the one
	// record it sealed was opened.
	out = receive(b, opener)
	if out.Delivered || out.Dropped != nil || !out.Opened || out.Event != DriverRekeyCompleted || len(out.Send) != 1 {
		t.Fatalf("epoch opener: delivered=%v dropped=%v opened=%v event=%v frames=%d", out.Delivered, out.Dropped, out.Opened, out.Event, len(out.Send))
	}
	if want := vector.Driver.OpenerCount - 1; out.Lost != want || out.LossAnomaly || out.LossUnknown {
		t.Fatalf("epoch opener: lost=%d anomaly=%v unknown=%v, want %d lost", out.Lost, out.LossAnomaly, out.LossUnknown, want)
	}
	out = receive(a, out.Send[0])
	if out.Dropped != nil || !out.Opened || out.Event != DriverRekeyCompleted || out.Lost != 0 || out.LossAnomaly {
		t.Fatalf("the responder's opener: dropped=%v opened=%v event=%v lost=%d anomaly=%v", out.Dropped, out.Opened, out.Event, out.Lost, out.LossAnomaly)
	}

	// Frames that must not be taken, each on a pair that has seen nothing.
	a, b = driver(ake.RoleInitiator), driver(ake.RoleResponder)
	unknownKind := bytes.Clone(dataI2R)
	unknownKind[0] = 0x04
	otherDirection := bytes.Clone(confirmationFrame)
	otherDirection[1] = 0x02
	for _, tc := range []struct {
		name  string
		to    *Driver
		frame []byte
		want  error
	}{
		{"a changed ciphertext byte", b, flipped(dataI2R, -1), ErrAuthentication},
		{"a changed header byte", b, flipped(dataI2R, 3), nil},
		{"the sender's own frame", a, dataI2R, ErrWrongDirection},
		{"an empty frame", b, nil, ErrMalformed},
		{"an unknown frame kind", b, unknownKind, ErrMalformed},
		{"a confirmation at the initiator", a, confirmationFrame, ErrMalformed},
		{"a reply at the responder", b, replyFrame, ErrMalformed},
		{"a control frame one byte short", b, confirmationFrame[:controlFrameSize-1], ErrMalformed},
		{"a control frame one byte long", b, append(bytes.Clone(confirmationFrame), 0), ErrMalformed},
		{"a control frame of another direction", b, otherDirection, ErrMalformed},
	} {
		out := receive(tc.to, tc.frame)
		if out.Delivered || out.Dropped == nil || (tc.want != nil && !errors.Is(out.Dropped, tc.want)) {
			t.Fatalf("%s: delivered=%v dropped=%v, want %v", tc.name, out.Delivered, out.Dropped, tc.want)
		}
	}
	// A well-formed control frame is taken silently when nothing matches
	// it: the responder keeps a confirmation whose handshake it has not
	// seen, and the initiator ignores a reply it does not await.
	if out := receive(b, confirmationFrame); out.Dropped != nil || len(out.Send) != 0 {
		t.Fatalf("confirmation with no candidate: dropped=%v frames=%d", out.Dropped, len(out.Send))
	}
	if out := receive(a, replyFrame); out.Dropped != nil || len(out.Send) != 0 {
		t.Fatalf("reply nobody awaits: dropped=%v frames=%d", out.Dropped, len(out.Send))
	}
	// None of that used up the pair.
	if out := receive(b, dataI2R); !out.Delivered {
		t.Fatalf("data frame after the refused ones: dropped=%v", out.Dropped)
	}
}

func TestLinkFramingKnownAnswer(t *testing.T) {
	vector := loadFramingKAT(t)
	binding := decodeKATArray48(t, vector.Binding)
	plaintext := decodeKATBytes(t, vector.Plaintext)
	link := vector.Link
	now := time.Unix(1_750_000_000, 0)

	// The options digest, with the defaults in effect spelled out by the
	// vector and left unset here.
	if len(link.Options) != 2 || link.Options[0].MaxSkip != DefaultReplayWindow || link.Options[0].ReplayWindow != DefaultReplayWindow || link.Options[0].ChannelAAD != "" {
		t.Fatal("the first option set of the vector is not the default one")
	}
	var options []LinkOptions
	for i, want := range link.Options {
		opts := LinkOptions{
			Driver: DriverOptions{
				ResendInterval: time.Duration(want.ResendIntervalNS),
				RekeyTimeout:   time.Duration(want.RekeyTimeoutNS),
				AAD:            decodeKATBytes(t, want.ChannelAAD),
			},
			Local: ake.PublicIdentity{1}, Peer: ake.PublicIdentity{2},
		}
		if i > 0 {
			opts.Channel = ChannelOptions{MaxSkip: want.MaxSkip, ReplayWindow: want.ReplayWindow}
		}
		digest := opts.Digest()
		assertKATBytes(t, "options digest", digest[:], want.Digest)
		// The same options with an in-band signer: Digest reads only whether
		// there is one.
		signed := opts
		signed.Signer = testIdentityFromByte(t, 0x5d)
		withSigner := signed.Digest()
		assertKATBytes(t, "options digest with a signer", withSigner[:], want.DigestWithSigner)
		l, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Zero)
		assertKATBytes(t, "associated data given to the Driver", l.drvOpt.AAD, want.DriverAAD)
		d, err := l.saltedDriver(&linkBase{key: decodeKATArray32(t, link.LinkRoot), role: ake.RoleResponder, binding: binding}, decodeKATBytes(t, link.Salt))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Zero)
		assertKATBytes(t, "record associated data", d.aad, want.RecordAAD)
		options = append(options, opts)
	}
	if link.Options[0].Digest == link.Options[1].Digest {
		t.Fatal("two option sets have one digest")
	}
	opts, want := options[1], link.Options[1]
	newLink := func() *Link {
		l, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		l.noUnknownTagProbe = true
		t.Cleanup(l.Zero)
		return l
	}
	l := newLink()

	// The channel tag is the first eight bytes of its export.
	var tag ChannelTag
	copy(tag[:], decodeKATBytes(t, link.TagExport))
	assertKATBytes(t, "channel tag", tag[:], link.ChannelTag)
	// The Link cuts the tag of a Session from the same place. A test of the
	// root package pins the export to that package's vectors and shows that a
	// Link given a vector's Session answers to these eight bytes.
	session, _ := testSessions(t)
	export, _, err := linkseam.Tag(session)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(export[:ChannelTagSize], export[ChannelTagSize:2*ChannelTagSize]) {
		t.Fatal("the tag export repeats itself")
	}
	fromSession, err := l.sessionTag(session, ake.RoleInitiator)
	if err != nil || !bytes.Equal(fromSession[:], export[:ChannelTagSize]) {
		t.Fatalf("tag of a Session = %s, %v; want the first eight bytes of its export, %x", fromSession, err, export[:ChannelTagSize])
	}

	// Both endpoints derive the channel from the Link's root export and the
	// responder's salt.
	salt := decodeKATBytes(t, link.Salt)
	base := func(role ake.SessionRole) *linkBase {
		return &linkBase{key: decodeKATArray32(t, link.LinkRoot), role: role, binding: binding}
	}
	salted := func(role ake.SessionRole) *Driver {
		d, err := l.saltedDriver(base(role), salt)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Zero)
		return d
	}
	// seal seals a record frame under iv, the IV of the vector's frame.
	seal := func(d *Driver, kind byte, payload, iv []byte) []byte {
		t.Helper()
		var frame []byte
		var err error
		sealUnderIV(t, iv, func() { frame, err = d.sealInner(kind, payload) })
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	// ivOf returns the IV of a vector's frame whose record begins at index
	// at.
	ivOf := func(frame string, at int) []byte {
		return recordIV(decodeKATBytes(t, frame)[at:])
	}
	answerIV := ivOf(link.AnswerFrame, ChannelTagSize+1+linkSaltSize)
	answerFrame := func(recordFrame []byte) []byte {
		out := append(tag[:len(tag):len(tag)], frameAnswer)
		out = append(out, salt...)
		return append(out, recordFrame[1:]...)
	}
	initiator, responder := salted(ake.RoleInitiator), salted(ake.RoleResponder)
	assertKATBytes(t, "record associated data", responder.aad, want.RecordAAD)
	nonce := decodeKATBytes(t, link.EchoNonce)

	tagged := ChannelTagSize + 1
	assertKATBytes(t, "answer frame", answerFrame(seal(responder, driverAnswer, nil, answerIV)), link.AnswerFrame)
	assertKATBytes(t, "echo frame", frameFor(tag, seal(initiator, driverEcho, nonce, ivOf(link.EchoFrame, tagged))), link.EchoFrame)
	assertKATBytes(t, "ready frame", frameFor(tag, seal(responder, driverReady, nonce, ivOf(link.ReadyFrame, tagged))), link.ReadyFrame)
	assertKATBytes(t, "data frame", frameFor(tag, seal(initiator, driverData, plaintext, ivOf(link.DataFrame, tagged))), link.DataFrame)
	assertKATBytes(t, "abandoned frame", frameFor(tag, seal(responder, driverAbandoned, nil, ivOf(link.AbandonedFrame, tagged))), link.AbandonedFrame)

	// The salted root itself: a channel made from the vector's root seals
	// the same answer.
	channel, err := newFromRoot(ake.RoleResponder, binding, opts.Channel, func(root *[32]byte) error {
		*root = decodeKATArray32(t, link.EpochRoot)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fromRoot, err := NewDriver(channel, l.drvOpt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fromRoot.Zero)
	assertKATBytes(t, "answer under the vector's epoch root", answerFrame(seal(fromRoot, driverAnswer, nil, answerIV)), link.AnswerFrame)
	// Another salt gives another channel: under the same IV, another record.
	otherSalt := flipped(salt, 0)
	other, err := l.saltedDriver(base(ake.RoleResponder), otherSalt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Zero)
	if bytes.Equal(seal(other, driverAnswer, nil, answerIV)[1:], decodeKATBytes(t, link.AnswerFrame)[ChannelTagSize+1+linkSaltSize:]) {
		t.Fatal("two salts gave one answer record")
	}
	if _, err := l.saltedDriver(base(ake.RoleResponder), salt[:linkSaltSize-1]); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a 15-byte salt: %v", err)
	}

	// The vector's frames open at the other end as the types they are.
	typed := func(d *Driver, frame []byte, kind byte, payload []byte) {
		t.Helper()
		out, err := d.Receive(now, frame[ChannelTagSize:])
		if err != nil || out.Dropped != nil && kind != driverData {
			t.Fatalf("frame of type %#x: %v, dropped %v", kind, err, out.Dropped)
		}
		if !out.Opened || out.inner != kind && kind != driverData {
			t.Fatalf("frame opened=%v as type %#x, want %#x", out.Opened, out.inner, kind)
		}
		if kind == driverData {
			if !out.Delivered || !bytes.Equal(out.Plaintext, payload) {
				t.Fatalf("data frame: delivered=%v %q", out.Delivered, out.Plaintext)
			}
			return
		}
		if !bytes.Equal(out.innerPayload, payload) {
			t.Fatalf("type %#x carries %x, want %x", kind, out.innerPayload, payload)
		}
	}
	initiator, responder = salted(ake.RoleInitiator), salted(ake.RoleResponder)
	typed(responder, decodeKATBytes(t, link.EchoFrame), driverEcho, nonce)
	typed(responder, decodeKATBytes(t, link.DataFrame), driverData, plaintext)
	typed(initiator, decodeKATBytes(t, link.ReadyFrame), driverReady, nonce)
	typed(initiator, decodeKATBytes(t, link.AbandonedFrame), driverAbandoned, nil)

	// The refusal and the tagged control frame.
	refusalKey := decodeKATArray32(t, link.RefusalKey)
	assertKATBytes(t, "refusal code", refusalMAC(&refusalKey), link.RefusalMAC)
	refusal := append(tag[:len(tag):len(tag)], frameRefusal)
	refusal = append(refusal, refusalMAC(&refusalKey)...)
	assertKATBytes(t, "refusal frame", refusal, link.RefusalFrame)
	confirmation, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, vector.Rekeys[0].InitiatorConfirmationWire))
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "tagged control frame", frameFor(tag, controlFrame(controlConfirmation, confirmation)), link.ControlFrame)

	// A Link whose attempt waits for the answer takes the vector's frames
	// as its peer's, and nothing altered.
	attempting := func() *Link {
		l := newLink()
		key := refusalKey
		l.attempt = &linkAttempt{
			tag: tag, base: base(ake.RoleInitiator), refusalKey: &key,
			started: now, deadline: now.Add(time.Hour), nextResend: now.Add(time.Hour),
		}
		return l
	}
	receive := func(l *Link, frame []byte) LinkOutput {
		t.Helper()
		out, err := l.Receive(now, frame)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	answer := decodeKATBytes(t, link.AnswerFrame)
	laterRecord := bytes.Clone(answer)
	laterRecord[ChannelTagSize+1+linkSaltSize+HeaderSize-1] = 1
	l = attempting()
	for _, tc := range []struct {
		name  string
		frame []byte
		want  error
	}{
		{"a frame shorter than a tag and a kind", answer[:ChannelTagSize], ErrMalformed},
		{"a frame for a tag it does not hold", flipped(answer, 0), ErrNoChannel},
		{"an answer under a changed salt", flipped(answer, ChannelTagSize+1), ErrAuthentication},
		{"an answer with a changed record", flipped(answer, -1), ErrAuthentication},
		{"an answer that is not the first record", laterRecord, ErrMalformed},
		{"an answer with no record", answer[:ChannelTagSize+1+linkSaltSize], ErrMalformed},
		{"a refusal with a changed code", flipped(refusal, -1), ErrAuthentication},
		{"a refusal one byte long", append(bytes.Clone(refusal), 0), ErrMalformed},
		{"a frame of an unknown kind", append(tag[:len(tag):len(tag)], 0x04, 0), ErrMalformed},
	} {
		out := receive(l, tc.frame)
		if !errors.Is(out.Dropped, tc.want) || len(out.Send) != 0 || len(out.Events) != 0 || l.attempt == nil || l.attempt.gotAnswer {
			t.Fatalf("%s: dropped=%v frames=%d events=%v, want %v and nothing else", tc.name, out.Dropped, len(out.Send), out.Events, tc.want)
		}
	}
	// The refused tries consumed nothing: the answer still opens, and the
	// Link echoes on the channel it names.
	out := receive(l, answer)
	if out.Dropped != nil || !l.attempt.gotAnswer || len(out.Send) != 1 {
		t.Fatalf("answer: dropped=%v answered=%v frames=%d", out.Dropped, l.attempt.gotAnswer, len(out.Send))
	}
	if echo := out.Send[0]; !bytes.Equal(echo[:ChannelTagSize], tag[:]) || echo[ChannelTagSize] != frameRecord {
		t.Fatalf("echo starts %x", echo[:ChannelTagSize+1])
	}
	if out := receive(l, answer); !errors.Is(out.Dropped, ErrReplay) {
		t.Fatalf("answer a second time: %v", out.Dropped)
	}
	// The vector's refusal ends an attempt that waits for its answer.
	l = attempting()
	out = receive(l, decodeKATBytes(t, link.RefusalFrame))
	if !errors.Is(out.Dropped, ErrOptionsMismatch) || !slices.Contains(out.Events, LinkOptionsMismatch) || l.attempt != nil {
		t.Fatalf("refusal: dropped=%v events=%v attempt held=%v", out.Dropped, out.Events, l.attempt != nil)
	}
}

// The in-band frames of the vectors come from the first case of the
// "inband" block: its offer as Marshal gives it, the offer and the answer
// as a Driver frames them, and the same behind the channel tag of the "link"
// block, as a Link sends what its Driver returns. Two Drivers whose Channels
// hold the case's state, draw its ephemerals and sign with its signatures
// make both Driver frames byte for byte, and each takes the vector's frame
// from the other: the responder answers the vector's offer frame with the
// vector's answer frame, and the initiator answers the vector's answer
// frame with its confirmation.
func TestInbandFramingKnownAnswer(t *testing.T) {
	vector := loadFramingKAT(t)
	binding, cases := loadInbandKAT(t)
	c := cases[0]
	if c.Epoch != 0 || c.ChannelRoot != c.Root || c.ChannelRoot != vector.InitialRoot {
		t.Fatalf("the first in-band case is of epoch %d of another channel; the frames are of epoch 0 of the channel of initial_root", c.Epoch)
	}

	// The 6331 bytes of Marshal: the core, the signature and the tag.
	wire := decodeKATBytes(t, vector.Driver.InbandOfferWire)
	if len(wire) != InbandOfferSize {
		t.Fatalf("the offer of the vectors is %d bytes, want %d", len(wire), InbandOfferSize)
	}
	assertKATBytes(t, "offer as Marshal gives it", wire, c.OfferCore+c.OfferSignature+c.OfferTag)
	offer, err := UnmarshalInbandOffer(wire)
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "offer marshaled again", offer.Marshal(), vector.Driver.InbandOfferWire)

	offerFrame := decodeKATBytes(t, vector.Driver.InbandOfferFrame)
	answerFrame := decodeKATBytes(t, vector.Driver.InbandAnswerFrame)
	for name, frame := range map[string][]byte{"offer": offerFrame, "answer": answerFrame} {
		if len(frame) != inbandDriverFrameSize {
			t.Fatalf("the Driver's %s frame of the vectors is %d bytes, want %d", name, len(frame), inbandDriverFrameSize)
		}
	}

	useVectorPrimitives(t, inbandPrimitiveCases[0])
	a := newInbandDriver(t, katChannel(t, ake.RoleInitiator, binding, c), inbandDriverOptions())
	b := newInbandDriver(t, katChannel(t, ake.RoleResponder, binding, c), inbandDriverOptions())
	sent, now := dueOffer(t, a, b)
	assertKATBytes(t, "the initiator's offer frame", sent, vector.Driver.InbandOfferFrame)
	answered := one(t, "the vector's offer frame", receive(t, "the vector's offer frame", b, now, offerFrame))
	assertKATBytes(t, "the responder's answer frame", answered, vector.Driver.InbandAnswerFrame)
	confirmation := one(t, "the vector's answer frame", receive(t, "the vector's answer frame", a, now, answerFrame))
	if len(confirmation) != controlFrameSize || confirmation[0] != frameControl || confirmation[1] != controlConfirmation {
		t.Fatalf("the vector's answer frame led to a frame of %d bytes beginning %x, want a confirmation", len(confirmation), confirmation[:min(2, len(confirmation))])
	}

	// A Link's in-band frames are its Driver's behind the channel tag.
	var tag ChannelTag
	copy(tag[:], decodeKATBytes(t, vector.Link.ChannelTag))
	for _, f := range []struct {
		name, want string
		frame      []byte
	}{
		{"the Link's offer frame", vector.Link.InbandOfferFrame, offerFrame},
		{"the Link's answer frame", vector.Link.InbandAnswerFrame, answerFrame},
	} {
		tagged := frameFor(tag, f.frame)
		if len(tagged) != inbandLinkFrameSize {
			t.Fatalf("%s is %d bytes, want %d", f.name, len(tagged), inbandLinkFrameSize)
		}
		assertKATBytes(t, f.name, tagged, f.want)
	}
}

// TestPurposeRecordKnownAnswer ties the two first records this package
// defines to the vectors of the root package, which seals them under a
// handshake's session key and opens them there. That package cannot name
// this one's labels or layout, so they are compared here.
func TestPurposeRecordKnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("../testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name                 string `json:"name"`
			ChannelTagExport     string `json:"channel_tag_export"`
			PurposeAAD           string `json:"purpose_aad"`
			PurposePlaintext     string `json:"purpose_plaintext"`
			LinkPurposeAAD       string `json:"link_purpose_aad"`
			LinkPurposePlaintext string `json:"link_purpose_plaintext"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, c := range file.Cases {
		if c.PurposePlaintext == "" {
			continue // an envelope's handshake has no purpose record
		}
		checked++
		if c.PurposeAAD != hex.EncodeToString([]byte(handshakePurposeLabel)) {
			t.Fatalf("%s: purpose record label %s", c.Name, c.PurposeAAD)
		}
		assertKATBytes(t, "purpose record", []byte{byte(PurposeNewChannel)}, c.PurposePlaintext)
		if c.LinkPurposeAAD != hex.EncodeToString([]byte(linkPurposeLabel)) {
			t.Fatalf("%s: Link purpose record label %s", c.Name, c.LinkPurposeAAD)
		}
		plaintext := decodeKATBytes(t, c.LinkPurposePlaintext)
		purpose, tag, options, ok := parseLinkPurpose(plaintext)
		if !ok || purpose != PurposeRekey {
			t.Fatalf("%s: Link purpose record parsed as %v, %v", c.Name, purpose, ok)
		}
		assertKATBytes(t, "tag in the Link purpose record", tag[:], c.ChannelTagExport[:2*ChannelTagSize])
		for i, b := range options {
			if b != 0xd0+byte(i) {
				t.Fatalf("%s: options digest in the record is %x", c.Name, options)
			}
		}
		assertKATBytes(t, "Link purpose record", linkPurposeRecord(purpose, tag, options), c.LinkPurposePlaintext)

		// What is not a Link's purpose record.
		newChannelWithTag := bytes.Clone(plaintext)
		newChannelWithTag[0] = byte(PurposeNewChannel)
		unknown := bytes.Clone(plaintext)
		unknown[0] = 3
		for name, bad := range map[string][]byte{
			"one byte short":            plaintext[:len(plaintext)-1],
			"one byte long":             append(bytes.Clone(plaintext), 0),
			"the one-byte record":       {byte(PurposeRekey)},
			"a new channel with a tag":  newChannelWithTag,
			"an unknown purpose":        unknown,
			"nothing":                   nil,
			"a zero purpose":            make([]byte, linkPurposeSize),
			"only a purpose and a tag":  plaintext[:1+ChannelTagSize],
			"a purpose and the options": append([]byte{byte(PurposeRekey)}, plaintext[1+ChannelTagSize:]...),
		} {
			if _, _, _, ok := parseLinkPurpose(bad); ok {
				t.Fatalf("%s: %s parsed as a Link purpose record", c.Name, name)
			}
		}
		newChannel := linkPurposeRecord(PurposeNewChannel, ChannelTag{}, options)
		if purpose, tag, _, ok := parseLinkPurpose(newChannel); !ok || purpose != PurposeNewChannel || tag != (ChannelTag{}) || len(newChannel) != len(plaintext) {
			t.Fatalf("%s: new-channel record parsed as %v %s %v", c.Name, purpose, tag, ok)
		}
	}
	if checked == 0 {
		t.Fatal("the root vectors hold no purpose record")
	}
}
