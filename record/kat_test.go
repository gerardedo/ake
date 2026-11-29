// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"
)

// sealUnderIV runs seal with every record it seals carrying iv, and puts
// the package's record AEAD back before it returns. A record's IV is drawn
// by Go's cryptographic module (its SP 800-90A DRBG in FIPS mode, the
// operating system's generator otherwise), never from crypto/rand.Reader;
// a vector fixes it, so the record sealed here can be compared with the
// vector's. makeAEAD, the seam this replaces, is reachable only from this
// package's tests, and no test that calls sealUnderIV runs in parallel.
// Records open as they always do, with the IV read from the record.
func sealUnderIV(t *testing.T, iv []byte, seal func()) {
	t.Helper()
	if len(iv) != recordIVSize {
		t.Fatalf("the vector's IV is %d bytes, want %d", len(iv), recordIVSize)
	}
	saved := makeAEAD
	makeAEAD = func(key []byte) (cipher.AEAD, error) {
		record, err := saved(key)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		fixed, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return fixedIVAEAD{AEAD: record, fixed: fixed, iv: bytes.Clone(iv)}, nil
	}
	defer func() { makeAEAD = saved }()
	seal()
}

// fixedIVAEAD is a record AEAD whose Seal writes iv where Go's
// cryptographic module would write the IV it draws. Its NonceSize, Overhead
// and Open are the record AEAD's.
type fixedIVAEAD struct {
	cipher.AEAD
	fixed cipher.AEAD
	iv    []byte
}

func (a fixedIVAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 0 {
		panic("ake/record: a record's IV is not given by the caller")
	}
	return a.fixed.Seal(append(dst, a.iv...), a.iv, plaintext, additionalData)
}

// recordIV returns the IV of a record: the bytes after its header.
func recordIV(record []byte) []byte {
	return record[HeaderSize : HeaderSize+recordIVSize]
}

type recordKAT struct {
	InitialRoot        string           `json:"initial_root"`
	Binding            string           `json:"binding"`
	InitialRekeySecret string           `json:"initial_rekey_secret"`
	Plaintext          string           `json:"plaintext"`
	CallerAAD          string           `json:"caller_aad"`
	Rekeys             []recordKATRekey `json:"rekeys"`
	Epochs             []recordKATEpoch `json:"epochs"`
}

type recordKATRekey struct {
	Epoch                     uint32 `json:"epoch"`
	Attempt                   uint32 `json:"attempt"`
	RekeyInput                string `json:"rekey_input"`
	X                         string `json:"x"`
	CQ                        string `json:"c_q"`
	CH                        string `json:"c_h"`
	TQ                        string `json:"t_q"`
	TH                        string `json:"t_h"`
	P                         string `json:"p"`
	NextRekeySecret           string `json:"next_rekey_secret"`
	InitiatorConfirmation     string `json:"initiator_confirmation"`
	ResponderConfirmation     string `json:"responder_confirmation"`
	InitiatorConfirmationWire string `json:"initiator_confirmation_wire"`
	ResponderConfirmationWire string `json:"responder_confirmation_wire"`
}

type recordKATEpoch struct {
	Epoch uint32             `json:"epoch"`
	Root  string             `json:"root"`
	I2R   recordKATDirection `json:"i2r"`
	R2I   recordKATDirection `json:"r2i"`
}

type recordKATDirection struct {
	Chain   string            `json:"chain"`
	Records []recordKATRecord `json:"records"`
}

type recordKATRecord struct {
	Sequence     uint64 `json:"sequence"`
	MessageKey   string `json:"message_key"`
	NextChain    string `json:"next_chain"`
	Header       string `json:"header"`
	EffectiveAAD string `json:"effective_aad"`
	IV           string `json:"iv"`
	Record       string `json:"record"`
}

// recordKATWide is the "wide_counters" block: one record and one pair of
// confirmations whose epoch, sequence number and attempt fill every byte of
// their fields.
type recordKATWide struct {
	Epoch                     uint32 `json:"epoch"`
	Sequence                  uint64 `json:"sequence,string"`
	Chain                     string `json:"chain"`
	MessageKey                string `json:"message_key"`
	NextChain                 string `json:"next_chain"`
	Header                    string `json:"header"`
	EffectiveAAD              string `json:"effective_aad"`
	IV                        string `json:"iv"`
	Record                    string `json:"record"`
	Root                      string `json:"root"`
	Attempt                   uint32 `json:"attempt"`
	InitiatorConfirmation     string `json:"initiator_confirmation"`
	ResponderConfirmation     string `json:"responder_confirmation"`
	InitiatorConfirmationWire string `json:"initiator_confirmation_wire"`
	ResponderConfirmationWire string `json:"responder_confirmation_wire"`
}

// The header carries the whole of the epoch and of the sequence number, and
// a confirmation the whole of its epoch and attempt: a record sealed at an
// epoch and a sequence number whose bytes all differ is the vector's, opens,
// and is refused when a high byte of either counter is another, and the
// confirmations of such an epoch and attempt are the vector's in both
// encodings.
func TestRecordKnownAnswerWithCountersThatFillTheirFields(t *testing.T) {
	raw, err := os.ReadFile("testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Binding   string        `json:"binding"`
		Plaintext string        `json:"plaintext"`
		CallerAAD string        `json:"caller_aad"`
		Wide      recordKATWide `json:"wide_counters"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	vector := file.Wide
	plaintext := decodeKATBytes(t, file.Plaintext)
	callerAAD := decodeKATBytes(t, file.CallerAAD)
	// Every byte of each counter is set and differs from the others, so no
	// byte can be dropped or stand in for another.
	for name, bytesOf := range map[string][]byte{
		"epoch":    binary.BigEndian.AppendUint32(nil, vector.Epoch),
		"sequence": binary.BigEndian.AppendUint64(nil, vector.Sequence),
		"attempt":  binary.BigEndian.AppendUint32(nil, vector.Attempt),
	} {
		seen := map[byte]bool{0: true}
		for _, b := range bytesOf {
			if seen[b] {
				t.Fatalf("the vector's %s is %x: want every byte set and no two equal", name, bytesOf)
			}
			seen[b] = true
		}
	}

	chain := decodeKATArray32(t, vector.Chain)
	step := chain
	var message, next [32]byte
	ratchetStep(&step, &message, &next)
	assertKATBytes(t, "message key", message[:], vector.MessageKey)
	assertKATBytes(t, "next chain", next[:], vector.NextChain)
	h := header(directionR2I, vector.Epoch, vector.Sequence)
	assertKATBytes(t, "header", h[:], vector.Header)
	effective, err := effectiveAAD(h[:], callerAAD)
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "effective AAD", effective, vector.EffectiveAAD)

	newSender := func() *Channel {
		return &Channel{channelState: &channelState{
			channelKeys: &channelKeys{sendChain: chain},
			sendLive:    true,
			sendDir:     directionR2I,
			sendEpoch:   vector.Epoch,
			sendSeq:     vector.Sequence,
		}}
	}
	sender := newSender()
	assertKATBytes(t, "IV in the record", recordIV(decodeKATBytes(t, vector.Record)), vector.IV)
	var record []byte
	sealUnderIV(t, decodeKATBytes(t, vector.IV), func() { record, err = sender.Seal(plaintext, callerAAD) })
	if err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "record", record, vector.Record)
	if sender.sendChain != next {
		t.Fatal("the sender's chain after the record is not the vector's next chain")
	}
	if sequence, err := sender.NextSequence(); err != nil || sequence != vector.Sequence+1 {
		t.Fatalf("NextSequence after the record = %d, %v; want %d", sequence, err, vector.Sequence+1)
	}

	newReceiver := func() *Channel {
		return &Channel{channelState: &channelState{
			channelKeys: &channelKeys{recv: receiveState{
				chain:      chain,
				epoch:      vector.Epoch,
				next:       vector.Sequence,
				replaySeen: newReplayWindow(DefaultReplayWindow),
			}},
			recvLive: true,
			recvDir:  directionR2I,
			maxSkip:  DefaultReplayWindow,
		}}
	}
	fixed := decodeKATBytes(t, vector.Record)
	// The epoch word is bytes 2 to 5 of the header and the sequence number
	// bytes 6 to 13. A record that differs in one of the three high bytes of
	// the epoch, the direction bit left as it is, is of another epoch, and
	// one whose sequence number differs in a high byte is far ahead of the
	// next one or behind it.
	for _, c := range []struct {
		name  string
		index int
		add   byte
		want  error
	}{
		{"the first byte of the epoch", 2, 0x02, ErrEpoch},
		{"the second byte of the epoch", 3, 0x01, ErrEpoch},
		{"the third byte of the epoch", 4, 0x01, ErrEpoch},
		{"the first byte of the sequence number, higher", 6, 0x01, ErrTooFarAhead},
		{"the first byte of the sequence number, lower", 6, 0xff, ErrReplay},
		{"the sixth byte of the sequence number, higher", 11, 0x01, ErrTooFarAhead},
		{"the sixth byte of the sequence number, lower", 11, 0xff, ErrReplay},
	} {
		altered := bytes.Clone(fixed)
		altered[c.index] += c.add
		if _, err := newReceiver().Open(altered, callerAAD); !errors.Is(err, c.want) {
			t.Errorf("the record with %s changed: %v, want %v", c.name, err, c.want)
		}
	}
	receiver := newReceiver()
	opened, err := receiver.Open(fixed, callerAAD)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open of the record = %x, %v", opened, err)
	}
	if receiver.recv.next != vector.Sequence+1 || receiver.recv.replaySeen.highest != vector.Sequence || receiver.recv.chain != next {
		t.Fatalf("after the record the receiver expects sequence %d and has seen up to %d; want %d and %d, and the vector's next chain",
			receiver.recv.next, receiver.recv.replaySeen.highest, vector.Sequence+1, vector.Sequence)
	}
	if _, err := receiver.Open(fixed, callerAAD); !errors.Is(err, ErrReplay) {
		t.Fatalf("the record a second time: %v, want ErrReplay", err)
	}
	// Under the IV Go's cryptographic module draws, the same record has the
	// vector's header and length and another IV, and it opens.
	drawn, err := newSender().Seal(plaintext, callerAAD)
	if err != nil {
		t.Fatal(err)
	}
	if len(drawn) != len(fixed) || len(drawn) != len(plaintext)+recordOverhead || !bytes.Equal(drawn[:HeaderSize], fixed[:HeaderSize]) || bytes.Equal(recordIV(drawn), recordIV(fixed)) {
		t.Fatalf("the record under a drawn IV = %x; want the vector's header and length and another IV", drawn)
	}
	if opened, err := newReceiver().Open(drawn, callerAAD); err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open of the record under a drawn IV = %x, %v", opened, err)
	}

	root := decodeKATArray32(t, vector.Root)
	binding := decodeKATArray48(t, file.Binding)
	for _, c := range []struct {
		name      string
		direction byte
		tag, wire string
	}{
		{"initiator", directionI2R, vector.InitiatorConfirmation, vector.InitiatorConfirmationWire},
		{"responder", directionR2I, vector.ResponderConfirmation, vector.ResponderConfirmationWire},
	} {
		tag, err := deriveRekeyConfirmation(&root, binding, vector.Epoch, vector.Attempt, c.direction)
		if err != nil {
			t.Fatal(err)
		}
		assertKATBytes(t, c.name+" confirmation", tag[:], c.tag)
		confirmation := RekeyConfirmation{Epoch: vector.Epoch, Attempt: vector.Attempt, Tag: tag}
		assertKATBytes(t, c.name+" confirmation wire", confirmation.Marshal(), c.wire)
		decoded, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, c.wire))
		if err != nil || decoded != confirmation {
			t.Fatalf("UnmarshalRekeyConfirmation of the %s confirmation = %v, %v", c.name, decoded, err)
		}
	}
	if vector.InitiatorConfirmation == vector.ResponderConfirmation {
		t.Fatal("initiator and responder confirmations are equal")
	}
}

func TestRecordKnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector recordKAT
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	initialRoot := decodeKATArray32(t, vector.InitialRoot)
	binding := decodeKATArray48(t, vector.Binding)
	var rekeySecret [32]byte
	if err := deriveInitialRekeySecret(&initialRoot, binding, &rekeySecret); err != nil {
		t.Fatal(err)
	}
	assertKATBytes(t, "initial rekey secret", rekeySecret[:], vector.InitialRekeySecret)

	// Chain every rekey from the secret carried out of the previous one, so a
	// later link is pinned as an output of an earlier link rather than alone.
	if len(vector.Rekeys) < 2 {
		t.Fatalf("vector has %d rekey links, want a chain of at least 2", len(vector.Rekeys))
	}
	roots := map[uint32][32]byte{0: initialRoot}
	for i, rekey := range vector.Rekeys {
		if rekey.Epoch != uint32(i)+1 {
			t.Fatalf("rekey %d names epoch %d", i, rekey.Epoch)
		}
		input := decodeKATArray32(t, rekey.RekeyInput)
		var root, next [32]byte
		if err := deriveRekeyMaterial(&rekeySecret, &input, binding, rekey.Epoch, &root, &next); err != nil {
			t.Fatal(err)
		}
		assertKATBytes(t, "next rekey secret", next[:], rekey.NextRekeySecret)
		// The intermediate values of the combiner, which deriveRekeyMaterial
		// does not return, recomputed as SPEC.md section 11 writes them.
		trace := referenceCombiner(&rekeySecret, &input, binding, rekey.Epoch)
		for _, value := range []struct {
			name string
			got  [48]byte
			want string
		}{
			{"x", trace.x, rekey.X},
			{"c_q", trace.cq, rekey.CQ},
			{"c_h", trace.ch, rekey.CH},
			{"t_q", trace.tq, rekey.TQ},
			{"t_h", trace.th, rekey.TH},
			{"p", trace.p, rekey.P},
		} {
			assertKATBytes(t, "rekey "+value.name, value.got[:], value.want)
		}
		if trace.epochRoot != root || trace.nextRekeySecret != next {
			t.Fatal("the combiner recomputed from the vector's intermediates does not give deriveRekeyMaterial's outputs")
		}
		// The vector's attempt numbers are neither 0 nor equal to each other
		// or to their epoch, so a derivation that drops or misplaces the
		// attempt field cannot reproduce the tags.
		if rekey.Attempt == 0 || rekey.Attempt == rekey.Epoch || (i > 0 && rekey.Attempt == vector.Rekeys[i-1].Attempt) {
			t.Fatalf("rekey %d names attempt %d", i, rekey.Attempt)
		}
		initiatorTag, err := deriveRekeyConfirmation(&root, binding, rekey.Epoch, rekey.Attempt, directionI2R)
		if err != nil {
			t.Fatal(err)
		}
		assertKATBytes(t, "initiator confirmation", initiatorTag[:], rekey.InitiatorConfirmation)
		responderTag, err := deriveRekeyConfirmation(&root, binding, rekey.Epoch, rekey.Attempt, directionR2I)
		if err != nil {
			t.Fatal(err)
		}
		assertKATBytes(t, "responder confirmation", responderTag[:], rekey.ResponderConfirmation)
		if initiatorTag == responderTag {
			t.Fatal("initiator and responder confirmations are equal")
		}
		confirmation := RekeyConfirmation{Epoch: rekey.Epoch, Attempt: rekey.Attempt, Tag: initiatorTag}
		assertKATBytes(t, "confirmation wire", confirmation.Marshal(), rekey.InitiatorConfirmationWire)
		decoded, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, rekey.InitiatorConfirmationWire))
		if err != nil || decoded != confirmation {
			t.Fatalf("UnmarshalRekeyConfirmation = %v, %v", decoded, err)
		}
		reply := RekeyConfirmation{Epoch: rekey.Epoch, Attempt: rekey.Attempt, Tag: responderTag}
		assertKATBytes(t, "reply wire", reply.Marshal(), rekey.ResponderConfirmationWire)
		decodedReply, err := UnmarshalRekeyConfirmation(decodeKATBytes(t, rekey.ResponderConfirmationWire))
		if err != nil || decodedReply != reply {
			t.Fatalf("UnmarshalRekeyConfirmation of the reply = %v, %v", decodedReply, err)
		}
		if rekey.ResponderConfirmationWire == rekey.InitiatorConfirmationWire {
			t.Fatal("the reply and the confirmation have the same wire encoding")
		}
		roots[rekey.Epoch] = root
		rekeySecret = next
	}
	plaintext := decodeKATBytes(t, vector.Plaintext)
	callerAAD := decodeKATBytes(t, vector.CallerAAD)

	if len(vector.Epochs) != len(roots) {
		t.Fatalf("vector has %d epochs, want %d", len(vector.Epochs), len(roots))
	}
	for _, epoch := range vector.Epochs {
		root, ok := roots[epoch.Epoch]
		if !ok {
			t.Fatalf("unexpected KAT epoch %d", epoch.Epoch)
		}
		assertKATBytes(t, "epoch root", root[:], epoch.Root)
		for _, direction := range []struct {
			name  string
			wire  byte
			label string
			want  recordKATDirection
		}{
			{name: "i2r", wire: directionI2R, label: i2rLabel, want: epoch.I2R},
			{name: "r2i", wire: directionR2I, label: r2iLabel, want: epoch.R2I},
		} {
			t.Run(direction.name+"/epoch="+strconv.FormatUint(uint64(epoch.Epoch), 10), func(t *testing.T) {
				if len(direction.want.Records) < 2 {
					t.Fatalf("vector has %d records, want the ratchet exercised past sequence 0", len(direction.want.Records))
				}
				var chain [32]byte
				if err := expand(&root, direction.label, epoch.Epoch, &chain); err != nil {
					t.Fatal(err)
				}
				assertKATBytes(t, "chain", chain[:], direction.want.Chain)

				sender := &Channel{channelState: &channelState{
					channelKeys: &channelKeys{sendChain: chain},
					sendLive:    true,
					sendDir:     direction.wire,
					sendEpoch:   epoch.Epoch,
				}}
				newReceiver := func() *Channel {
					return &Channel{channelState: &channelState{
						channelKeys: &channelKeys{recv: receiveState{
							chain:      chain,
							epoch:      epoch.Epoch,
							replaySeen: newReplayWindow(DefaultReplayWindow),
						}},
						recvLive: true,
						recvDir:  direction.wire,
						maxSkip:  DefaultReplayWindow,
					}}
				}
				inOrder := newReceiver()
				step := chain
				for i, want := range direction.want.Records {
					if want.Sequence != uint64(i) {
						t.Fatalf("record %d names sequence %d", i, want.Sequence)
					}
					var message, next [32]byte
					ratchetStep(&step, &message, &next)
					assertKATBytes(t, "message key", message[:], want.MessageKey)
					assertKATBytes(t, "next chain", next[:], want.NextChain)
					step = next

					h := header(direction.wire, epoch.Epoch, want.Sequence)
					assertKATBytes(t, "header", h[:], want.Header)
					effective, err := effectiveAAD(h[:], callerAAD)
					if err != nil {
						t.Fatal(err)
					}
					assertKATBytes(t, "effective AAD", effective, want.EffectiveAAD)

					assertKATBytes(t, "IV in the record", recordIV(decodeKATBytes(t, want.Record)), want.IV)
					var record []byte
					sealUnderIV(t, decodeKATBytes(t, want.IV), func() { record, err = sender.Seal(plaintext, callerAAD) })
					if err != nil {
						t.Fatal(err)
					}
					assertKATBytes(t, "record", record, want.Record)
					opened, err := inOrder.Open(decodeKATBytes(t, want.Record), callerAAD)
					if err != nil || !bytes.Equal(opened, plaintext) {
						t.Fatalf("in-order open of sequence %d = %x, %v", want.Sequence, opened, err)
					}
				}

				// The same fixed records must also open newest first, through
				// the skipped-key path.
				reversed := newReceiver()
				for i := len(direction.want.Records) - 1; i >= 0; i-- {
					want := direction.want.Records[i]
					opened, err := reversed.Open(decodeKATBytes(t, want.Record), callerAAD)
					if err != nil || !bytes.Equal(opened, plaintext) {
						t.Fatalf("reverse-order open of sequence %d = %x, %v", want.Sequence, opened, err)
					}
				}
			})
		}
	}
}

func decodeKATArray32(t *testing.T, encoded string) [32]byte {
	t.Helper()
	decoded := decodeKATBytes(t, encoded)
	if len(decoded) != 32 {
		t.Fatalf("value is %d bytes, want 32", len(decoded))
	}
	var out [32]byte
	copy(out[:], decoded)
	return out
}

func decodeKATArray48(t *testing.T, encoded string) [48]byte {
	t.Helper()
	decoded := decodeKATBytes(t, encoded)
	if len(decoded) != 48 {
		t.Fatalf("value is %d bytes, want 48", len(decoded))
	}
	var out [48]byte
	copy(out[:], decoded)
	return out
}

func decodeKATBytes(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func assertKATBytes(t *testing.T, name string, got []byte, encodedWant string) {
	t.Helper()
	want := decodeKATBytes(t, encodedWant)
	if !bytes.Equal(got, want) {
		t.Fatalf("%s = %x, want %x", name, got, want)
	}
}
