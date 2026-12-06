// SPDX-License-Identifier: Apache-2.0

// The survey reads the stack as ratchet_stack_test.go's scans do, and
// builds where those build.

//go:build (amd64 || 386) && !race && !asan && !msan

package record

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding"
	"encoding/binary"
	"math/bits"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// residueSurveyAllCalls is the most runs for which the survey scans every
// call it follows; above it, it scans StageRekey and AddRekeyCandidate
// alone.
const residueSurveyAllCalls = 100

// The 80 round constants of SHA-384 (FIPS 180-4, section 4.2.3).
var roundConstants = [80]uint64{
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}

// schedule returns the SHA-384 message schedule of one known HMAC pad.
func schedule(block []byte) (w [80]uint64) {
	for i := range 16 {
		w[i] = binary.BigEndian.Uint64(block[8*i:])
	}
	for i := 16; i < len(w); i++ {
		x, y := w[i-15], w[i-2]
		s0 := bits.RotateLeft64(x, -1) ^ bits.RotateLeft64(x, -8) ^ (x >> 7)
		s1 := bits.RotateLeft64(y, -19) ^ bits.RotateLeft64(y, -61) ^ (y >> 6)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	return w
}

type padResidue struct {
	BE, LE, WK   [80][8]byte
	midBE, midLE [64]byte
}

func knownPad(t *testing.T, key []byte, pad byte) padResidue {
	t.Helper()
	var block [sha512.BlockSize]byte
	for i := range block {
		block[i] = pad
	}
	for i, b := range key {
		block[i] ^= b
	}
	var p padResidue
	for i, w := range schedule(block[:]) {
		binary.BigEndian.PutUint64(p.BE[i][:], w)
		binary.LittleEndian.PutUint64(p.LE[i][:], w)
		binary.LittleEndian.PutUint64(p.WK[i][:], w+roundConstants[i])
	}
	h := sha512.New384()
	h.Write(block[:])
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copy(p.midBE[:], state[4:4+len(p.midBE)])
	for i := range 8 {
		binary.LittleEndian.PutUint64(p.midLE[8*i:], binary.BigEndian.Uint64(p.midBE[8*i:]))
	}
	clear(block[:])
	clear(state)
	return p
}

type residueControl struct {
	key   [48]byte
	outer padResidue
}

// plantResidueControl leaves c at the low end of a local array of its own,
// below where the frames of a call made after it reach.
//
//go:noinline
func plantResidueControl(c *residueControl) {
	var local [plantedDepth / 8]uint64
	p := (*residueControl)(unsafe.Pointer(&local[0]))
	*p = *c
	b := (*[unsafe.Sizeof(residueControl{})]byte)(unsafe.Pointer(&local[0]))
	for i := range b {
		deadStackSink ^= b[i]
	}
}

// scanResidueAfter plants c, makes the call run, and copies into dst, each
// byte complemented, the bytes below a local of its own.
//
//go:noinline
func scanResidueAfter(c *residueControl, run func(), dst []byte) {
	var marker [16]byte
	marker[0] = 1
	plantResidueControl(c)
	run()
	for i := range dst {
		dst[i] = ^*(*byte)(unsafe.Add(unsafe.Pointer(&marker), i-len(dst)))
	}
}

// dumpWords contains the complemented scan's eight-byte windows.
type dumpWords map[[8]byte]bool

func residueScan(t *testing.T, run func()) (dump []byte, words dumpWords, found bool) {
	t.Helper()
	var control residueControl
	if _, err := rand.Read(control.key[:]); err != nil {
		t.Fatal(err)
	}
	control.outer = knownPad(t, control.key[:], 0x5c)
	dump = make([]byte, deadStackWindow)
	done := make(chan struct{})
	go func() {
		defer close(done)
		growStack(64)
		scanResidueAfter(&control, run, dump)
	}()
	<-done
	words = make(dumpWords, len(dump))
	for i := 0; i+8 <= len(dump); i++ {
		var w [8]byte
		for j := range w {
			w[j] = ^dump[i+j]
		}
		words[w] = true
	}
	found = bytes.Contains(dump, complementBytes(control.key[:])) &&
		bytes.Contains(dump, complementBytes(control.outer.midBE[:])) &&
		bytes.Contains(dump, complementBytes(control.outer.midLE[:]))
	for i := range 80 {
		found = found && words[control.outer.BE[i]] && words[control.outer.LE[i]] && words[control.outer.WK[i]]
	}
	return dump, words, found
}

type residueKey struct {
	name string
	key  []byte
}
type residueSurvey struct {
	t             *testing.T
	build         string
	passed, scans int
}

func newResidueSurvey(t *testing.T) *residueSurvey {
	return &residueSurvey{t: t, build: residueBuild()}
}

// Compare only with known values belonging to this test run. A schedule
// match is a measurement of one representation in this build.
func (s *residueSurvey) add(call string, run int, dump []byte, words dumpWords, found bool, keys []residueKey) {
	s.scans++
	if !found {
		s.t.Logf("control missing for %s run %d", call, run)
		return
	}
	s.passed++
	for _, k := range keys {
		whole := bytes.Contains(dump, complementBytes(k.key))
		for _, c := range []byte{0x36, 0x5c} {
			p := knownPad(s.t, k.key, c)
			var hits []int
			for i := range 80 {
				if i >= len(k.key)/8 && i < 16 {
					continue
				}
				if words[p.BE[i]] || words[p.LE[i]] || words[p.WK[i]] {
					hits = append(hits, i)
				}
			}
			midBE := bytes.Contains(dump, complementBytes(p.midBE[:]))
			midLE := bytes.Contains(dump, complementBytes(p.midLE[:]))
			s.t.Logf("RESIDUE build=%s call=%s run=%d value=%s pad=%02x whole=%t midBE=%t midLE=%t schedule=%v", s.build, call, run, k.name, c, whole, midBE, midLE, hits)
		}
	}
}

func (s *residueSurvey) report() {
	s.t.Logf("%d of %d scans contained every positive control", s.passed, s.scans)
}

// residueBuild names the build a survey ran in: the Go release, the
// architecture, the build tags and GODEBUG.
func residueBuild() string {
	tags := "-"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-tags" && s.Value != "" {
				tags = s.Value
			}
		}
	}
	godebug := os.Getenv("GODEBUG")
	if godebug == "" {
		godebug = "-"
	}
	return strings.Join([]string{runtime.Version(), runtime.GOARCH, tags, godebug}, "/")
}

// capturedRekeyInput is the rekey input the survey's wrapper of the seam
// copied out of a call it does not scan.
var capturedRekeyInput [32]byte

// captureRekeyInput runs call with the seam wrapped so that the rekey
// input it consumes is copied into capturedRekeyInput.
func captureRekeyInput(t *testing.T, call func() error) [32]byte {
	t.Helper()
	consume := linkseam.ConsumeRekeyInput
	defer func() { linkseam.ConsumeRekeyInput = consume }()
	linkseam.ConsumeRekeyInput = func(session any, input *[32]byte) error {
		err := consume(session, input)
		if err == nil {
			capturedRekeyInput = *input
		}
		return err
	}
	clear(capturedRekeyInput[:])
	if err := call(); err != nil {
		t.Fatal(err)
	}
	input := capturedRekeyInput
	clear(capturedRekeyInput[:])
	return input
}

// combinerKeys returns the values of one run of the rekey combiner by the
// names the survey's lines give them.
func combinerKeys(carried, input *[32]byte, tr *combinerTrace) []residueKey {
	return []residueKey{
		{"Q", carried[:]}, {"H", input[:]}, {"C_Q", tr.cq[:]}, {"C_H", tr.ch[:]},
		{"T_Q", tr.tq[:]}, {"T_H", tr.th[:]}, {"P", tr.p[:]},
		{"EpochRoot", tr.epochRoot[:]}, {"RekeySecret", tr.nextRekeySecret[:]},
	}
}

// surveyChannelSetup scans NewChannel, for the first rekey secret it
// derives, and a Link responder's AcceptHandshake, for the next sending
// chain key and the first rekey secret of the channel it answers.
func surveyChannelSetup(t *testing.T, s *residueSurvey, run int) {
	t.Helper()
	aSession, bSession := testSessions(t)
	var c *Channel
	var err error
	dump, words, found := residueScan(t, func() { c, err = NewChannel(aSession, ChannelOptions{}) })
	if err != nil {
		t.Fatal(err)
	}
	first := c.rekeySecret
	firstSend, firstRecv := c.sendChain, c.recv.chain
	// The record root, as the peer's Session of the same handshake exports
	// it; the chains derived from it must be the Channel's.
	var root0 [32]byte
	if err := linkseam.ConsumeRecordRoot(bSession, &root0); err != nil {
		t.Fatal(err)
	}
	var checkSend, checkRecv [32]byte
	if err := deriveChains(&root0, c.role, initialEpoch, &checkSend, &checkRecv); err != nil || checkSend != firstSend || checkRecv != firstRecv {
		t.Fatal("the record root taken from the peer's Session does not give the Channel's chains")
	}
	s.add("NewChannel", run, dump, words, found, []residueKey{{"RekeySecret0", first[:]}, {"EpochRoot0", root0[:]}, {"SendChain", firstSend[:]}, {"RecvChain", firstRecv[:]}})
	clear(first[:])
	clear(root0[:])
	clear(firstSend[:])
	clear(firstRecv[:])
	clear(checkSend[:])
	clear(checkRecv[:])
	c.Zero()

	p := newRefusalPair(t)
	now := linkStart
	p.tick(p.b, now)
	initiatorSession, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(now, initiatorSession, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.b.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
		t.Fatal(err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	var out LinkOutput
	dump, words, found = residueScan(t, func() { out, _, err = p.b.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext) })
	if err != nil || len(out.Send) != 1 {
		t.Fatalf("AcceptHandshake: %v, %d frames", err, len(out.Send))
	}
	var send, recv, rekey [32]byte
	withLock(p.b, func() {
		ch := p.b.candidates[len(p.b.candidates)-1].drv.ch
		send, recv, rekey = ch.sendChain, ch.recv.chain, ch.rekeySecret
	})
	// The Link root kept by the initiator's attempt, and the channel's root
	// under the salt the answer carries in clear; the chains derived from that
	// root must be the responder's and the initiator's.
	var linkRoot [32]byte
	withLock(p.a, func() { linkRoot = p.a.attempt.base.key })
	salt := out.Send[0][ChannelTagSize+1 : ChannelTagSize+1+linkSaltSize]
	info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
	if err != nil {
		t.Fatal(err)
	}
	var saltedRoot [32]byte
	hkdfSHA384(&linkRoot, info, &saltedRoot)
	// The answer has stepped the sending chain once; the receiving chain is
	// still the one derived from the root.
	if err := deriveChains(&saltedRoot, ake.RoleResponder, initialEpoch, &checkSend, &checkRecv); err != nil || checkRecv != recv {
		t.Fatal("the channel root recomputed from the Link root and the salt does not give the channel's chains")
	}
	s.add("AcceptHandshake", run, dump, words, found, []residueKey{{"NextSendChain", send[:]}, {"RekeySecret0", rekey[:]},
		{"EpochRoot0", saltedRoot[:]}, {"LinkRoot", linkRoot[:]}, {"RecvChain", recv[:]}, {"SendChain0", checkSend[:]}})

	var received LinkOutput
	receivedDump, receivedWords, receivedFound := residueScan(t, func() {
		received, err = p.a.Receive(now, out.Send[0])
	})
	if err != nil || received.Dropped != nil || len(received.Send) != 1 {
		t.Fatalf("Receive answer: %v, dropped %v, %d frames", err, received.Dropped, len(received.Send))
	}
	var initiatorSend, initiatorRecv, initiatorRekey [32]byte
	withLock(p.a, func() {
		ch := p.a.attempt.ch.drv.ch
		initiatorSend, initiatorRecv, initiatorRekey = ch.sendChain, ch.recv.chain, ch.rekeySecret
	})
	if err := deriveChains(&saltedRoot, ake.RoleInitiator, initialEpoch, &checkSend, &checkRecv); err != nil {
		t.Fatal(err)
	}
	initialSend, initialRecv := checkSend, checkRecv
	var message [32]byte
	ratchetStep(&checkSend, &message, &checkSend)
	clear(message[:])
	ratchetStep(&checkRecv, &message, &checkRecv)
	clear(message[:])
	if checkSend != initiatorSend || checkRecv != initiatorRecv {
		t.Fatal("the channel root recomputed from the answer does not give the initiator's stepped chains")
	}
	s.add("ReceiveAnswer", run, receivedDump, receivedWords, receivedFound, []residueKey{
		{"EpochRoot0", saltedRoot[:]}, {"LinkRoot", linkRoot[:]}, {"RekeySecret0", initiatorRekey[:]},
		{"SendChain0", initialSend[:]}, {"RecvChain0", initialRecv[:]},
		{"NextSendChain", initiatorSend[:]}, {"NextRecvChain", initiatorRecv[:]},
	})
	clear(send[:])
	clear(recv[:])
	clear(rekey[:])
	clear(initiatorSend[:])
	clear(initiatorRecv[:])
	clear(initiatorRekey[:])
	clear(initialSend[:])
	clear(initialRecv[:])
	clear(linkRoot[:])
	clear(saltedRoot[:])
	clear(checkSend[:])
	clear(checkRecv[:])
	p.a.Zero()
	p.b.Zero()
}

// TestRekeyResidueSurvey measures what the steps of a rekey, and the calls
// that set a channel up, leave on the stack below their caller of the
// values of the rekey combiner and of the last keys those calls derive.
// For each known value it searches for its bytes, the midstate after each
// HMAC pad block, and that block's key-dependent schedule words in both
// byte orders and with the round constant added in little-endian order.
// Each scan first plants positive controls for those representations below
// the call. It reports how many scans found them all. AKE_SCAN_RUNS
// gives the number of runs, and holds nothing: it is a measurement. Up to
// 100 runs it scans StageRekey, AddRekeyCandidate, AcceptRekeyConfirmation,
// the ActivateRekey of each end, NewChannel, a Link responder's
// AcceptHandshake and its initiator's Receive of the answer; above that,
// StageRekey and AddRekeyCandidate alone. The
// rekey input of the scanned StageRekey is copied out of the responder's
// AddRekeyCandidate of the same handshake, which is not scanned;
// AddRekeyCandidate is scanned on a second candidate, whose initiator's
// Session gives its rekey input. The garbage collector is off during the
// scans.
func TestRekeyResidueSurvey(t *testing.T) {
	runs, err := strconv.Atoi(os.Getenv("AKE_SCAN_RUNS"))
	if err != nil || runs <= 0 {
		t.Log("AKE_SCAN_RUNS unset: no survey")
		return
	}
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	all := runs <= residueSurveyAllCalls
	s := newResidueSurvey(t)
	for run := range runs {
		runtime.GC()
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		fa, fb := testSessions(t)
		carried := a.rekeySecret

		var confirmation, reply RekeyConfirmation
		var err error
		staged, stagedWords, stagedFound := residueScan(t, func() { confirmation, err = a.StageRekey(fa) })
		if err != nil {
			t.Fatal(err)
		}
		input := captureRekeyInput(t, func() error { return b.AddRekeyCandidate(fb) })
		tr := referenceCombiner(&carried, &input, a.binding, 1)
		if tr.epochRoot != b.candidates[0].root {
			t.Fatal("the combiner recomputed for the scanned StageRekey does not give the candidate's epoch root")
		}
		stagedSend, stagedRecv := a.pendingSend, a.pendingRecv.chain
		chainKeys := []residueKey{{"SendChainI", stagedSend[:]}, {"RecvChainI", stagedRecv[:]}}
		s.add("StageRekey", run, staged, stagedWords, stagedFound, append(combinerKeys(&carried, &input, &tr), chainKeys...))

		ga, gb := testSessions(t)
		carriedB := b.rekeySecret
		added, addedWords, addedFound := residueScan(t, func() { err = b.AddRekeyCandidate(gb) })
		if err != nil {
			t.Fatal(err)
		}
		var other [32]byte
		if err := linkseam.ConsumeRekeyInput(ga, &other); err != nil {
			t.Fatal(err)
		}
		otherTrace := referenceCombiner(&carriedB, &other, b.binding, 1)
		if otherTrace.epochRoot != b.candidates[1].root {
			t.Fatal("the combiner recomputed for the scanned AddRekeyCandidate does not give its candidate's epoch root")
		}
		candidateSend := b.candidates[1].send
		candidateRecv := b.candidates[1].receive
		s.add("AddRekeyCandidate", run, added, addedWords, addedFound,
			append(combinerKeys(&carriedB, &other, &otherTrace), residueKey{"SendChain", candidateSend[:]}, residueKey{"RecvChain", candidateRecv[:]}))

		if all {
			surveyChannelSetup(t, s, run)
			var record []byte
			for _, step := range []struct {
				call string
				scan bool
				run  func()
			}{
				{"AcceptRekeyConfirmation", true, func() { reply, err = b.AcceptRekeyConfirmation(confirmation) }},
				{"VerifyRekeyConfirmation", false, func() { err = a.VerifyRekeyConfirmation(reply) }},
				{"ActivateRekey/initiator", true, func() { _, err = a.ActivateRekey() }},
				{"Seal", false, func() { record, err = a.Seal([]byte("first record of the new epoch"), nil) }},
				{"Open", false, func() { _, err = b.Open(record, nil) }},
				{"ActivateRekey/responder", true, func() { _, err = b.ActivateRekey() }},
			} {
				if !step.scan {
					step.run()
					if err != nil {
						t.Fatalf("%s: %v", step.call, err)
					}
					continue
				}
				dump, words, found := residueScan(t, step.run)
				if err != nil {
					t.Fatalf("%s: %v", step.call, err)
				}
				s.add(step.call, run, dump, words, found, append(combinerKeys(&carried, &input, &tr), chainKeys...))
			}
		}
		clear(carried[:])
		clear(carriedB[:])
		clear(input[:])
		clear(other[:])
		clear(candidateSend[:])
		clear(candidateRecv[:])
		clear(stagedSend[:])
		clear(stagedRecv[:])
		a.Zero()
		b.Zero()
	}
	s.report()
}
