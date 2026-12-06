// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"testing/synctest"
	"unicode/utf8"

	"edo.dev/ake"
)

const (
	clusterStatementContext = "ake-reference-cluster-statements-v1"
	clusterStatementScope   = "example-cluster-7/control-v1"
	clusterStatementLabel   = "ake-reference-cluster-statement-input-v1"
	statementGenerationSize = 8
	statementBusinessSize   = 4
	maxStatementBusinessID  = 255
)

var (
	errClusterStatementReplay           = errors.New("reference: cluster statement replay")
	errClusterStatementBusinessConflict = errors.New("reference: cluster statement business conflict")
	errClusterStatementKeyUnavailable   = errors.New("reference: cluster statement key unavailable")
)

type clusterStatementPosition struct {
	key   ake.StatementKeyID
	index uint32
}

type openedClusterStatement struct {
	receiver   *clusterStatementMember
	sender     string
	groupEpoch string
	payload    []byte
}

// verifiedClusterStatement is cryptographic evidence, not an applied business
// effect. It stays bound to the member that authenticated the outer group
// message, so another receiver cannot apply handed-off plaintext. The strings
// hold the exact statement and signature bytes, including arbitrary binary data.
type verifiedClusterStatement struct {
	receiver   *clusterStatementMember
	sender     string
	groupEpoch string
	businessID string
	keyID      ake.StatementKeyID
	generation uint64
	index      uint32
	statement  string
	signature  string
}

func (v *verifiedClusterStatement) Sender() string            { return v.sender }
func (v *verifiedClusterStatement) BusinessID() string        { return v.businessID }
func (v *verifiedClusterStatement) KeyID() ake.StatementKeyID { return v.keyID }
func (v *verifiedClusterStatement) Generation() uint64        { return v.generation }
func (v *verifiedClusterStatement) Index() uint32             { return v.index }
func (v *verifiedClusterStatement) Statement() []byte         { return []byte(v.statement) }

type clusterStatementAcceptance struct {
	position  clusterStatementPosition
	statement []byte
}

type archivedStatementGeneration struct {
	certificate   []byte
	operation     ake.StatementOperationID
	intent        []byte
	authorization []byte
	key           *ake.VerifiedStatementKey
}

type pendingStatementSuccessor struct {
	certificate []byte
	operation   ake.StatementOperationID
	intent      []byte
}

// statementPublicArchive is the example's stand-in for durable, replicated
// public transition evidence. It outlives private signer state and receipts.
type statementPublicArchive struct {
	lineages map[string][]archivedStatementGeneration
	pending  map[string]pendingStatementSuccessor
}

func newStatementPublicArchive() *statementPublicArchive {
	return &statementPublicArchive{
		lineages: make(map[string][]archivedStatementGeneration),
		pending:  make(map[string]pendingStatementSuccessor),
	}
}

func (a *statementPublicArchive) recordInitial(sender string, expected ake.PublicIdentity, certificate *ake.StatementKeyCertificate) error {
	encoded, err := certificate.Marshal()
	if err != nil {
		return err
	}
	key, err := ake.VerifyStatementKey(certificate, expected, clusterStatementContext, clusterStatementScope)
	if err != nil {
		return err
	}
	lineage := a.lineages[sender]
	if len(lineage) != 0 {
		if slices.Equal(lineage[0].certificate, encoded) && lineage[0].key.ID() == key.ID() {
			return nil
		}
		return fmt.Errorf("%w: different statement root archived for member %q", ake.ErrStatementConflict, sender)
	}
	a.lineages[sender] = []archivedStatementGeneration{{certificate: slices.Clone(encoded), key: key}}
	return nil
}

func (a *statementPublicArchive) stageSuccessor(sender string, operation ake.StatementOperationID, certificate *ake.StatementKeyCertificate, candidate *ake.VerifiedStatementKey) error {
	if operation == (ake.StatementOperationID{}) {
		return fmt.Errorf("%w: zero statement successor operation", ake.ErrUsage)
	}
	if candidate == nil {
		return fmt.Errorf("%w: nil verified statement successor", ake.ErrUsage)
	}
	encoded, err := certificate.Marshal()
	if err != nil {
		return err
	}
	verified, err := ake.VerifyPinnedStatementKey(certificate, candidate.Pin())
	if err != nil {
		return err
	}
	if verified.ID() != candidate.ID() {
		return ake.ErrKeyMismatch
	}
	lineage := a.lineages[sender]
	if len(lineage) == 0 || certificate.Generation == 0 {
		return fmt.Errorf("%w: successor is not the next archived generation", ake.ErrStatementState)
	}
	if certificate.Generation < uint64(len(lineage)) {
		record := lineage[certificate.Generation]
		if record.operation == operation && record.key != nil && record.key.ID() == candidate.ID() && slices.Equal(record.certificate, encoded) && slices.Equal(record.intent, encoded) {
			return nil
		}
		return fmt.Errorf("%w: different statement successor is already archived", ake.ErrStatementConflict)
	}
	head := lineage[len(lineage)-1].key
	if head == nil || certificate.Generation != uint64(len(lineage)) || certificate.Identity != head.Identity() || certificate.Context != head.Context() || certificate.Scope != head.Scope() || certificate.Predecessor != head.ID() {
		return fmt.Errorf("%w: successor is not the next archived generation", ake.ErrStatementState)
	}
	intent := slices.Clone(encoded)
	if pending, ok := a.pending[sender]; ok {
		if pending.operation == operation && slices.Equal(pending.certificate, encoded) && slices.Equal(pending.intent, intent) {
			return nil
		}
		return fmt.Errorf("%w: different statement successor is already pending", ake.ErrStatementConflict)
	}
	a.pending[sender] = pendingStatementSuccessor{certificate: slices.Clone(encoded), operation: operation, intent: intent}
	return nil
}

func (a *statementPublicArchive) authorizeSuccessor(sender string, operation ake.StatementOperationID, certificate *ake.StatementKeyCertificate, authorization []byte) error {
	encoded, err := certificate.Marshal()
	if err != nil {
		return err
	}
	lineage := a.lineages[sender]
	if len(lineage) == 0 || certificate.Generation == 0 {
		return fmt.Errorf("%w: statement lineage is not archived", ake.ErrStatementState)
	}
	if certificate.Generation < uint64(len(lineage)) {
		record := lineage[certificate.Generation]
		if record.operation == operation && slices.Equal(record.certificate, encoded) && slices.Equal(record.intent, encoded) && slices.Equal(record.authorization, authorization) {
			return nil
		}
		return fmt.Errorf("%w: different successor authorization", ake.ErrStatementConflict)
	}
	pending, ok := a.pending[sender]
	if !ok || pending.operation != operation || !slices.Equal(pending.certificate, encoded) || !slices.Equal(pending.intent, encoded) {
		return fmt.Errorf("%w: successor does not match the archived transition intent", ake.ErrStatementConflict)
	}
	head := lineage[len(lineage)-1].key
	if head == nil {
		return fmt.Errorf("%w: statement archive has no verified head", ake.ErrStatementState)
	}
	next, err := ake.VerifyStatementSuccessor(head, certificate, authorization)
	if err != nil {
		return err
	}
	a.lineages[sender] = append(lineage, archivedStatementGeneration{
		certificate:   slices.Clone(encoded),
		operation:     operation,
		intent:        slices.Clone(pending.intent),
		authorization: slices.Clone(authorization),
		key:           next,
	})
	delete(a.pending, sender)
	return nil
}

func (a *statementPublicArchive) install(sender string, receiver *clusterStatementMember) error {
	lineage := a.lineages[sender]
	if len(lineage) == 0 {
		return fmt.Errorf("%w: statement lineage is not archived", ake.ErrStatementState)
	}
	originalKeys := receiver.keys
	workingKeys := make(map[string]map[uint64]*ake.VerifiedStatementKey, len(originalKeys))
	for member, generations := range originalKeys {
		workingKeys[member] = generations
	}
	before, existed := originalKeys[sender]
	working := make(map[uint64]*ake.VerifiedStatementKey, len(before))
	for generation, key := range before {
		working[generation] = key
	}
	if existed {
		workingKeys[sender] = working
	} else {
		delete(workingKeys, sender)
	}
	receiver.keys = workingKeys
	rollback := func() {
		receiver.keys = originalKeys
	}
	root, err := ake.UnmarshalStatementKeyCertificate(slices.Clone(lineage[0].certificate))
	if err != nil {
		rollback()
		return err
	}
	if err := receiver.installInitial(sender, root); err != nil {
		rollback()
		return err
	}
	rootRecord := lineage[0]
	if rootRecord.key == nil || rootRecord.key.Generation() != 0 {
		rollback()
		return fmt.Errorf("%w: archived root has no verified generation-zero key", ake.ErrStatementState)
	}
	if installed := receiver.keys[sender][0]; installed == nil || installed.ID() != rootRecord.key.ID() {
		rollback()
		return fmt.Errorf("%w: archived root does not match its verified key", ake.ErrStatementState)
	}
	for generation := 1; generation < len(lineage); generation++ {
		record := lineage[generation]
		if len(record.authorization) == 0 {
			rollback()
			return fmt.Errorf("%w: generation %d has no archived authorization", ake.ErrStatementState, generation)
		}
		certificate, err := ake.UnmarshalStatementKeyCertificate(slices.Clone(record.certificate))
		if err != nil {
			rollback()
			return err
		}
		if certificate.Generation != uint64(generation) || record.key == nil || record.key.Generation() != uint64(generation) {
			rollback()
			return fmt.Errorf("%w: archived generation %d is out of sequence", ake.ErrStatementState, generation)
		}
		if err := receiver.installSuccessor(sender, certificate, slices.Clone(record.authorization)); err != nil {
			rollback()
			return err
		}
		if installed := receiver.keys[sender][uint64(generation)]; installed == nil || installed.ID() != record.key.ID() {
			rollback()
			return fmt.Errorf("%w: archived generation %d does not match its verified key", ake.ErrStatementState, generation)
		}
	}
	return nil
}

type statementReceiptReader interface {
	lookupReceipt(context.Context, ake.StatementKeyID, ake.StatementOperationID) ([]byte, bool, error)
}

// clusterStatementMember keeps the signing state separate from Party. That is
// intentional: statement signing is optional, unavailable in FIPS 140-only
// mode, and has a durable lifecycle of its own in a real deployment.
type clusterStatementMember struct {
	party         *Party
	cluster       *Cluster
	archive       *statementPublicArchive
	provisioning  *ake.StatementProvisioning
	signer        *ake.StatementSigner
	activeKey     *ake.VerifiedStatementKey
	activeBackend ake.StatementBackend
	certificate   *ake.StatementKeyCertificate
	receipts      map[ake.StatementKeyID]statementReceiptReader
	keys          map[string]map[uint64]*ake.VerifiedStatementKey
	seen          map[clusterStatementPosition]string
	business      map[string]clusterStatementAcceptance
	effects       map[string][]byte
	committing    bool
}

func newClusterStatementMember(ctx context.Context, cluster *Cluster, party *Party) (*clusterStatementMember, error) {
	return newClusterStatementMemberWithBackend(ctx, cluster, party, newStatementBackend())
}

func newClusterStatementMemberWithBackend(ctx context.Context, cluster *Cluster, party *Party, backend ake.StatementBackend) (*clusterStatementMember, error) {
	if ctx == nil {
		return nil, fmt.Errorf("reference: statement context is required")
	}
	if err := party.checkOpen(); err != nil {
		return nil, err
	}
	receipts, ok := backend.(statementReceiptReader)
	if !ok {
		return nil, fmt.Errorf("%w: statement backend needs receipt-only recovery", ake.ErrUsage)
	}
	provisioning, err := ake.PrepareStatementKey(party.identity, ake.StatementKeyParams{
		Context: clusterStatementContext,
		Scope:   clusterStatementScope,
	}, backend)
	if err != nil {
		return nil, err
	}
	defer provisioning.Zero()
	certificate := provisioning.Certificate()
	signer, err := provisioning.Publish(ctx)
	if err != nil {
		abortErr := provisioning.Abort(context.WithoutCancel(ctx))
		if abortErr == nil {
			return nil, err
		}
		return &clusterStatementMember{party: party, cluster: cluster, provisioning: provisioning}, errors.Join(err, abortErr)
	}
	return &clusterStatementMember{
		party:         party,
		cluster:       cluster,
		signer:        signer,
		activeKey:     signer.Key(),
		activeBackend: backend,
		certificate:   certificate,
		receipts:      map[ake.StatementKeyID]statementReceiptReader{signer.Key().ID(): receipts},
		keys:          make(map[string]map[uint64]*ake.VerifiedStatementKey),
		seen:          make(map[clusterStatementPosition]string),
		business:      make(map[string]clusterStatementAcceptance),
		effects:       make(map[string][]byte),
	}, nil
}

func (m *clusterStatementMember) installInitial(senderID string, certificate *ake.StatementKeyCertificate) error {
	if err := m.party.checkOpen(); err != nil {
		return err
	}
	var expected ake.PublicIdentity
	var err error
	if m.party.ID == senderID {
		expected = m.party.PublicIdentity()
	} else {
		expected, err = m.party.trustedIdentity(senderID)
		if err != nil {
			return err
		}
	}
	key, err := ake.VerifyStatementKey(certificate, expected, clusterStatementContext, clusterStatementScope)
	if err != nil {
		return err
	}
	if installed := m.keys[senderID]; installed != nil {
		existing := installed[key.Generation()]
		if existing != nil && existing.ID() == key.ID() {
			return nil
		}
		return fmt.Errorf("%w: statement root for member %q is already pinned", ake.ErrStatementConflict, senderID)
	}
	m.keys[senderID] = map[uint64]*ake.VerifiedStatementKey{key.Generation(): key}
	return nil
}

func (m *clusterStatementMember) installSuccessor(senderID string, certificate *ake.StatementKeyCertificate, authorization []byte) error {
	if err := m.party.checkOpen(); err != nil {
		return err
	}
	byGeneration := m.keys[senderID]
	if len(byGeneration) == 0 {
		return ErrIdentityUnknown
	}
	if certificate == nil || certificate.Generation == 0 {
		return fmt.Errorf("%w: invalid statement successor", ake.ErrUsage)
	}
	predecessor := byGeneration[certificate.Generation-1]
	if predecessor == nil {
		return fmt.Errorf("%w: missing statement predecessor for member %q", ake.ErrStatementState, senderID)
	}
	next, err := ake.VerifyStatementSuccessor(predecessor, certificate, authorization)
	if err != nil {
		return err
	}
	if existing := byGeneration[next.Generation()]; existing != nil {
		if existing.ID() == next.ID() {
			return nil
		}
		return fmt.Errorf("%w: statement generation %d for member %q is already pinned", ake.ErrStatementConflict, next.Generation(), senderID)
	}
	byGeneration[next.Generation()] = next
	return nil
}

func clusterStatementOperation(last byte) (id ake.StatementOperationID) {
	id[len(id)-1] = last
	return id
}

func validClusterStatementBusinessID(businessID string) bool {
	return businessID != "" && len(businessID) <= maxStatementBusinessID && utf8.ValidString(businessID)
}

func clusterStatementInput(sender, groupEpoch, businessID string, statement []byte) []byte {
	out := make([]byte, 0, len(clusterStatementLabel)+4+len(sender)+4+len(groupEpoch)+4+len(businessID)+4+len(statement))
	out = append(out, clusterStatementLabel...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sender)))
	out = append(out, sender...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(groupEpoch)))
	out = append(out, groupEpoch...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(businessID)))
	out = append(out, businessID...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(statement)))
	out = append(out, statement...)
	return out
}

func clusterStatementPayload(generation uint64, businessID string, signature, statement []byte) []byte {
	payload := make([]byte, 0, statementGenerationSize+statementBusinessSize+len(businessID)+len(signature)+len(statement))
	payload = binary.BigEndian.AppendUint64(payload, generation)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(businessID)))
	payload = append(payload, businessID...)
	payload = append(payload, signature...)
	payload = append(payload, statement...)
	return payload
}

func (m *clusterStatementMember) canonicalGroupEpoch() (string, error) {
	if m.cluster == nil || m.cluster.coordinator == "" || m.cluster.committedGroupKeyID == "" {
		return "", fmt.Errorf("reference: cluster has no committed group epoch")
	}
	return m.cluster.committedGroupKeyID, nil
}

func (m *clusterStatementMember) signStatement(ctx context.Context, operation ake.StatementOperationID, keyID ake.StatementKeyID, groupEpoch, businessID string, statement []byte) ([]byte, error) {
	if err := m.party.checkOpen(); err != nil {
		return nil, err
	}
	canonical, err := m.canonicalGroupEpoch()
	if err != nil {
		return nil, err
	}
	if current, ok := m.cluster.Member(m.party.ID); !ok || current != m.party {
		return nil, ErrIdentityUnknown
	}
	if groupEpoch != canonical {
		return nil, fmt.Errorf("reference: statement group epoch is not the cluster's committed epoch")
	}
	if m.party.GroupKeyID() != canonical {
		return nil, fmt.Errorf("reference: statement signer is not on the cluster's committed group epoch")
	}
	if !validClusterStatementBusinessID(businessID) {
		return nil, fmt.Errorf("%w: invalid statement business id", ake.ErrUsage)
	}
	key := m.signer.Key()
	if key == nil || key.ID() != keyID {
		return nil, fmt.Errorf("%w: statement operation belongs to another key", ake.ErrStatementState)
	}
	signedInput := clusterStatementInput(m.party.ID, groupEpoch, businessID, statement)
	return m.signer.SignStatement(ctx, operation, signedInput)
}

func (m *clusterStatementMember) recoverStatementReceipt(ctx context.Context, operation ake.StatementOperationID, keyID ake.StatementKeyID, groupEpoch, businessID string, statement []byte) ([]byte, error) {
	if ctx == nil {
		return nil, ake.ErrUsage
	}
	reader := m.receipts[keyID]
	if reader == nil {
		return nil, fmt.Errorf("%w: statement receipt store is unavailable", ake.ErrStatementState)
	}
	receipt, found, err := reader.lookupReceipt(ctx, keyID, operation)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("%w: statement receipt was not committed", ake.ErrStatementState)
	}
	var key *ake.VerifiedStatementKey
	for _, candidate := range m.keys[m.party.ID] {
		if candidate.ID() == keyID {
			key = candidate
			break
		}
	}
	if key == nil {
		clear(receipt)
		return nil, fmt.Errorf("%w: statement key is not pinned", ake.ErrStatementState)
	}
	if _, err := ake.VerifyStatement(key, clusterStatementInput(m.party.ID, groupEpoch, businessID, statement), receipt); err != nil {
		clear(receipt)
		return nil, err
	}
	return receipt, nil
}

// sealStatement signs before group encryption. GroupSeal supplies
// confidentiality; the independent statement key supplies sender attribution.
func (m *clusterStatementMember) sealStatement(ctx context.Context, operation ake.StatementOperationID, keyID ake.StatementKeyID, groupEpoch, businessID string, statement []byte) (*GroupMessage, error) {
	if groupEpoch != m.party.GroupKeyID() {
		return nil, fmt.Errorf("reference: statement group epoch is no longer current")
	}
	signature, err := m.signStatement(ctx, operation, keyID, groupEpoch, businessID, statement)
	if err != nil {
		return nil, err
	}
	key := m.signer.Key()
	payload := clusterStatementPayload(key.Generation(), businessID, signature, statement)
	return m.party.GroupSeal(payload)
}

func (m *clusterStatementMember) openStatement(message *GroupMessage) (*openedClusterStatement, error) {
	payload, err := m.party.GroupOpen(message)
	if err != nil {
		return nil, err
	}
	return &openedClusterStatement{
		receiver:   m,
		sender:     message.Sender,
		groupEpoch: message.KeyID,
		payload:    payload,
	}, nil
}

// verifyStatement is deliberately separate from openStatement. GroupOpen has
// already consumed its transport replay position; retaining opened lets an
// authentic statement that arrived before its successor certificate be checked
// after that certificate is installed, without reopening the same ciphertext.
// Verification is repeatable and changes no application replay or business
// state. commitStatement is the separate application transaction.
func (m *clusterStatementMember) verifyStatement(opened *openedClusterStatement) (*verifiedClusterStatement, error) {
	if err := m.party.checkOpen(); err != nil {
		return nil, err
	}
	if opened == nil || len(opened.payload) < statementGenerationSize+statementBusinessSize+1+ake.StatementSignatureSize {
		return nil, fmt.Errorf("reference: truncated cluster statement")
	}
	if opened.receiver != m {
		return nil, fmt.Errorf("reference: cluster statement was opened by another receiver")
	}
	generation := binary.BigEndian.Uint64(opened.payload[:statementGenerationSize])
	rawBusinessLen := binary.BigEndian.Uint32(opened.payload[statementGenerationSize : statementGenerationSize+statementBusinessSize])
	if rawBusinessLen == 0 || rawBusinessLen > maxStatementBusinessID {
		return nil, fmt.Errorf("reference: invalid cluster statement business id")
	}
	businessLen := int(rawBusinessLen)
	businessStart := statementGenerationSize + statementBusinessSize
	signatureStart := businessStart + businessLen
	if signatureStart > len(opened.payload)-ake.StatementSignatureSize {
		return nil, fmt.Errorf("reference: invalid cluster statement business id")
	}
	businessID := string(opened.payload[businessStart:signatureStart])
	if !validClusterStatementBusinessID(businessID) {
		return nil, fmt.Errorf("reference: invalid cluster statement business id")
	}
	if m.cluster == nil {
		return nil, fmt.Errorf("reference: statement verifier has no cluster roster")
	}
	_, current := m.cluster.Member(opened.sender)
	if !current {
		return nil, ErrIdentityUnknown
	}
	var expected ake.PublicIdentity
	var err error
	if opened.sender == m.party.ID {
		expected = m.party.PublicIdentity()
	} else {
		expected, err = m.party.trustedIdentity(opened.sender)
		if err != nil {
			return nil, err
		}
	}
	canonical, err := m.canonicalGroupEpoch()
	if err != nil {
		return nil, err
	}
	if opened.groupEpoch != canonical || m.party.GroupKeyID() != canonical {
		return nil, fmt.Errorf("reference: statement is not under the receiver's committed group epoch")
	}
	key := m.keys[opened.sender][generation]
	if key == nil {
		return nil, fmt.Errorf("%w for member %q generation %d", errClusterStatementKeyUnavailable, opened.sender, generation)
	}
	if key.Identity() != expected {
		return nil, ErrIdentityPinMismatch
	}
	signature := opened.payload[signatureStart : signatureStart+ake.StatementSignatureSize]
	statement := opened.payload[signatureStart+ake.StatementSignatureSize:]
	signedInput := clusterStatementInput(opened.sender, opened.groupEpoch, businessID, statement)
	index, err := ake.VerifyStatement(key, signedInput, signature)
	if err != nil {
		return nil, err
	}
	return &verifiedClusterStatement{
		receiver:   m,
		sender:     opened.sender,
		groupEpoch: opened.groupEpoch,
		businessID: businessID,
		keyID:      key.ID(),
		generation: generation,
		index:      index,
		statement:  string(statement),
		signature:  string(signature),
	}, nil
}

func cloneStatementEffects(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for id, value := range in {
		out[id] = slices.Clone(value)
	}
	return out
}

func clearStatementEffects(in map[string][]byte) {
	for id, value := range in {
		clear(value)
		delete(in, id)
	}
}

type statementEffectTransaction struct {
	effects map[string][]byte
}

func (tx *statementEffectTransaction) set(id string, value []byte) {
	replacement := slices.Clone(value)
	clear(tx.effects[id])
	tx.effects[id] = replacement
}

// commitStatement atomically records the authenticated cryptographic position,
// the application business identifier and the illustrative application effect.
// Production code performs the same three writes in one durable transaction.
func (m *clusterStatementMember) commitStatement(verified *verifiedClusterStatement) (bool, error) {
	return m.commitStatementWith(verified, func(tx *statementEffectTransaction, evidence verifiedClusterStatement) error {
		tx.set(evidence.businessID, evidence.Statement())
		return nil
	})
}

func (m *clusterStatementMember) statementCommitKey(verified verifiedClusterStatement) (*ake.VerifiedStatementKey, error) {
	if err := m.party.checkOpen(); err != nil {
		return nil, err
	}
	if verified.receiver != m || !validClusterStatementBusinessID(verified.businessID) {
		return nil, fmt.Errorf("%w: invalid verified statement transaction", ake.ErrUsage)
	}
	canonical, err := m.canonicalGroupEpoch()
	if err != nil {
		return nil, err
	}
	if verified.groupEpoch != canonical || m.party.GroupKeyID() != canonical {
		return nil, fmt.Errorf("reference: verified statement is no longer under the receiver's committed group epoch")
	}
	currentParty, current := m.cluster.Member(m.party.ID)
	if !current || currentParty != m.party {
		return nil, ErrIdentityUnknown
	}
	senderParty, current := m.cluster.Member(verified.sender)
	if !current || senderParty == nil {
		return nil, ErrIdentityUnknown
	}
	var expected ake.PublicIdentity
	if verified.sender == m.party.ID {
		expected = m.party.PublicIdentity()
	} else {
		expected, err = m.party.trustedIdentity(verified.sender)
		if err != nil {
			return nil, err
		}
	}
	key := m.keys[verified.sender][verified.generation]
	if key == nil || key.ID() != verified.keyID || key.Identity() != expected {
		return nil, ErrIdentityPinMismatch
	}
	return key, nil
}

func (m *clusterStatementMember) commitStatementWith(verified *verifiedClusterStatement, apply func(*statementEffectTransaction, verifiedClusterStatement) error) (bool, error) {
	if verified == nil || apply == nil {
		return false, fmt.Errorf("%w: nil statement evidence or application transaction", ake.ErrUsage)
	}
	// Authenticate a value snapshot before dispatch. The signed bytes and
	// signature are strings, so a callback cannot edit their backing storage.
	// A custom callback chooses its own effects and receives its own copy of
	// the evidence used for the business decision.
	evidence := *verified
	key, err := m.statementCommitKey(evidence)
	if err != nil {
		return false, err
	}
	input := clusterStatementInput(evidence.sender, evidence.groupEpoch, evidence.businessID, evidence.Statement())
	index, err := ake.VerifyStatement(key, input, []byte(evidence.signature))
	if err != nil {
		return false, err
	}
	if index != evidence.index {
		return false, ake.ErrInvalidSignature
	}
	position := clusterStatementPosition{key: key.ID(), index: index}
	businessID := evidence.businessID
	if existing, ok := m.business[businessID]; ok {
		if existing.position == position && string(existing.statement) == evidence.statement {
			return false, nil
		}
		return false, errClusterStatementBusinessConflict
	}
	if _, ok := m.seen[position]; ok {
		return false, errClusterStatementReplay
	}
	if m.committing {
		return false, ake.ErrStatementBusy
	}
	m.committing = true
	defer func() { m.committing = false }()
	nextEffects := cloneStatementEffects(m.effects)
	defer clearStatementEffects(nextEffects)
	tx := &statementEffectTransaction{effects: nextEffects}
	if err := apply(tx, evidence); err != nil {
		return false, err
	}
	if _, err := m.statementCommitKey(evidence); err != nil {
		return false, err
	}
	committedEffects := cloneStatementEffects(nextEffects)
	oldEffects := m.effects
	m.effects = committedEffects
	clearStatementEffects(oldEffects)
	m.seen[position] = businessID
	m.business[businessID] = clusterStatementAcceptance{
		position:  position,
		statement: evidence.Statement(),
	}
	return true, nil
}

func (m *clusterStatementMember) retire(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if m.provisioning != nil {
		err := m.provisioning.Abort(ctx)
		if err == nil {
			m.provisioning = nil
			return nil
		}
		return err
	}
	if m.signer == nil {
		if m.activeKey == nil || m.activeBackend == nil {
			return nil
		}
		restored, err := ake.RestoreStatementSigner(m.activeKey, m.activeBackend)
		if err != nil {
			return err
		}
		m.signer = restored
	} else if m.signer.Key() == nil && m.activeKey != nil && m.activeBackend != nil {
		restored, err := ake.RestoreStatementSigner(m.activeKey, m.activeBackend)
		if err != nil {
			return err
		}
		m.signer = restored
	}
	err := m.signer.Retire(ctx)
	if err == nil {
		m.signer = nil
		m.activeKey = nil
		m.activeBackend = nil
		return nil
	}
	return err
}

func (m *clusterStatementMember) destroyApplicationState() {
	if m == nil {
		return
	}
	clearStatementEffects(m.effects)
	for businessID, accepted := range m.business {
		clear(accepted.statement)
		delete(m.business, businessID)
	}
	clear(m.seen)
}

func newThreeMemberStatementCluster(ctx context.Context) (*Cluster, []*clusterStatementMember, error) {
	return newThreeMemberStatementClusterWithBackend(ctx, func(string) ake.StatementBackend {
		return newStatementBackend()
	})
}

func newThreeMemberStatementClusterWithBackend(ctx context.Context, backendFor func(string) ake.StatementBackend) (*Cluster, []*clusterStatementMember, error) {
	if ctx == nil {
		return nil, nil, fmt.Errorf("reference: statement context is required")
	}
	if backendFor == nil {
		return nil, nil, fmt.Errorf("%w: statement backend factory is required", ake.ErrUsage)
	}
	cluster, err := NewCluster()
	if err != nil {
		return nil, nil, err
	}
	members := make([]*clusterStatementMember, 0, 3)
	archive := newStatementPublicArchive()
	fail := func(cause error, extra *Party) (*Cluster, []*clusterStatementMember, error) {
		cleanupCtx := context.WithoutCancel(ctx)
		if extra != nil {
			members = append(members, &clusterStatementMember{party: extra, cluster: cluster})
		}
		if cleanupErr := destroyStatementClusterForTest(cleanupCtx, cluster, members); cleanupErr != nil {
			return cluster, members, errors.Join(cause, cleanupErr)
		}
		return nil, nil, cause
	}
	for _, id := range []string{"alice", "bob", "carol"} {
		party, err := cluster.Join(id)
		if err != nil {
			return fail(err, nil)
		}
		member, err := newClusterStatementMemberWithBackend(ctx, cluster, party, backendFor(id))
		if err != nil {
			if member != nil {
				members = append(members, member)
				return fail(err, nil)
			}
			return fail(err, party)
		}
		member.archive = archive
		members = append(members, member)
	}
	for _, sender := range members {
		if err := archive.recordInitial(sender.party.ID, sender.party.PublicIdentity(), sender.certificate); err != nil {
			return fail(err, nil)
		}
		encoded, err := sender.certificate.Marshal()
		if err != nil {
			return fail(err, nil)
		}
		for _, receiver := range members {
			certificate, err := ake.UnmarshalStatementKeyCertificate(encoded)
			if err != nil {
				return fail(err, nil)
			}
			if err := receiver.installInitial(sender.party.ID, certificate); err != nil {
				return fail(err, nil)
			}
		}
	}
	return cluster, members, nil
}

// destroyStatementClusterForTest is irreversible test teardown, not ordinary
// process shutdown. A normal shutdown closes a StatementSigner and restores it
// later from its verified key and durable backend.
func destroyStatementClusterForTest(ctx context.Context, cluster *Cluster, members []*clusterStatementMember) error {
	var joined error
	for _, member := range members {
		if err := member.retire(ctx); err != nil {
			joined = errors.Join(joined, err)
		}
		member.destroyApplicationState()
	}
	for _, member := range members {
		if member.party != nil {
			if err := member.party.Close(); err != nil {
				joined = errors.Join(joined, err)
			}
		}
	}
	if cluster != nil {
		cluster.destroy()
	}
	// The member handles deliberately remain available to the caller for a
	// retry when a backend destruction call reported an ambiguous error.
	return joined
}

func ExampleCluster_memberStatementSignatures() {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		// Handles that come back with an error are the ones whose teardown
		// reported a possibly ambiguous failure: they stay with the caller,
		// which retries it.
		if cluster != nil {
			err = errors.Join(err, destroyStatementClusterForTest(ctx, cluster, members))
		}
		panic(err)
	}
	defer func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			panic(err)
		}
	}()

	// A production member durably records the key id, the operation id, the
	// group epoch, the business id and the statement before it signs, and
	// recovers an ambiguous signing call from that record; the example keeps
	// them in variables.
	for senderNumber, sender := range members {
		groupEpoch := sender.party.GroupKeyID()
		businessID := fmt.Sprintf("transaction-%d", senderNumber+1)
		statement := []byte(fmt.Sprintf(
			"cluster=example-cluster-7;epoch=%s;claimed-sender=mallory;action=approve;transaction=%d",
			groupEpoch, senderNumber+1,
		))
		message, err := sender.sealStatement(ctx, clusterStatementOperation(1), sender.signer.Key().ID(), groupEpoch, businessID, statement)
		if err != nil {
			panic(err)
		}
		for _, receiver := range members {
			if receiver == sender {
				continue
			}
			opened, err := receiver.openStatement(message)
			if err != nil {
				panic(err)
			}
			verified, err := receiver.verifyStatement(opened)
			if err != nil {
				panic(err)
			}
			if _, err := receiver.commitStatement(verified); err != nil {
				panic(err)
			}
			fmt.Printf("%s verified %s at index %d\n", receiver.party.ID, verified.Sender(), verified.Index())
		}
	}

	// Output:
	// bob verified alice at index 0
	// carol verified alice at index 0
	// alice verified bob at index 0
	// carol verified bob at index 0
	// alice verified carol at index 0
	// bob verified carol at index 0
}

func TestClusterStatementsAttributeSendersAndKeepReplayPolicySeparate(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob := members[0], members[1]
	if alice.signer.Key().ID() == bob.signer.Key().ID() {
		t.Fatal("two members received the same statement key id")
	}

	statement := []byte("cluster=example-cluster-7;sender=alice;action=commit;transaction=42")
	groupEpoch := alice.party.GroupKeyID()
	message, err := alice.sealStatement(ctx, clusterStatementOperation(4), alice.signer.Key().ID(), groupEpoch, "transaction-42", statement)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Index() != 0 || verified.Sender() != "alice" {
		t.Fatalf("Bob verifying Alice = sender %q, index %d, %v; want alice at index 0", verified.Sender(), verified.Index(), err)
	}
	statementCopy := verified.Statement()
	statementCopy[0] ^= 0x01
	if slices.Equal(statementCopy, verified.Statement()) {
		t.Fatal("verified statement accessor exposed mutable authenticated evidence")
	}
	if applied, err := bob.commitStatement(verified); err != nil || !applied {
		t.Fatalf("Bob committing Alice = applied %t, %v; want true", applied, err)
	}
	// Cryptographic verification is intentionally repeatable. The illustrative
	// application transaction, not ake.VerifyStatement, owns replay policy.
	repeated, err := bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	if repeated.Index() != 0 {
		t.Fatalf("stateless repeat verification = index %d, %v; want index 0", repeated.Index(), err)
	}
	if applied, err := bob.commitStatement(repeated); err != nil || applied {
		t.Fatalf("exact committed retry = applied %t, %v; want false, nil", applied, err)
	}
	relabelled := *opened
	relabelled.sender = "bob"
	if _, err := bob.verifyStatement(&relabelled); !errors.Is(err, ake.ErrKeyMismatch) {
		t.Fatalf("Alice signature under Bob's key = %v, want ErrKeyMismatch", err)
	}
	changedBusiness := *opened
	changedBusiness.payload = slices.Clone(opened.payload)
	changedBusiness.payload[statementGenerationSize+statementBusinessSize] ^= 0x01
	if _, err := bob.verifyStatement(&changedBusiness); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("signature under a changed business id = %v, want ErrInvalidSignature", err)
	}
	oversizedBusiness := *opened
	oversizedBusiness.payload = make([]byte, statementGenerationSize+statementBusinessSize+1+ake.StatementSignatureSize)
	binary.BigEndian.PutUint32(oversizedBusiness.payload[statementGenerationSize:], ^uint32(0))
	if _, err := bob.verifyStatement(&oversizedBusiness); err == nil {
		t.Fatal("oversized statement business-id length was accepted")
	}
	signatureOffset := statementGenerationSize + statementBusinessSize + int(binary.BigEndian.Uint32(opened.payload[statementGenerationSize:statementGenerationSize+statementBusinessSize]))
	wantSignature := opened.payload[signatureOffset : signatureOffset+ake.StatementSignatureSize]
	wrongEpochInput := clusterStatementInput("alice", "different-group-epoch", "transaction-42", statement)
	if _, err := ake.VerifyStatement(bob.keys["alice"][0], wrongEpochInput, wantSignature); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("Alice signature under a changed group epoch = %v, want ErrInvalidSignature", err)
	}
	wrongSenderInput := clusterStatementInput("bob", groupEpoch, "transaction-42", statement)
	if _, err := ake.VerifyStatement(bob.keys["alice"][0], wrongSenderInput, wantSignature); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("Alice signature under a changed claimed sender = %v, want ErrInvalidSignature", err)
	}
	expectedAlice, err := bob.party.trustedIdentity("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ake.VerifyStatementKey(bob.certificate, expectedAlice, clusterStatementContext, clusterStatementScope); !errors.Is(err, ake.ErrKeyMismatch) {
		t.Fatalf("Bob certificate presented as Alice = %v, want ErrKeyMismatch", err)
	}
	freshAliceVerifier := &clusterStatementMember{
		party: bob.party,
		keys:  make(map[string]map[uint64]*ake.VerifiedStatementKey),
	}
	if err := freshAliceVerifier.installInitial("alice", bob.certificate); !errors.Is(err, ake.ErrKeyMismatch) {
		t.Fatalf("first Alice pin from Bob's certificate = %v, want ErrKeyMismatch", err)
	}
	if _, installed := freshAliceVerifier.keys["alice"]; installed {
		t.Fatal("wrong-member certificate poisoned the first Alice statement-key pin")
	}

	signedInput := clusterStatementInput("alice", groupEpoch, "transaction-42", statement)
	retry, err := alice.signer.SignStatement(ctx, clusterStatementOperation(4), signedInput)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(retry, wantSignature) {
		t.Fatal("exact operation retry returned a different signature")
	}
	changedInput := clusterStatementInput("alice", message.KeyID, "transaction-42", []byte("different statement"))
	if _, err := alice.signer.SignStatement(ctx, clusterStatementOperation(4), changedInput); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("changed statement under one operation id = %v, want ErrStatementConflict", err)
	}
}

func TestStatementEffectReplacementOwnsOverlappingInput(t *testing.T) {
	backing := []byte("old and new")
	tx := &statementEffectTransaction{effects: map[string][]byte{"id": backing}}
	tx.set("id", backing[8:])
	if got := string(tx.effects["id"]); got != "new" || !allZero(backing) {
		t.Fatalf("replacement = %q, old storage cleared = %t", got, allZero(backing))
	}
}

func TestClusterStatementApplicationCommitIsAtomicAndDeduplicatesBusinessIDs(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob := members[0], members[1]
	epoch := alice.party.GroupKeyID()
	statement := []byte("cluster=example-cluster-7;action=debit;transaction=atomic-1")
	message, err := alice.sealStatement(ctx, clusterStatementOperation(20), alice.signer.Key().ID(), epoch, "atomic-1", statement)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	changed := *verified
	changed.statement = "changed before commit"
	if applied, err := bob.commitStatementWith(&changed, func(*statementEffectTransaction, verifiedClusterStatement) error {
		t.Fatal("effect ran for changed statement bytes")
		return nil
	}); applied || !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("commit with changed statement = applied %t, %v", applied, err)
	}
	if len(bob.seen) != 0 || len(bob.business) != 0 || len(bob.effects) != 0 {
		t.Fatal("changed evidence committed a position, business decision or effect")
	}
	effectErr := errors.New("reference test: business transaction rolled back")
	if _, err := bob.commitStatementWith(verified, func(tx *statementEffectTransaction, _ verifiedClusterStatement) error {
		tx.set("balance", []byte("changed only in the abandoned transaction"))
		return effectErr
	}); !errors.Is(err, effectErr) {
		t.Fatalf("failed business effect = %v, want injected error", err)
	}
	if len(bob.seen) != 0 || len(bob.business) != 0 || len(bob.effects) != 0 {
		t.Fatal("failed business effect consumed replay, deduplication, or application state")
	}
	if applied, err := bob.commitStatementWith(verified, func(tx *statementEffectTransaction, evidence verifiedClusterStatement) error {
		verified.statement = "caller reassigned the statement during the transaction"
		tx.set(evidence.businessID, evidence.Statement())
		return nil
	}); err != nil || !applied {
		t.Fatalf("retry after rollback = applied %t, %v; want true", applied, err)
	}
	if !slices.Equal(bob.business["atomic-1"].statement, statement) || !slices.Equal(bob.effects["atomic-1"], statement) {
		t.Fatal("business record or effect differs from the authenticated statement")
	}
	verified, err = bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := bob.commitStatementWith(verified, func(*statementEffectTransaction, verifiedClusterStatement) error {
		t.Fatal("exact committed retry reran the application effect")
		return nil
	}); err != nil || applied {
		t.Fatalf("exact committed retry = applied %t, %v; want false, nil", applied, err)
	}
	for operation, exit := range []string{"panic", "goexit"} {
		businessID := "abnormal-" + exit
		message, err := alice.sealStatement(ctx, clusterStatementOperation(byte(22+operation)), alice.signer.Key().ID(), epoch, businessID, []byte(businessID))
		if err != nil {
			t.Fatal(err)
		}
		opened, err := bob.openStatement(message)
		if err != nil {
			t.Fatal(err)
		}
		abnormal, err := bob.verifyStatement(opened)
		if err != nil {
			t.Fatal(err)
		}
		var retainedExisting, retainedNew []byte
		var retainedTransaction *statementEffectTransaction
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() { _ = recover() }()
			_, _ = bob.commitStatementWith(abnormal, func(tx *statementEffectTransaction, _ verifiedClusterStatement) error {
				retainedTransaction = tx
				retainedExisting = tx.effects["atomic-1"]
				tx.set(businessID, []byte(businessID))
				retainedNew = tx.effects[businessID]
				if exit == "panic" {
					panic("reference test: application callback panic")
				}
				runtime.Goexit()
				return nil
			})
		}()
		<-done
		if !allZero(retainedExisting) || !allZero(retainedNew) || retainedTransaction == nil || len(retainedTransaction.effects) != 0 {
			t.Fatalf("%s left the abandoned application transaction live", exit)
		}
		if _, committed := bob.business[businessID]; committed || bob.effects[businessID] != nil || bob.committing {
			t.Fatalf("%s left application state committed or busy", exit)
		}
	}

	second, err := alice.sealStatement(ctx, clusterStatementOperation(21), alice.signer.Key().ID(), epoch, "atomic-1", statement)
	if err != nil {
		t.Fatal(err)
	}
	secondOpened, err := bob.openStatement(second)
	if err != nil {
		t.Fatal(err)
	}
	secondVerified, err := bob.verifyStatement(secondOpened)
	if err != nil {
		t.Fatal(err)
	}
	if secondVerified.Index() == verified.Index() {
		t.Fatal("second signature did not advance to another cryptographic position")
	}
	if _, err := bob.commitStatement(secondVerified); !errors.Is(err, errClusterStatementBusinessConflict) {
		t.Fatalf("same business id at another leaf = %v, want business conflict", err)
	}
	if got := string(bob.effects["atomic-1"]); got != string(statement) {
		t.Fatalf("committed business effect = %q, want %q", got, statement)
	}
}

func TestClusterStatementApplicationCommitRejectsReentryAndPolicyChanges(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob := members[0], members[1]
	epoch := alice.party.GroupKeyID()
	verify := func(operation byte, businessID string) *verifiedClusterStatement {
		t.Helper()
		message, err := alice.sealStatement(ctx, clusterStatementOperation(operation), alice.signer.Key().ID(), epoch, businessID, []byte(businessID))
		if err != nil {
			t.Fatal(err)
		}
		opened, err := bob.openStatement(message)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := bob.verifyStatement(opened)
		if err != nil {
			t.Fatal(err)
		}
		return verified
	}
	outer := verify(25, "outer-effect")
	inner := verify(26, "inner-effect")
	if applied, err := bob.commitStatementWith(outer, func(tx *statementEffectTransaction, _ verifiedClusterStatement) error {
		if _, err := bob.commitStatement(inner); !errors.Is(err, ake.ErrStatementBusy) {
			return fmt.Errorf("nested commit = %v, want ErrStatementBusy", err)
		}
		tx.set("outer-effect", []byte("outer-effect"))
		return nil
	}); err != nil || !applied {
		t.Fatalf("outer transaction = applied %t, %v", applied, err)
	}
	if _, committed := bob.business["inner-effect"]; committed {
		t.Fatal("refused nested transaction recorded a business decision")
	}
	if applied, err := bob.commitStatement(inner); err != nil || !applied {
		t.Fatalf("inner transaction after outer commit = applied %t, %v", applied, err)
	}
	if string(bob.effects["outer-effect"]) != "outer-effect" || string(bob.effects["inner-effect"]) != "inner-effect" {
		t.Fatal("serialized commits did not retain both application effects")
	}

	policyChange := verify(27, "policy-change")
	if _, err := bob.commitStatementWith(policyChange, func(tx *statementEffectTransaction, _ verifiedClusterStatement) error {
		tx.set("policy-change", []byte("must roll back"))
		return cluster.RekeyExcluding("bob")
	}); err == nil {
		t.Fatal("transaction committed after its callback changed the live group epoch")
	}
	if _, committed := bob.business["policy-change"]; committed || bob.effects["policy-change"] != nil {
		t.Fatal("policy change during application transaction left a committed effect")
	}
}

func TestClusterStatementEvidenceIsReceiverBoundAndRechecksEpochAtCommit(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob, carol := members[0], members[1], members[2]
	epoch := alice.party.GroupKeyID()
	message, err := alice.sealStatement(ctx, clusterStatementOperation(22), alice.signer.Key().ID(), epoch, "receiver-bound-decision", []byte("receiver-bound-decision"))
	if err != nil {
		t.Fatal(err)
	}
	openedByBob, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := carol.verifyStatement(openedByBob); err == nil {
		t.Fatal("another member verified plaintext handed off by the actual opener")
	}
	verified, err := bob.verifyStatement(openedByBob)
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.RekeyExcluding("bob"); err != nil {
		t.Fatal(err)
	}
	if bob.party.GroupKeyID() == cluster.committedGroupKeyID {
		t.Fatal("excluded receiver unexpectedly followed the committed epoch")
	}
	if _, err := bob.commitStatement(verified); err == nil {
		t.Fatal("receiver applied evidence after falling behind the committed epoch")
	}
	if len(bob.seen) != 0 || len(bob.business) != 0 {
		t.Fatal("failed post-rotation commit changed application replay state")
	}
}

func TestClusterStatementSuccessorAndMembershipPolicy(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice := members[0]
	siblingBackend := newStatementBackend()
	siblingProvisioning, err := ake.PrepareStatementKey(alice.party.identity, ake.StatementKeyParams{
		Context: clusterStatementContext,
		Scope:   clusterStatementScope,
	}, siblingBackend)
	if err != nil {
		t.Fatal(err)
	}
	defer siblingProvisioning.Zero()
	siblingCertificate := siblingProvisioning.Certificate()
	siblingSigner, err := siblingProvisioning.Publish(ctx)
	if err != nil {
		t.Fatal(errors.Join(err, siblingProvisioning.Abort(context.WithoutCancel(ctx))))
	}
	t.Cleanup(func() {
		if err := siblingSigner.Retire(context.Background()); err != nil {
			t.Error(err)
		}
	})
	siblingEncoded, err := siblingCertificate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rootLineage := alice.archive.lineages["alice"]
	originalRootCertificate := rootLineage[0].certificate
	rootLineage[0].certificate = siblingEncoded
	freshRootVerifier := &clusterStatementMember{
		party: members[1].party,
		keys:  make(map[string]map[uint64]*ake.VerifiedStatementKey),
	}
	if err := alice.archive.install("alice", freshRootVerifier); err == nil {
		t.Fatal("archive accepted a root certificate that disagreed with its verified key")
	}
	if _, installed := freshRootVerifier.keys["alice"]; installed {
		t.Fatal("mismatched archived root advanced the accepted head")
	}
	rootLineage[0].certificate = originalRootCertificate
	oldKey := alice.signer.Key()
	predecessorSigner := alice.signer
	predecessorRetired := false
	t.Cleanup(func() {
		if predecessorRetired {
			return
		}
		if err := predecessorSigner.Retire(context.Background()); err != nil {
			t.Error(err)
		}
	})
	groupEpoch := alice.party.GroupKeyID()
	predecessorOperation := clusterStatementOperation(4)
	predecessorStatement := []byte("cluster=example-cluster-7;sender=alice;action=prepare;transaction=43")
	predecessorReceipt, err := alice.signStatement(ctx, predecessorOperation, oldKey.ID(), groupEpoch, "transaction-43/prepare", predecessorStatement)
	if err != nil {
		t.Fatal(err)
	}
	predecessorMessage, err := alice.sealStatement(ctx, predecessorOperation, oldKey.ID(), groupEpoch, "transaction-43/prepare", predecessorStatement)
	if err != nil {
		t.Fatal(err)
	}
	predecessorOpened, err := members[1].openStatement(predecessorMessage)
	if err != nil {
		t.Fatal(err)
	}
	predecessorVerified, err := members[1].verifyStatement(predecessorOpened)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := members[1].commitStatement(predecessorVerified); err != nil || !applied {
		t.Fatalf("committing predecessor-generation business decision = applied %t, %v", applied, err)
	}
	nextBackend := newStatementBackend()
	nextProvisioning, err := ake.PrepareStatementKey(alice.party.identity, ake.StatementKeyParams{
		Context:     clusterStatementContext,
		Scope:       clusterStatementScope,
		Generation:  oldKey.Generation() + 1,
		Predecessor: oldKey.ID(),
	}, nextBackend)
	if err != nil {
		t.Fatal(err)
	}
	provisioningOwned := true
	var nextSigner *ake.StatementSigner
	t.Cleanup(func() {
		defer nextProvisioning.Zero()
		if nextSigner != nil {
			if err := nextSigner.Retire(context.Background()); err != nil {
				t.Error(err)
			}
			return
		}
		if provisioningOwned {
			if err := nextProvisioning.Abort(context.Background()); err != nil {
				t.Error(err)
			}
		}
	})
	nextCertificate := nextProvisioning.Certificate()
	nextSigner, err = nextProvisioning.Publish(ctx)
	if err != nil {
		abortErr := nextProvisioning.Abort(context.WithoutCancel(ctx))
		if abortErr == nil {
			provisioningOwned = false
		}
		t.Fatal(errors.Join(err, abortErr))
	}
	provisioningOwned = false
	// A production application durably commits these exact certificate bytes,
	// the operation id and the transition intent before consuming the
	// predecessor's reserved final leaf. Each receiver durably installs the new
	// pin with the certificate and authorization before acknowledging it.
	successorOperation := clusterStatementOperation(5)
	successorIntent, err := nextCertificate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.archive.stageSuccessor("alice", ake.StatementOperationID{}, nextCertificate, nextSigner.Key()); err == nil {
		t.Fatal("archive staged a successor with a zero operation id")
	}
	wrongPredecessor := *nextCertificate
	wrongPredecessor.Predecessor[0] ^= 0x01
	if err := alice.archive.stageSuccessor("alice", clusterStatementOperation(99), &wrongPredecessor, nextSigner.Key()); err == nil {
		t.Fatal("archive staged a successor for another predecessor")
	}
	damagedCertificate := *nextCertificate
	damagedCertificate.Signature = slices.Clone(nextCertificate.Signature)
	damagedCertificate.Signature[0] ^= 0x01
	if err := alice.archive.stageSuccessor("alice", clusterStatementOperation(98), &damagedCertificate, nextSigner.Key()); err == nil {
		t.Fatal("archive staged a successor with a damaged identity certificate")
	}
	if _, pending := alice.archive.pending["alice"]; pending {
		t.Fatal("refused successor intent occupied the archive's pending slot")
	}
	if err := alice.archive.stageSuccessor("alice", successorOperation, nextCertificate, nextSigner.Key()); err != nil {
		t.Fatal(err)
	}
	if err := alice.archive.stageSuccessor("alice", successorOperation, nextCertificate, nextSigner.Key()); err != nil {
		t.Fatalf("exact pending successor retry: %v", err)
	}
	if err := alice.archive.stageSuccessor("alice", clusterStatementOperation(97), nextCertificate, nextSigner.Key()); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("changed pending successor operation = %v, want ErrStatementConflict", err)
	}
	orphanedArchive := newStatementPublicArchive()
	orphanedArchive.pending["alice"] = alice.archive.pending["alice"]
	if err := orphanedArchive.authorizeSuccessor("alice", successorOperation, nextCertificate, []byte("untrusted orphan authorization")); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("authorizing an orphaned pending successor = %v, want ErrStatementState", err)
	}
	pendingVerifier := &clusterStatementMember{
		party: members[1].party,
		keys:  make(map[string]map[uint64]*ake.VerifiedStatementKey),
	}
	if err := alice.archive.install("alice", pendingVerifier); err != nil {
		t.Fatalf("installing the authorized prefix while a successor is pending: %v", err)
	}
	if pendingVerifier.keys["alice"][0] == nil || pendingVerifier.keys["alice"][1] != nil {
		t.Fatal("pending successor changed the archive's authorized head")
	}
	authorization, err := alice.signer.SignStatementSuccessor(ctx, successorOperation, nextCertificate)
	if err != nil {
		t.Fatal(err)
	}
	corruptAuthorization := slices.Clone(authorization)
	corruptAuthorization[0] ^= 0x01
	if err := alice.archive.authorizeSuccessor("alice", successorOperation, nextCertificate, corruptAuthorization); err == nil {
		t.Fatal("archive accepted a corrupt successor authorization")
	}
	if len(alice.archive.lineages["alice"]) != 1 {
		t.Fatal("failed authorization advanced the archive's authorized head")
	}
	if err := alice.archive.authorizeSuccessor("alice", successorOperation, nextCertificate, authorization); err != nil {
		t.Fatal(err)
	}
	if err := alice.archive.stageSuccessor("alice", successorOperation, nextCertificate, nextSigner.Key()); err != nil {
		t.Fatalf("exact archived successor retry: %v", err)
	}
	if err := alice.archive.stageSuccessor("alice", successorOperation, nextCertificate, members[1].signer.Key()); err == nil {
		t.Fatal("authorized successor retry accepted a different restored signer")
	}
	if err := alice.archive.authorizeSuccessor("alice", successorOperation, nextCertificate, authorization); err != nil {
		t.Fatalf("exact archived authorization retry: %v", err)
	}
	for _, member := range []*clusterStatementMember{members[0], members[2]} {
		if err := member.installSuccessor("alice", nextCertificate, authorization); err != nil {
			t.Fatalf("%s installing Alice successor: %v", member.party.ID, err)
		}
	}
	if err := members[2].installSuccessor("alice", nextCertificate, authorization); err != nil {
		t.Fatalf("exact successor redelivery: %v", err)
	}
	if err := members[2].installInitial("alice", alice.certificate); err != nil {
		t.Fatalf("exact initial-certificate redelivery after successor: %v", err)
	}
	if members[2].keys["alice"][1] == nil {
		t.Fatal("initial-certificate redelivery erased the installed successor")
	}
	alice.signer = nextSigner
	alice.activeKey = nextSigner.Key()
	alice.activeBackend = nextBackend
	alice.certificate = nextCertificate
	alice.receipts[nextSigner.Key().ID()] = nextBackend
	nextSigner = nil
	if _, err := alice.sealStatement(ctx, predecessorOperation, oldKey.ID(), groupEpoch, "transaction-43/prepare", predecessorStatement); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("retrying a predecessor operation through its successor = %v, want ErrStatementState", err)
	}
	recoveredPredecessorReceipt, err := alice.recoverStatementReceipt(
		ctx,
		predecessorOperation,
		oldKey.ID(),
		groupEpoch,
		"transaction-43/prepare",
		predecessorStatement,
	)
	if err != nil {
		t.Fatalf("recovering an outstanding predecessor operation before retirement: %v", err)
	}
	if !slices.Equal(recoveredPredecessorReceipt, predecessorReceipt) {
		t.Fatal("predecessor operation retry did not recover its committed receipt")
	}
	if _, err := alice.recoverStatementReceipt(ctx, predecessorOperation, oldKey.ID(), groupEpoch, "transaction-43/prepare", []byte("different predecessor intent")); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("predecessor receipt under changed statement = %v, want ErrInvalidSignature", err)
	}
	if _, err := alice.recoverStatementReceipt(ctx, predecessorOperation, oldKey.ID(), "different-group-epoch", "transaction-43/prepare", predecessorStatement); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("predecessor receipt under changed group epoch = %v, want ErrInvalidSignature", err)
	}

	statement := []byte("cluster=example-cluster-7;sender=alice;action=commit;transaction=43")
	message, err := alice.sealStatement(ctx, clusterStatementOperation(6), alice.signer.Key().ID(), groupEpoch, "transaction-43/prepare", statement)
	if err != nil {
		t.Fatal(err)
	}
	// Bob authenticates and retains the group plaintext before receiving the
	// successor certificate. Installing the certificate later lets him accept
	// that retained plaintext; reopening the ciphertext would be a transport
	// replay and is neither needed nor permitted.
	bobPending, err := members[1].openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := members[1].verifyStatement(bobPending); !errors.Is(err, errClusterStatementKeyUnavailable) {
		t.Fatalf("Bob accepting before installing the successor key = %v, want key-unavailable status", err)
	}
	delayedCertificate, err := ake.UnmarshalStatementKeyCertificate(successorIntent)
	if err != nil {
		t.Fatal(err)
	}
	recoveredAuthorization, err := predecessorSigner.SignStatementSuccessor(ctx, successorOperation, delayedCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recoveredAuthorization, authorization) {
		t.Fatal("exact successor retry did not recover the committed authorization")
	}
	if err := members[1].installSuccessor("alice", delayedCertificate, recoveredAuthorization); err != nil {
		t.Fatal(err)
	}
	bobVerified, err := members[1].verifyStatement(bobPending)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(bobVerified.Statement(), statement) || bobVerified.Index() != 0 {
		t.Fatalf("Bob verifying retained successor statement = %q, index %d, %v", bobVerified.Statement(), bobVerified.Index(), err)
	}
	if _, err := members[1].commitStatement(bobVerified); !errors.Is(err, errClusterStatementBusinessConflict) {
		t.Fatalf("reusing a business id at a successor key = %v, want business conflict", err)
	}
	commitMessage, err := alice.sealStatement(ctx, clusterStatementOperation(16), alice.signer.Key().ID(), groupEpoch, "transaction-43/commit", statement)
	if err != nil {
		t.Fatal(err)
	}
	bobCommitOpened, err := members[1].openStatement(commitMessage)
	if err != nil {
		t.Fatal(err)
	}
	bobCommitVerified, err := members[1].verifyStatement(bobCommitOpened)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := members[1].commitStatement(bobCommitVerified); err != nil {
		t.Fatal(err)
	}
	carolOpened, err := members[2].openStatement(commitMessage)
	if err != nil {
		t.Fatal(err)
	}
	carolVerified, err := members[2].verifyStatement(carolOpened)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(carolVerified.Statement(), statement) || carolVerified.Index() != bobCommitVerified.Index() {
		t.Fatalf("Carol verifying successor statement = %q, index %d, want Bob's %d", carolVerified.Statement(), carolVerified.Index(), bobCommitVerified.Index())
	}
	if _, err := members[2].commitStatement(carolVerified); err != nil {
		t.Fatal(err)
	}
	predecessorReceipts := alice.receipts[oldKey.ID()]
	if err := predecessorSigner.Retire(ctx); err != nil {
		t.Fatal(err)
	}
	delete(alice.receipts, oldKey.ID())
	predecessorRetired = true
	if receipt, found, err := predecessorReceipts.lookupReceipt(ctx, oldKey.ID(), successorOperation); err != nil || found || receipt != nil {
		t.Fatalf("predecessor authorization after retirement = %x, found %t, %v", receipt, found, err)
	}

	// A member that joins after predecessor retirement can reconstruct Alice's
	// current public key solely from the durable public lineage archive.
	daveParty, err := cluster.Join("dave")
	if err != nil {
		t.Fatal(err)
	}
	dave, err := newClusterStatementMember(ctx, cluster, daveParty)
	if err != nil {
		if dave != nil {
			members = append(members, dave)
		} else if closeErr := daveParty.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	dave.archive = alice.archive
	members = append(members, dave)
	if err := dave.archive.recordInitial("dave", dave.party.PublicIdentity(), dave.certificate); err != nil {
		t.Fatal(err)
	}
	archivedLineage := dave.archive.lineages["alice"]
	dave.archive.lineages["alice"] = append(slices.Clone(archivedLineage), archivedLineage[1])
	if err := dave.archive.install("alice", dave); err == nil {
		t.Fatal("late member accepted an archive with a duplicated generation")
	}
	if _, installed := dave.keys["alice"]; installed {
		t.Fatal("duplicated archive generation advanced the accepted head")
	}
	dave.archive.lineages["alice"] = archivedLineage
	archivedSuccessor := &archivedLineage[1]
	archivedSuccessor.authorization[0] ^= 0x01
	if err := dave.archive.install("alice", dave); err == nil {
		t.Fatal("late member installed a corrupted public successor chain")
	}
	if _, installed := dave.keys["alice"]; installed {
		t.Fatal("failed public-chain installation advanced the accepted head")
	}
	archivedSuccessor.authorization[0] ^= 0x01
	if err := dave.archive.install("alice", dave); err != nil {
		t.Fatalf("late member installing Alice's archived lineage: %v", err)
	}
	if dave.keys["alice"][1] == nil {
		t.Fatal("late member did not install Alice's current statement generation")
	}
	lateEpoch := alice.party.GroupKeyID()
	lateStatement := []byte("decision-after-predecessor-retirement")
	lateMessage, err := alice.sealStatement(ctx, clusterStatementOperation(15), alice.signer.Key().ID(), lateEpoch, "late-enrollment-decision", lateStatement)
	if err != nil {
		t.Fatal(err)
	}
	lateOpened, err := dave.openStatement(lateMessage)
	if err != nil {
		t.Fatal(err)
	}
	lateVerified, err := dave.verifyStatement(lateOpened)
	if err != nil {
		t.Fatal(err)
	}
	if lateVerified.Generation() != 1 || lateVerified.Sender() != "alice" || !slices.Equal(lateVerified.Statement(), lateStatement) {
		t.Fatalf("late verification = sender %q, generation %d, statement %q", lateVerified.Sender(), lateVerified.Generation(), lateVerified.Statement())
	}
	if applied, err := dave.commitStatement(lateVerified); err != nil || !applied {
		t.Fatalf("late member committing current statement = applied %t, %v", applied, err)
	}

	// The recovery channel is never a live statement channel, even for a member
	// that is still in the roster.
	carol := members[2]
	recoveryEpoch := carol.party.initialKeyID
	recoveryStatement := []byte("current-member-over-recovery-channel")
	recoverySignature, err := carol.signer.SignStatement(ctx, clusterStatementOperation(8), clusterStatementInput("carol", recoveryEpoch, "recovery-control", recoveryStatement))
	if err != nil {
		t.Fatal(err)
	}
	recoveryPayload := clusterStatementPayload(carol.signer.Key().Generation(), "recovery-control", recoverySignature, recoveryStatement)
	recoveryMessage, err := carol.party.GroupSealFallback(recoveryPayload)
	if err != nil {
		t.Fatal(err)
	}
	openedRecovery, err := members[1].openStatement(recoveryMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := members[1].verifyStatement(openedRecovery); err == nil {
		t.Fatal("current acceptance authorized a statement through the recovery epoch")
	}

	// Removing Alice changes current authorization, not the mathematical
	// validity of the evidence Bob retained before removal.
	archivedSignatureOffset := statementGenerationSize + statementBusinessSize + int(binary.BigEndian.Uint32(bobPending.payload[statementGenerationSize:statementGenerationSize+statementBusinessSize]))
	archivedSignature := slices.Clone(bobPending.payload[archivedSignatureOffset : archivedSignatureOffset+ake.StatementSignatureSize])
	archivedInput := clusterStatementInput("alice", groupEpoch, "transaction-43/prepare", statement)
	if err := cluster.Leave("alice"); err != nil {
		t.Fatal(err)
	}
	key := members[1].keys["alice"][1]
	if _, err := ake.VerifyStatement(key, archivedInput, archivedSignature); err != nil {
		t.Fatalf("archived verification after membership removal: %v", err)
	}
	recoveredArchived, err := alice.recoverStatementReceipt(ctx, clusterStatementOperation(6), alice.signer.Key().ID(), groupEpoch, "transaction-43/prepare", statement)
	if err != nil {
		t.Fatalf("recovering a successor-generation receipt after group cutover: %v", err)
	}
	if !slices.Equal(recoveredArchived, archivedSignature) {
		t.Fatal("successor-generation receipt recovery returned different evidence")
	}

	// A departed member still knows the eternal recovery key and can sign as
	// itself. The group layer can authenticate and open that fallback frame, but
	// live statement acceptance rejects it because it is neither a current member
	// nor using the committed data epoch.
	postRemoval := []byte("post-removal-control-decision")
	fallbackEpoch := alice.party.initialKeyID
	postRemovalInput := clusterStatementInput("alice", fallbackEpoch, "post-removal-control", postRemoval)
	postRemovalSignature, err := alice.signer.SignStatement(ctx, clusterStatementOperation(7), postRemovalInput)
	if err != nil {
		t.Fatal(err)
	}
	fallbackPayload := clusterStatementPayload(alice.signer.Key().Generation(), "post-removal-control", postRemovalSignature, postRemoval)
	fallbackMessage, err := alice.party.GroupSealFallback(fallbackPayload)
	if err != nil {
		t.Fatal(err)
	}
	openedFallback, err := members[1].openStatement(fallbackMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := members[1].verifyStatement(openedFallback); !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("current acceptance of a removed member = %v, want ErrIdentityUnknown", err)
	}
	if _, err := ake.VerifyStatement(key, postRemovalInput, postRemovalSignature); err != nil {
		t.Fatalf("public verification of the removed member's signature: %v", err)
	}
	if _, current := cluster.Member("alice"); current {
		t.Fatal("removed member remains authorized by the current roster")
	}
}

func TestClusterStatementRejectsARetiredEpochAtAStraggler(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob := members[0], members[1]
	groupEpoch := alice.party.GroupKeyID()
	keyID := alice.signer.Key().ID()
	operation := clusterStatementOperation(9)
	statement := []byte("decision-delayed-beside-a-group-rotation")
	wantSignature, err := alice.signStatement(ctx, operation, keyID, groupEpoch, "retired-epoch-decision", statement)
	if err != nil {
		t.Fatal(err)
	}
	message, err := alice.sealStatement(ctx, operation, keyID, groupEpoch, "retired-epoch-decision", statement)
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.RekeyExcluding("bob"); err != nil {
		t.Fatal(err)
	}
	if bob.party.GroupKeyID() != groupEpoch {
		t.Fatal("excluded receiver did not remain on the retired epoch")
	}
	recovered, err := alice.recoverStatementReceipt(ctx, operation, keyID, groupEpoch, "retired-epoch-decision", statement)
	if err != nil {
		t.Fatalf("recovering an exact old-epoch receipt: %v", err)
	}
	if !slices.Equal(recovered, wantSignature) {
		t.Fatal("old-epoch retry did not recover the committed signature")
	}
	if _, err := alice.recoverStatementReceipt(ctx, clusterStatementOperation(14), keyID, groupEpoch, "retired-epoch-decision", statement); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("receipt-only recovery of an uncommitted operation = %v, want ErrStatementState", err)
	}
	if _, err := alice.signStatement(ctx, clusterStatementOperation(14), keyID, groupEpoch, "retired-epoch-decision", statement); err == nil {
		t.Fatal("live signing created a new statement under the retired group epoch")
	}
	if _, err := alice.sealStatement(ctx, operation, keyID, groupEpoch, "retired-epoch-decision", statement); err == nil {
		t.Fatal("sealed an old-epoch decision after the committed group epoch changed")
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatalf("straggler opening its retained epoch: %v", err)
	}
	if _, err := bob.verifyStatement(opened); err == nil {
		t.Fatal("straggler accepted a decision from the cluster's retired epoch")
	}
}

func TestClusterStatementMemberNamesAreNotReusedAcrossIdentities(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	oldAlice := members[0]
	bob := members[1]
	oldKey := bob.keys["alice"][0]
	if err := cluster.Leave("alice"); err != nil {
		t.Fatal(err)
	}
	replacementParty, err := cluster.Join("alice")
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := newClusterStatementMember(ctx, cluster, replacementParty)
	if err != nil {
		if replacement != nil {
			members = append(members, replacement)
		} else if closeErr := replacementParty.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	members = append(members, replacement)
	if replacement.party.PublicIdentity() == oldAlice.party.PublicIdentity() {
		t.Fatal("replacement member reused the removed member's identity")
	}
	if err := bob.installInitial("alice", replacement.certificate); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("installing a replacement identity under an archived member name = %v, want ErrStatementConflict", err)
	}
	if bob.keys["alice"][0] != oldKey {
		t.Fatal("rejected identity re-enrollment changed the archived statement-key pin")
	}
	freshParty, err := cluster.Join("dave")
	if err != nil {
		t.Fatal(err)
	}
	freshVerifier, err := newClusterStatementMember(ctx, cluster, freshParty)
	if err != nil {
		if freshVerifier != nil {
			members = append(members, freshVerifier)
		} else if closeErr := freshParty.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal(err)
	}
	members = append(members, freshVerifier)
	if err := freshVerifier.installInitial("alice", oldAlice.certificate); !errors.Is(err, ake.ErrKeyMismatch) {
		t.Fatalf("fresh peer accepting the departed Alice identity = %v, want ErrKeyMismatch", err)
	}
	if err := freshVerifier.installInitial("alice", replacement.certificate); err != nil {
		t.Fatalf("fresh peer following the replacement roster identity: %v", err)
	}
	epoch := replacement.party.GroupKeyID()
	forgedStatement := []byte("departed-identity-under-replacement-name")
	forgedSignature, err := oldAlice.signer.SignStatement(ctx, clusterStatementOperation(23), clusterStatementInput("alice", epoch, "replacement-test", forgedStatement))
	if err != nil {
		t.Fatal(err)
	}
	forgedPayload := clusterStatementPayload(0, "replacement-test", forgedSignature, forgedStatement)
	forgedMessage, err := replacement.party.GroupSeal(forgedPayload)
	if err != nil {
		t.Fatal(err)
	}
	forgedOpened, err := freshVerifier.openStatement(forgedMessage)
	if err != nil {
		t.Fatal(err)
	}
	replacementKey := freshVerifier.keys["alice"][0]
	freshVerifier.keys["alice"][0] = oldKey
	if _, err := freshVerifier.verifyStatement(forgedOpened); !errors.Is(err, ErrIdentityPinMismatch) {
		t.Fatalf("fresh peer accepting the departed identity under the replacement name = %v, want ErrIdentityPinMismatch", err)
	}
	freshVerifier.keys["alice"][0] = replacementKey
	genuineMessage, err := replacement.sealStatement(ctx, clusterStatementOperation(24), replacement.signer.Key().ID(), epoch, "replacement-identity-decision", []byte("replacement-identity-decision"))
	if err != nil {
		t.Fatal(err)
	}
	genuineOpened, err := freshVerifier.openStatement(genuineMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := freshVerifier.verifyStatement(genuineOpened); err != nil {
		t.Fatalf("fresh peer verifying the current replacement identity: %v", err)
	}
}

type activateThenLoseStatementReply struct {
	*statementBackend
	cancel          context.CancelFunc
	discardFailures int
	discardErr      error
	staged          ake.StatementPrivateState
}

func (b *activateThenLoseStatementReply) Stage(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID, state ake.StatementPrivateState) error {
	if err := b.statementBackend.Stage(ctx, key, creation, state); err != nil {
		return err
	}
	b.staged = b.entries[key].state
	return nil
}

func (b *activateThenLoseStatementReply) Activate(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	if err := b.statementBackend.Activate(ctx, key, creation); err != nil {
		return err
	}
	b.cancel()
	return context.Canceled
}

func (b *activateThenLoseStatementReply) Discard(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	if b.discardFailures != 0 {
		b.discardFailures--
		return b.discardErr
	}
	return b.statementBackend.Discard(ctx, key, creation)
}

func TestClusterStatementRetainedPlaintextIsNotAcceptedAfterReceiverClose(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice, bob := members[0], members[1]
	epoch := alice.party.GroupKeyID()
	message, err := alice.sealStatement(ctx, clusterStatementOperation(10), alice.signer.Key().ID(), epoch, "retained-before-close", []byte("retained-before-close"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.party.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bob.installInitial("alice", alice.certificate); !errors.Is(err, ErrPartyClosed) {
		t.Fatalf("installing an initial pin after receiver close = %v, want ErrPartyClosed", err)
	}
	if err := bob.installSuccessor("alice", nil, nil); !errors.Is(err, ErrPartyClosed) {
		t.Fatalf("installing a successor pin after receiver close = %v, want ErrPartyClosed", err)
	}
	if _, err := bob.verifyStatement(opened); !errors.Is(err, ErrPartyClosed) {
		t.Fatalf("accepting retained plaintext after receiver close = %v, want ErrPartyClosed", err)
	}
	if len(bob.seen) != 0 {
		t.Fatal("failed acceptance after close changed statement replay state")
	}
}

func TestClusterStatementAcceptanceDoesNotDependOnTheSenderProcessRemainingOpen(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	carol, bob := members[2], members[1]
	epoch := carol.party.GroupKeyID()
	message, err := carol.sealStatement(ctx, clusterStatementOperation(11), carol.signer.Key().ID(), epoch, "closed-sender-decision", []byte("sealed-before-sender-close"))
	if err != nil {
		t.Fatal(err)
	}
	if err := carol.party.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	if string(verified.Statement()) != "sealed-before-sender-close" || verified.Index() != 0 {
		t.Fatalf("accepting a retained decision from a still-rostered closed sender = %q, index %d, %v", verified.Statement(), verified.Index(), err)
	}
	if _, err := bob.commitStatement(verified); err != nil {
		t.Fatal(err)
	}
}

func TestClusterStatementAcceptanceDoesNotDependOnTheCoordinatorProcessRemainingOpen(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	carol, bob := members[2], members[1]
	epoch := carol.party.GroupKeyID()
	if cluster.committedGroupKeyID != epoch {
		t.Fatal("cluster did not retain its committed group epoch")
	}
	message, err := carol.sealStatement(ctx, clusterStatementOperation(12), carol.signer.Key().ID(), epoch, "closed-coordinator-decision", []byte("sealed-before-coordinator-close"))
	if err != nil {
		t.Fatal(err)
	}
	coordinator, ok := cluster.Member(cluster.coordinator)
	if !ok {
		t.Fatal("cluster has no coordinator")
	}
	if err := coordinator.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := bob.openStatement(message)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bob.verifyStatement(opened)
	if err != nil {
		t.Fatal(err)
	}
	if string(verified.Statement()) != "sealed-before-coordinator-close" || verified.Index() != 0 {
		t.Fatalf("accepting a retained decision after coordinator close = %q, index %d, %v", verified.Statement(), verified.Index(), err)
	}
	if _, err := bob.commitStatement(verified); err != nil {
		t.Fatal(err)
	}
}

func TestClusterStatementFollowsAnAsynchronouslyCommittedEpoch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		cluster, members, err := newThreeMemberStatementCluster(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
				t.Error(err)
			}
		})
		oldEpoch := cluster.committedGroupKeyID
		rotator := fastRotator(cluster)
		rotator.setFault("bob", linkCommitDrop)
		committed, stragglers, err := rotator.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if !committed || !slices.Equal(stragglers, []string{"bob"}) {
			t.Fatalf("asynchronous rotation = committed %t, stragglers %v; want true, [bob]", committed, stragglers)
		}
		if cluster.committedGroupKeyID == oldEpoch {
			t.Fatal("asynchronous commit did not advance the cluster's authoritative epoch")
		}
		carol, alice := members[2], members[0]
		epoch := carol.party.GroupKeyID()
		message, err := carol.sealStatement(ctx, clusterStatementOperation(13), carol.signer.Key().ID(), epoch, "async-epoch-decision", []byte("after-asynchronous-commit"))
		if err != nil {
			t.Fatal(err)
		}
		opened, err := alice.openStatement(message)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := alice.verifyStatement(opened)
		if err != nil {
			t.Fatal(err)
		}
		if string(verified.Statement()) != "after-asynchronous-commit" || verified.Index() != 0 {
			t.Fatalf("accepting under the asynchronous committed epoch = %q, index %d, %v", verified.Statement(), verified.Index(), err)
		}
		if _, err := alice.commitStatement(verified); err != nil {
			t.Fatal(err)
		}
	})
}

func TestClusterStatementSetupAbortsAnAmbiguousCanceledPublication(t *testing.T) {
	party, err := NewParty("alice", NewDirectory())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := party.Close(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	backend := &activateThenLoseStatementReply{
		statementBackend: newStatementBackend(),
		cancel:           cancel,
		discardFailures:  1,
		discardErr:       fmt.Errorf("reference test: ambiguous discard: %w", ake.ErrStatementClosed),
	}
	member, err := newClusterStatementMemberWithBackend(ctx, nil, party, backend)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("publication with a lost activation reply = %v, want context.Canceled", err)
	}
	if member == nil || member.provisioning == nil {
		t.Fatal("ambiguous cleanup did not return its retryable provisioning handle")
	}
	if len(backend.entries) != 1 || len(backend.tombstones) != 0 {
		t.Fatalf("ambiguous cleanup left %d entries and %d tombstones, want 1 and 0 before retry", len(backend.entries), len(backend.tombstones))
	}
	if err := member.retire(context.Background()); err != nil {
		t.Fatalf("retrying cleanup: %v", err)
	}
	if len(backend.entries) != 0 || len(backend.tombstones) != 1 {
		t.Fatalf("cleanup retry left %d entries and %d tombstones, want 0 and 1", len(backend.entries), len(backend.tombstones))
	}
	if !allZero(backend.staged) {
		t.Fatal("failed publication left the staged private-state backing bytes live")
	}
}

func TestStatementClusterSetupReturnsCleanupOwnershipAfterAmbiguousAbort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cleanupErr := errors.New("reference test: persistent ambiguous discard")
	var backend *activateThenLoseStatementReply
	cluster, members, err := newThreeMemberStatementClusterWithBackend(ctx, func(id string) ake.StatementBackend {
		if id != "alice" {
			return newStatementBackend()
		}
		backend = &activateThenLoseStatementReply{
			statementBackend: newStatementBackend(),
			cancel:           cancel,
			discardFailures:  2,
			discardErr:       cleanupErr,
		}
		return backend
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, cleanupErr) {
		t.Fatalf("cluster setup = %v, want canceled publication and cleanup error", err)
	}
	if cluster == nil || len(members) != 1 || members[0].provisioning == nil {
		t.Fatal("failed cluster setup did not return its retryable cleanup owner")
	}
	if !cluster.destroyed {
		t.Fatal("failed cluster setup did not clear the independent cluster recovery key")
	}
	if err := destroyStatementClusterForTest(context.Background(), cluster, members); err != nil {
		t.Fatalf("retrying outer cluster cleanup: %v", err)
	}
	if members[0].provisioning != nil || len(backend.entries) != 0 || len(backend.tombstones) != 1 {
		t.Fatal("cleanup retry did not settle the retained provisioning handle")
	}
}

func TestStatementSignerNormalShutdownRestoresWithoutRetirement(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
			t.Error(err)
		}
	})
	alice := members[0]
	epoch := alice.party.GroupKeyID()
	statement := []byte("restart-safe-statement")
	operation := clusterStatementOperation(30)
	first, err := alice.signStatement(ctx, operation, alice.activeKey.ID(), epoch, "restart-first", statement)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.signer.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := ake.RestoreStatementSigner(alice.activeKey, alice.activeBackend)
	if err != nil {
		t.Fatal(err)
	}
	alice.signer = restored
	retry, err := alice.signStatement(ctx, operation, alice.activeKey.ID(), epoch, "restart-first", statement)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(retry, first) {
		t.Fatal("restored signer returned different evidence for an exact operation retry")
	}
	secondStatement := []byte("statement-after-restart")
	second, err := alice.signStatement(ctx, clusterStatementOperation(31), alice.activeKey.ID(), epoch, "restart-second", secondStatement)
	if err != nil {
		t.Fatal(err)
	}
	if index, err := ake.VerifyStatement(alice.activeKey, clusterStatementInput("alice", epoch, "restart-second", secondStatement), second); err != nil || index != 1 {
		t.Fatalf("statement after restore = index %d, %v; want index 1", index, err)
	}
}

func TestPermanentStatementClusterTeardownClearsRecoveryKey(t *testing.T) {
	ctx := context.Background()
	cluster, members, err := newThreeMemberStatementCluster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	recoveryKey := cluster.initialKey
	if err := destroyStatementClusterForTest(ctx, cluster, members); err != nil {
		t.Fatal(err)
	}
	if !allZero(recoveryKey) {
		t.Fatal("permanent teardown left the cluster recovery-key backing bytes live")
	}
	if cluster.initialKey != nil || !cluster.destroyed {
		t.Fatal("permanent teardown retained a live cluster recovery-key reference")
	}
	if _, err := cluster.Join("after-destruction"); err == nil {
		t.Fatal("permanently destroyed cluster accepted a new member")
	}
	if err := cluster.Recover("alice"); err == nil {
		t.Fatal("permanently destroyed cluster attempted recovery through an absent coordinator")
	}
}

func TestClosedCoordinatorCannotStartAGroupRotation(t *testing.T) {
	for _, asynchronous := range []bool{false, true} {
		name := "synchronous"
		if asynchronous {
			name = "asynchronous"
		}
		t.Run(name, func(t *testing.T) {
			cluster, err := NewCluster()
			if err != nil {
				t.Fatal(err)
			}
			party, err := cluster.Join("alice")
			if err != nil {
				t.Fatal(err)
			}
			oldEpoch := cluster.committedGroupKeyID
			if err := party.Close(); err != nil {
				t.Fatal(err)
			}
			if joined, err := cluster.Join("bob"); !errors.Is(err, ErrPartyClosed) || joined != nil {
				t.Fatalf("join beside closed coordinator = %v, %v; want nil, ErrPartyClosed", joined, err)
			}
			if _, ok := cluster.Member("bob"); ok {
				t.Fatal("refused join beside a closed member changed the roster")
			}
			if asynchronous {
				committed, stragglers, err := cluster.NewAsyncRotator().Rotate()
				if !errors.Is(err, ErrPartyClosed) || committed || len(stragglers) != 0 {
					t.Fatalf("closed coordinator asynchronous rotation = committed %t, stragglers %v, %v", committed, stragglers, err)
				}
			} else if err := cluster.RekeyExcluding(); !errors.Is(err, ErrPartyClosed) {
				t.Fatalf("closed coordinator synchronous rotation = %v, want ErrPartyClosed", err)
			}
			if cluster.committedGroupKeyID != oldEpoch || party.pendingKey != nil || party.groupKey != nil {
				t.Fatal("refused closed-coordinator rotation changed committed or local key state")
			}
			cluster.destroy()
		})
	}

	cluster, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	alice, err := cluster.Join("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := cluster.Join("bob")
	if err != nil {
		t.Fatal(err)
	}
	oldEpoch := cluster.committedGroupKeyID
	if err := bob.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cluster.Leave("alice"); !errors.Is(err, ErrPartyClosed) {
		t.Fatalf("leave through closed successor coordinator = %v, want ErrPartyClosed", err)
	}
	if cluster.committedGroupKeyID != oldEpoch {
		t.Fatal("failed leave through a closed successor changed the committed epoch")
	}
	if current, ok := cluster.Member("alice"); !ok || current != alice {
		t.Fatal("failed leave removed the departing member")
	}
	if err := alice.Close(); err != nil {
		t.Fatal(err)
	}
	cluster.destroy()
}

func TestRefusedJoinPreservesAnExistingTrustPin(t *testing.T) {
	cluster, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	alice, err := cluster.Join("alice")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := alice.Close(); err != nil {
			t.Error(err)
		}
		cluster.destroy()
	})
	preconfigured, err := NewParty("preconfigured-bob", NewDirectory())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := preconfigured.Close(); err != nil {
			t.Error(err)
		}
	})
	want := preconfigured.PublicIdentity()
	if err := alice.Trust("bob", want); err != nil {
		t.Fatal(err)
	}
	if joined, err := cluster.Join("bob"); err == nil || joined != nil {
		t.Fatalf("join over an existing different trust pin = %v, %v; want refusal", joined, err)
	}
	got, err := alice.trustedIdentity("bob")
	if err != nil || got != want {
		t.Fatalf("trust pin after refused join = %v, %v; want original pin", got, err)
	}
	if _, _, err := cluster.dir.FetchForHandshake("bob"); err == nil {
		t.Fatal("refused join left a replacement directory listing")
	}
}
