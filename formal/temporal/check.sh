#!/bin/sh
# SPDX-License-Identifier: Apache-2.0

set -eu

cd "$(dirname "$0")"

if [ -z "${TLA2TOOLS_JAR:-}" ] || [ ! -f "$TLA2TOOLS_JAR" ]; then
	echo "ERROR: set TLA2TOOLS_JAR to TLA+ tools 1.7.3 tla2tools.jar" >&2
	exit 2
fi
if ! command -v java >/dev/null 2>&1; then
	echo "ERROR: Java 11 or later is required" >&2
	exit 2
fi

if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$@"; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$@"; }
else
	echo "ERROR: sha256sum or shasum is required" >&2
	exit 2
fi

sha256 -c SHA256SUMS

jar_digest=$(sha256 "$TLA2TOOLS_JAR")
pinned_jar=ae7a33bbe99e5a3783c28d826d20e0028fc87f5a8cc8f9520afab00eabbc0bb1
if [ "${jar_digest%% *}" != "$pinned_jar" ]; then
	echo "ERROR: tla2tools.jar is not the pinned TLA+ tools 1.7.3 file" >&2
	exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ake-temporal.XXXXXX")
cleanup()
{
	rm -f "$work"/*.log
	for state in "$work"/*-state; do
		[ -d "$state" ] || continue
		# A temporal counterexample leaves TLC's state and liveness
		# files in a timestamped subdirectory of its private metadir.
		for graph in "$state"/*; do
			[ -d "$graph" ] || continue
			rm -f "$graph"/*.st "$graph"/*.fp \
				"$graph"/nodes_* "$graph"/ptrs_*
			rmdir "$graph"
		done
		rmdir "$state"
	done
	rmdir "$work"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Stable terminal states are allowed. The Link adoption configurations check
# NoTerminalUnstable separately. Each graph has a private state directory.
run_tlc()
{
	config=$1
	module=${2:-LinkConvergence.tla}
	log="$work/$config.log"
	state="$work/$config-state"
	mkdir "$state"
	set -- -deadlock -workers 1 -fp 0 -metadir "$state" \
		-config "$config.cfg" "$module"
	if [ "$module" = InbandRekey.tla ]; then
		set -- -lncheck final -seed 1 "$@"
	fi
	set -- -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC "$@"
	if [ "$module" = InbandRekey.tla ]; then
		set -- -Xmx2g -XX:ActiveProcessorCount=2 "$@"
	fi
	status=0
	java "$@" >"$log" 2>&1 || status=$?
	if ! grep -q '^TLC2 Version 2\.18 of 20 March 2023 (rev: 3ea3222)$' \
		"$log"; then
		cat "$log" >&2
		echo "ERROR: $config did not run under the pinned TLC" >&2
		exit 1
	fi
}

# TLC reports the depth of a temporal counterexample's graph in the final
# progress line. Time and depth are observations, not acceptance criteria.
inband_statistics()
{
	awk '
		/^Progress\([0-9]+\)/ {
			depth = $1
			gsub(/[^0-9]/, "", depth)
		}
		/^The depth of the complete state graph search is / {
			depth = $NF + 0
		}
		/^Finished in / {
			sub(/^Finished in /, "")
			sub(/ at .*/, "")
			print "  depth " depth ", elapsed " $0
		}
	' "$log"
}

state_counts()
{
	printf '%s states generated, %s distinct states found, ' "$1" "$2"
	printf '%s states left on queue.\n' "$3"
}

# An exhaustive configuration must prove every checked property over exactly
# the recorded graph.
run_exhaustive()
{
	config=$1
	counts=$(state_counts "$2" "$3" 0)
	module=${4:-LinkConvergence.tla}
	run_tlc "$config" "$module"
	success='Model checking completed. No error has been found.'
	if [ "$status" -ne 0 ] ||
		! grep -qxF "$success" "$log" ||
		! grep -qxF "$counts" "$log"; then
		cat "$log" >&2
		echo "ERROR: $config failed its exhaustive check" >&2
		exit 1
	fi
	echo "$config.cfg: $counts"
	if [ "$module" = InbandRekey.tla ]; then
		inband_statistics
	fi
}

# A statement-state control adds exactly one forbidden transition and must
# violate the named safety invariant. Its finite counterexample is part of
# the recorded boundary, just as the Link controls' cycles are.
run_invariant_control()
{
	config=$1
	invariant=$2
	counts=$(state_counts "$3" "$4" "$5")
	run_tlc "$config" StatementState.tla
	if [ "$status" -ne 12 ] ||
		! grep -qxF "Error: Invariant $invariant is violated." \
			"$log" ||
		! grep -qxF "$counts" "$log"; then
		cat "$log" >&2
		echo "ERROR: $config failed its $invariant control" >&2
		exit 1
	fi
	echo "$config.cfg: $invariant violated; $counts"
}

# A control relaxes one group of premises and must violate EventuallyStable
# with a cycle that never reaches a stable state. Where TLC stops depends on
# when it checks liveness, so no state count is asserted. TLC runs with one
# worker and fingerprint polynomial 0, so each control prints
# the same counterexample on every run.
run_control()
{
	config=$1
	run_tlc "$config"
	if [ "$status" -ne 13 ] ||
		! grep -q '^Error: Temporal properties were violated\.$' \
			"$log" ||
		! grep -q '^Back to state [0-9][0-9]*: ' "$log"; then
		cat "$log" >&2
		echo "ERROR: $config did not give a non-converging cycle" >&2
		exit 1
	fi
	echo "$config.cfg: temporal properties violated by a cycle"
}

run_exhaustive fresh 313 157
run_exhaustive split 345 172
run_exhaustive fresh-persistence 313 157
run_exhaustive split-persistence 345 172
run_exhaustive lossy-safety 606601 68015
run_exhaustive loss-safety 59517 9947

run_control weak-fairness
run_control delivery-fairness
run_control expiry
run_control loss

run_exhaustive statement-safety 51 15 StatementState.tla
run_invariant_control statement-recovery-control NoRecoveredActivation 16 10 3
run_invariant_control statement-rollback-control SingleUse 50 18 3

# A temporal violation in this TLC release has no property name. Require
# exactly the named check in the configuration, including inline selections.
selected_check()
{
	awk '
		{ sub(/\\\*.*/, "") }
		{ for (i = 1; i <= NF; i++) {
			if ($i ~ /^(INVARIANTS?|PROPERT(Y|IES))$/) {
				section = $i ~ /^INV/ ? "invariant" : "property"
			} else if ($i ~ /^(SPECIFICATION|CONSTANTS?|VIEW)$/ ||
			    $i ~ /^(ACTION_)?CONSTRAINTS?$/) {
				section = ""
			} else if (section) {
				print section, $i
			}
		} }
	' "$1"
}

run_inband_control()
{
	config=inband-neg-$1
	kind=$2
	name=$3
	counts=$(state_counts "$4" "$5" "$6")
	section=property
	expected=13
	case "$kind" in
	invariant)
		section=invariant
		expected=12
		message="Error: Invariant $name is violated." ;;
	action) message="Error: Action property $name is violated." ;;
	temporal) message="Error: Temporal properties were violated." ;;
	*) exit 2 ;;
	esac
	if [ "$(selected_check "$config.cfg")" != "$section $name" ]; then
		echo "ERROR: $config must select $name alone" >&2
		exit 1
	fi
	run_tlc "$config" InbandRekey.tla
	if [ "$status" -ne "$expected" ] || ! grep -qxF "$message" "$log" ||
		! grep -qxF "$counts" "$log"; then
		cat "$log" >&2
		echo "ERROR: $config did not reach its recorded violation" >&2
		exit 1
	fi
	echo "$config.cfg: $name violated (exit $status); $counts"
	inband_statistics
}

run_exhaustive inband-candidate-expiry 1211 301 InbandRekey.tla
run_exhaustive inband-forged-rollover 2438318 139650 InbandRekey.tla
run_exhaustive inband-handoff 314089 28158 InbandRekey.tla
run_exhaustive inband-joined 81129 10659 InbandRekey.tla
run_exhaustive inband-kept 6886 210 InbandRekey.tla
run_exhaustive inband-link-ratio 127204 12620 InbandRekey.tla
run_exhaustive inband-link 50448 3672 InbandRekey.tla
run_exhaustive inband-mixed-aborts 68 27 InbandRekey.tla
run_exhaustive inband-mixed-owned 19672 3406 InbandRekey.tla
run_exhaustive inband-mixed-reset 116 44 InbandRekey.tla
run_exhaustive inband-progress-hostile 2584775 160982 InbandRekey.tla
run_exhaustive inband-progress-owned 370921 66984 InbandRekey.tla
run_exhaustive inband-progress-two-epochs 19745 4394 InbandRekey.tla
run_exhaustive inband-progress 74923 14364 InbandRekey.tla
run_exhaustive inband-rates 917931 87042 InbandRekey.tla
run_exhaustive inband-ratio 714262 90530 InbandRekey.tla
run_exhaustive inband-receive-abort 116183 20696 InbandRekey.tla
run_exhaustive inband-recover 130 86 InbandRekey.tla
run_exhaustive inband-regenerated 6741 1755 InbandRekey.tla
run_exhaustive inband-sign-owned 6436 1683 InbandRekey.tla
run_exhaustive inband-sign-standalone 6741 1755 InbandRekey.tla
run_exhaustive inband-spec-literal-fallback 123204 12220 InbandRekey.tla
run_exhaustive inband-third-owned 4273 710 InbandRekey.tla
run_exhaustive inband-wire 44694 11805 InbandRekey.tla

# Each row pins the kind, selected check and TLC counts for one control.
while read -r control kind name generated distinct queued; do
	run_inband_control "$control" "$kind" "$name" \
		"$generated" "$distinct" "$queued"
done <<'CONTROLS'
abort-charge action Escalation 41 18 8
abort-gap action Schedule 41 18 8
admission invariant Authenticates 9 5 3
age-clock invariant SealPolicy 889 142 76
age-seek invariant AgeSeek 337 65 39
answer-charge invariant EncapsulationBound 1799 580 189
answer-resend temporal LossRecovered 29 13 0
answer-reset invariant ResendBound 77 31 14
armed-fallback action SpecLiteralFallback 3324 525 200
ask-fair temporal SeekServiced 50448 3672 0
attempt-order action CandidateOrder 4048 1207 376
attempt-state invariant AttemptState 1072 365 140
attempt-timeout action Schedule 113 46 19
busy-high invariant IdentitySchedule 3068 526 220
cache-clock action AnswerClock 958 153 96
cache-timeout action Schedule 122 53 24
cached-bytes invariant CachedAnswer 122 53 24
candidate-fair temporal CandidateProgress 1211 301 0
clock-fair temporal InitiatorProgress 74923 14364 0
confirm-resend temporal LossRecovered 29 13 0
delivery-fair temporal LossRecovered 835 518 0
early-expiry invariant KeptDuration 35 3 0
early-high invariant IdentitySchedule 1871 266 128
encapsulation invariant EncapsulationBound 55 18 9
epoch-window invariant SignatureBound 383786 24894 7593
epoch invariant Agreement 582 223 102
eviction invariant KeptEviction 3040 130 36
expire-commit action CommitmentPersists 16745 4876 1135
expiry invariant KeptLive 68 5 1
failed-charge invariant EncapsulationBound 39 18 9
failure-charge invariant SignatureBound 1301 204 126
fallback-rearm action FallbackRearmed 5341 873 346
follow-fair temporal InitiatorProgress 74923 14364 0
follow-reset action Escalation 1193 425 174
follow-timeout action Escalation 1060 356 134
forge-enc-gate invariant VerificationAdmission 355 62 39
genuine-budget invariant VerificationAdmission 8184 1189 699
handshake-gap action Schedule 11 5 0
identity-fair temporal IdentityServiced 50448 3672 0
issue-output invariant RequestPolicy 337 65 39
kept-control invariant KeptOnlyReceives 58 5 2
kept-expires temporal KeptExpires 8330 254 0
kept-opener action KeptSilent 37355 5639 2402
kept-seal invariant KeptOnlyReceives 38 5 2
late-low invariant FirstAlarm 39 19 15
late-owned action LateAnswer 233 93 41
late-send action LateAnswer 233 93 41
mixed-abort action Escalation 51 24 3
mixed-reset action Escalation 35 17 3
ninth invariant KeptBound 3040 130 36
offer-resend temporal LossRecovered 16 7 0
offer-reset invariant ResendBound 10 6 2
old-answer invariant CommitmentEvidence 2067 607 190
open-i-resend temporal LossRecovered 29 14 0
open-i-reset invariant ResendBound 1031 341 127
open-r-reset invariant ResendBound 1070 364 140
opener-resend temporal LossRecovered 31 16 0
owned-handshake-seek action LinkEscalation 2015 448 83
owned-reset action Escalation 3300 563 17
owned-stop action Escalation 3300 563 17
previous-tag invariant Authenticates 44142 3380 1224
receive-tick action LinkEscalation 1686 397 100
renew action Renewal 11422 2398 1001
repeat-answer-reset invariant ResendBound 246 100 46
repeat-i-reset invariant ResendBound 43 19 8
repeat-open-r-reset invariant ResendBound 2315 728 199
repeat-reply-reset invariant ResendBound 1042 346 129
reply-check invariant Authorized 139 59 27
reply-resend temporal LossRecovered 25 12 0
reply-reset invariant ResendBound 287 118 57
request invariant RequestPolicy 337 65 39
resend-spacing invariant ResendBound 10 6 2
reservation-discard temporal ReservationReleased 6368 1664 0
reset-aborts action Schedule 7315 2243 661
responder-first invariant Authorized 287 118 57
retire-fair temporal CommitmentProgress 74923 14364 0
retired-state invariant RetiredState 8 7 5
retry-fair temporal CommitmentProgress 74923 14364 0
seal-age invariant SealPolicy 890 143 77
short-attempt invariant AttemptLifetime 7 3 0
short-candidate invariant CandidateLifetime 35 16 8
short-stage-reset invariant ResendBound 6684 1038 621
signature-budget invariant SignatureBound 1439 204 126
signature invariant Authenticates 5 4 2
sliding-window invariant SignatureBound 3711 514 313
stage-once invariant CompletionOnce 139 59 27
stage-reset invariant ResendBound 204 83 36
start-fair temporal DueOutcome 74923 14364 0
third-abort action Escalation 1037 287 74
third-request action LinkEscalation 3300 563 17
timely-delivery temporal LossRecovered 1892 704 0
timer-fair temporal InitiatorProgress 74923 14364 0
unusable action UnusableDestroyed 82 28 20
withheld-cache action LateAnswer 515 175 81
withheld-expiry temporal WithheldExpires 6741 1755 0
witness-fourth-completion invariant NoFourthCompletion 86880 18745 4068
witness-fourth-supersession action NoFourthSupersession 112247 23694 4782
witness-pending-start action NoPendingStart 2947 680 155
CONTROLS

for cfg in *.cfg; do
	if [ ! -d "$work/${cfg%.cfg}-state" ]; then
		echo "ERROR: $cfg was not run" >&2
		exit 1
	fi
done

echo "All configurations reached their expected results."
