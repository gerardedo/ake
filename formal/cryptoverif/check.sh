#!/bin/sh
# SPDX-License-Identifier: Apache-2.0

set -eu

cd "$(dirname "$0")"

cryptoverif=${CRYPTOVERIF:-cryptoverif}
first_line=$("$cryptoverif" -help 2>&1 | sed -n '1p')
case "$first_line" in
	"Cryptoverif 2.13."*) ;;
	*)
		echo "ERROR: CryptoVerif 2.13 is required; got: $first_line" >&2
		exit 2
		;;
esac
cryptoverif_path=$(command -v "$cryptoverif" || :)
if [ -z "$cryptoverif_path" ]; then
	echo "ERROR: CryptoVerif executable not found: $cryptoverif" >&2
	exit 2
fi

# The post-quantum library is pq.ocvl beside the default library of a
# CryptoVerif source distribution; CRYPTOVERIF_PQ_LIB names it otherwise.
if [ -n "${CRYPTOVERIF_PQ_LIB:-}" ]; then
	pq_library=$CRYPTOVERIF_PQ_LIB
else
	pq_library=$(dirname "$cryptoverif_path")/pq.ocvl
fi
if [ ! -f "$pq_library" ]; then
	echo "ERROR: CryptoVerif's pq.ocvl is required; got: $pq_library" >&2
	echo "Set CRYPTOVERIF_PQ_LIB to the path of pq.ocvl" >&2
	exit 2
fi
if [ -n "${CRYPTOVERIF_DEFAULT_LIB:-}" ]; then
	default_library=$CRYPTOVERIF_DEFAULT_LIB
else
	default_library=$(dirname "$cryptoverif_path")/default.ocvl
fi
if [ ! -f "$default_library" ]; then
	echo "ERROR: CryptoVerif's default.ocvl is required; got: $default_library" >&2
	echo "Set CRYPTOVERIF_DEFAULT_LIB to the path of default.ocvl" >&2
	exit 2
fi

if ! command -v m4 >/dev/null 2>&1; then
	echo "ERROR: m4 is required to expand the assumption interfaces" >&2
	exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
	echo "ERROR: python3 is required for the bounded Link fork checker" >&2
	exit 2
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
	echo "ERROR: Python 3.8 or newer is required for the bounded Link fork checker" >&2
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
for source in check.sh check-fork.py *.ocv assumptions/*.ocvl pins/*.txt; do
	if ! awk -v name="$source" '$2 == name { found=1 } END { exit !found }' SHA256SUMS; then
		echo "ERROR: $source is missing from SHA256SUMS" >&2
		exit 2
	fi
done

work=$(mktemp -d "${TMPDIR:-/tmp}/ake-cryptoverif.XXXXXX")

# The work directory holds private copies of both pinned libraries, expanded
# models and logs.
cleanup()
{
	if [ -d "$work/fork" ]; then
		rm -r "$work/fork"
	fi
	rm -f "$work"/*.ocv "$work"/*.log "$work/default.ocvl" "$work/pq.ocvl"
	rmdir "$work" || echo "WARNING: could not remove $work" >&2
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Pass the same private copies we hash to every model run.
cp "$default_library" "$work/default.ocvl"
default_library=$work/default.ocvl
cp "$pq_library" "$work/pq.ocvl"
pq_library=$work/pq.ocvl
default_digest=$(sha256 "$default_library")
if [ "${default_digest%% *}" != "39dd24bad19b25f1e5f19433e3f96680abdb53f4d55b3643b258dce5bb850dc9" ]; then
	echo "ERROR: default.ocvl differs from the pinned CryptoVerif 2.13 library" >&2
	exit 2
fi
pq_digest=$(sha256 "$pq_library")
if [ "${pq_digest%% *}" != "0f08ac6754b6d14f01901d3ecc61374e8da11a8212166c8e50b824829372a73a" ]; then
    echo "ERROR: pq.ocvl differs from the pinned CryptoVerif 2.13 post-quantum library" >&2
    exit 2
fi

expand_model()
{
	source=$1
	output=$2
	case "$output" in
	*/core-auth-ed.ocv | */core-auth-mixed-ed.ocv | \
	*/core-rekey-inband-origin-ed.ocv)
		m4 -DED_ROUTE -I . "$source" >"$output"
		;;
	*) m4 -I . "$source" >"$output" ;;
	esac
}

# Record each negative control once, with the positive run it changed.
# Model controls inherit that run's library. Static controls name the
# expanded positive source their weakened bound was taken from.
record_control()
{
	if awk -v id="$1" '$1 == id { seen=1 } END { exit !seen }' "$work/controls.log"; then
		echo "ERROR: duplicate control $1" >&2
		exit 1
	fi
	echo "$1 $2" >>"$work/controls.log"
}
: >"$work/controls.log"
: >"$work/positives.log"

# run_model name source [option ...]: every query must be proved.
run_model()
{
	name=$1
	source=$2
	shift 2
	if [ -f "$work/$name.log" ]; then
		echo "ERROR: duplicate positive run $name" >&2
		exit 1
	fi
	if [ "$#" -eq 0 ]; then
		library=default
		set -- -lib "$default_library"
	elif [ "$#" -eq 2 ] && [ "$1" = -lib ] && [ "$2" = "$pq_library" ]; then
		library=pq
	else
		echo "ERROR: unexpected library options for $name" >&2
		exit 1
	fi
	echo "$name $library" >>"$work/positives.log"
	expand_model "$source" "$work/$name.ocv"
	status=0
	"$cryptoverif" "$@" "$work/$name.ocv" >"$work/$name.log" 2>&1 ||
		status=$?
	if [ "$status" -ne 0 ] ||
		! grep -q '^All queries proved\.$' "$work/$name.log" ||
		grep -q 'Could not prove' "$work/$name.log"; then
		cat "$work/$name.log" >&2
		echo "ERROR: $name did not prove every query" \
			"(exit status $status)" >&2
		exit 1
	fi
}

# expect_proved name count [query]: the run proved exactly count queries,
# among them the one whose result line begins with query.
expect_proved()
{
	name=$1
	count=$2
	query=${3:-}
	proved=$(grep -c '^RESULT Proved ' "$work/$name.log" || :)
	if [ "$proved" -ne "$count" ] || { [ -n "$query" ] &&
		! grep -q "^RESULT Proved $query" "$work/$name.log"; }; then
		cat "$work/$name.log" >&2
		echo "ERROR: $name did not prove exactly $count queries" >&2
		exit 1
	fi
}

bit='bit secrecy of challenge_bit'

run_model core-auth core-auth.m4.ocv
expect_proved core-auth 4
run_model core-auth-ed core-auth.m4.ocv
expect_proved core-auth-ed 4
run_model core-auth-ml-pq core-auth.m4.ocv -lib "$pq_library"
expect_proved core-auth-ml-pq 4

run_model core-auth-mixed core-auth-mixed.m4.ocv
expect_proved core-auth-mixed 5
run_model core-auth-mixed-ed core-auth-mixed.m4.ocv
expect_proved core-auth-mixed-ed 5
run_model core-auth-mixed-ml-pq core-auth-mixed.m4.ocv -lib "$pq_library"
expect_proved core-auth-mixed-ml-pq 5

run_model core-pq-route core-pq-route.m4.ocv
expect_proved core-pq-route 1 "$bit"

run_model core-pq-route-pq core-pq-route.m4.ocv -lib "$pq_library"
expect_proved core-pq-route-pq 1 "$bit"

run_model core-pq-kdf-interface core-pq-kdf-interface.m4.ocv
expect_proved core-pq-kdf-interface 1 "$bit"

run_model core-pq-kdf-interface-pq core-pq-kdf-interface.m4.ocv \
	-lib "$pq_library"
expect_proved core-pq-kdf-interface-pq 1 "$bit"

equivalence='indistinguishability between game 1 and game 2'

# The query and its consumers use the same two oracle bodies. Both the
# advantage and the times below enter the consumer bound, where the number
# of Derive calls is padded by NUsers*NQueries.
expected_chaining_consumer_bound='<=(NUsers*NQueries*AdvExpand(time+NUsers*NQueries*time(CoreExpand),1+NQueries)+AdvOuter(time+NUsers*NQueries*time(CoreExpand),NUsers*NQueries)+NUsers*AdvInner(time+NUsers*NQueries*(time(InnerDPRF)+time(OuterDPRF)+time(CoreExpand)),NQueries))=>'

chaining_consumer_bound_matches()
{
	source=$1
	begin=$(grep -c 'AKE_CHAINING_CONSUMER_BOUND_BEGIN' "$source" || :)
	end=$(grep -c 'AKE_CHAINING_CONSUMER_BOUND_END' "$source" || :)
	if [ "$begin" -ne 1 ] || [ "$end" -ne 1 ]; then
		return 1
	fi
	actual=$(awk '
		/^equiv\(chaining_kdf\)$/ { in_equiv=1; next }
		in_equiv && /<=\(/ { capture=1 }
		capture { print }
		capture && /\)=>/ { exit }
	' "$source" |
		sed -e 's/(\* AKE_CHAINING_CONSUMER_BOUND_BEGIN \*)//' \
			-e 's/(\* AKE_CHAINING_CONSUMER_BOUND_END \*)//' |
		tr -d '[:space:]')
	[ "$actual" = "$expected_chaining_consumer_bound" ]
}

check_chaining_consumer_bound()
{
	if ! chaining_consumer_bound_matches "$1"; then
		echo "ERROR: $1 does not use the producer's pinned bound with #Derive = NUsers*NQueries" >&2
		exit 1
	fi
}

for mode in default pq; do
	case "$mode" in
	default) suffix=; set -- ;;
	pq) suffix=-pq; set -- -lib "$pq_library" ;;
	esac
	producer=core-pq-kdf-chaining$suffix
	run_model "$producer" core-pq-kdf-chaining.m4.ocv "$@"
	expect_proved "$producer" 1 "$equivalence"
	while IFS= read -r result; do
		if ! grep -Fxq "$result" "$work/$producer.log"; then
			echo "ERROR: $producer no longer establishes the bound used by its consumers: $result" >&2
			exit 1
		fi
	done <<'CHAINING_BOUND'
RESULT Proved indistinguishability between game 1 and game 2 up to probability #Derive * AdvExpand(time_3, 1 + NQueries) + AdvOuter(time_2, #Derive) + NUsers * AdvInner(time_1, NQueries)
RESULT time_1 = #Derive * time(CoreExpand) + #Derive * time(OuterDPRF) + time + #Derive * time(InnerDPRF)
RESULT time_2 = time + time(context for game 9) = #Derive * time(CoreExpand) + time
RESULT time_3 = time + #Derive * time(CoreExpand)
CHAINING_BOUND
	for consumer in core-pq-kdf-chaining-consumer core-link-replay-leaf; do
		run_model "$consumer$suffix" "$consumer.m4.ocv" "$@"
		expect_proved "$consumer$suffix" 1 "$bit"
		check_chaining_consumer_bound "$work/$consumer$suffix.ocv"
		if ! grep -q '^Applying equivalence chaining_kdf ' \
			"$work/$consumer$suffix.log" ||
			! grep '^RESULT Proved ' "$work/$consumer$suffix.log" |
				grep 'AdvInner(' | grep 'AdvOuter(' | grep -q 'AdvExpand('; then
			echo "ERROR: $consumer$suffix did not apply the pinned chaining producer bound" >&2
			exit 1
		fi
		if [ "$mode" = default ] &&
			[ "$consumer" = core-pq-kdf-chaining-consumer ]; then
			sed 's/NUsers\*NQueries\*AdvExpand/NQueries*AdvExpand/' \
				"$work/$consumer.ocv" >"$work/chaining-bound-weakened.ocv"
			if cmp -s "$work/$consumer.ocv" "$work/chaining-bound-weakened.ocv"; then
				echo "ERROR: chaining consumer-bound mutation changed nothing" >&2
				exit 1
			fi
			if chaining_consumer_bound_matches "$work/chaining-bound-weakened.ocv"; then
				echo "ERROR: weakened chaining consumer bound passed its static pin" >&2
				exit 1
			fi
			sed '/AKE_CHAINING_CONSUMER_BOUND_BEGIN/i\
    2 *' "$work/$consumer.ocv" >"$work/chaining-bound-outside-marker.ocv"
			if cmp -s "$work/$consumer.ocv" "$work/chaining-bound-outside-marker.ocv"; then
				echo "ERROR: chaining outside-marker mutation changed nothing" >&2
				exit 1
			fi
			if chaining_consumer_bound_matches "$work/chaining-bound-outside-marker.ocv"; then
				echo "ERROR: chaining bound outside its markers passed the complete-clause pin" >&2
				exit 1
			fi
			record_control chaining-bound-weakened "$consumer"
			record_control chaining-bound-outside-marker "$consumer"
		fi
	done
	run_model "core-link-replay-witness$suffix" core-link-replay-witness.m4.ocv "$@"
	expect_proved "core-link-replay-witness$suffix" 1 "$equivalence"
done

# Pin the entire probability clause in each expanded consumer. The
# producer's two oracle bodies come from the same m4 interface (the six
# protocol consumers substitute only their existing 32/48-byte types).
root_bound_matches()
{
	root_clause=$(awk '
		/^equiv\(root_extract32\)$/ { n++; active=1; next }
		active && /<=\(/ { capture=1 }
		capture { print }
		capture && /\)=>/ { active=0; capture=0 }
		END { if (n != 1 || active || capture) exit 1 }
	' "$1") || return 1
	actual=$(printf '%s' "$root_clause" | tr -d '[:space:]')
	[ "$actual" = '<=(AdvRootOuter(time,NRoots)+AdvRootInner(time+(NRoots+NRoots*NCalls)*time(RootOuter),NRoots))=>' ]
}

for mode in default pq; do
	case "$mode" in
	default) suffix=; set -- ;;
	pq) suffix=-pq; set -- -lib "$pq_library" ;;
	esac
	producer=core-root-extract32$suffix
	run_model "$producer" core-root-extract32.m4.ocv "$@"
	expect_proved "$producer" 1 "$equivalence"
	# Include every RESULT line so an added term or time definition fails.
	grep '^RESULT ' "$work/$producer.log" >"$work/root-producer-result.log"
	if ! diff -u - "$work/root-producer-result.log" <<'ROOT_BOUND'
RESULT Proved indistinguishability between game 1 and game 2 up to probability AdvRootOuter(time_2, NRoots) + AdvRootInner(time_1, NRoots)
RESULT time_1 = time + time(context for game 1) = (NRoots + #GetPRK) * time(RootOuter) + time
RESULT time_2 = time + time(context for game 3) = time
ROOT_BOUND
	then
		echo "ERROR: $producer no longer establishes the root consumer bound" >&2
		exit 1
	fi
	run_model "core-root-extract32-consumer$suffix" core-root-extract32-consumer.m4.ocv "$@"
	expect_proved "core-root-extract32-consumer$suffix" 1 "$bit"
	run_model "core-root-extract32-witness$suffix" core-root-extract32-witness.m4.ocv "$@"
	expect_proved "core-root-extract32-witness$suffix" 1 "$equivalence"
done

run_model core-pq-route-bridge core-pq-route-bridge.m4.ocv
expect_proved core-pq-route-bridge 1 "$bit"

run_model core-pq-route-bridge-pq core-pq-route-bridge.m4.ocv \
	-lib "$pq_library"
expect_proved core-pq-route-bridge-pq 1 "$bit"

run_model core-pq-kdf core-pq-kdf.m4.ocv
expect_proved core-pq-kdf 1 "$bit"

run_model core-link-rollback-pq core-link-rollback-pq.m4.ocv \
	-lib "$pq_library"
expect_proved core-link-rollback-pq 2 "$bit"

run_model core-link-salt-trial core-link-salt-trial.m4.ocv
expect_proved core-link-salt-trial 2 "$bit"

run_model core-chain core-chain.ocv
expect_proved core-chain 1 "$bit"

run_model core-rekey-confirmation core-rekey-confirmation.m4.ocv
expect_proved core-rekey-confirmation 2

run_model core-session-records core-session-records.ocv
expect_proved core-session-records 2 "$bit"

run_model core-classical-route core-classical-route.m4.ocv
expect_proved core-classical-route 2 "$bit"

run_model core-confirmation core-confirmation.m4.ocv
expect_proved core-confirmation 2

run_model core-accepted-fs core-accepted-fs.m4.ocv
expect_proved core-accepted-fs 2 "$bit"

run_model core-rekey-carried-route core-rekey-carried-route.m4.ocv
expect_proved core-rekey-carried-route 2 "$bit"

run_model core-rekey-input-route core-rekey-input-route.m4.ocv
expect_proved core-rekey-input-route 2 "$bit"

# The in-band rekey: its input on each of the two routes, at both endpoints
# of an exchange family, the admission key and the instance identifier
# beside the other expansions of a root, and the origin of the two signed
# messages through each signature component.  The note states these results
# for a classical adversary, so no run uses pq.ocvl.
inband_input='secrecy of answer_input'
inband_initiator='secrecy of initiator_input'
inband_common='event(InputsDiffer) ==> false'
for route in kem dh; do
	case "$route" in
	kem) inband_source=core-rekey-inband-input-kem.ocv ;;
	dh) inband_source=core-rekey-inband-input-dh.m4.ocv ;;
	esac
	run_model "core-rekey-inband-input-$route" "$inband_source"
	expect_proved "core-rekey-inband-input-$route" 3 "$inband_input"
	expect_proved "core-rekey-inband-input-$route" 3 "$inband_initiator"
	expect_proved "core-rekey-inband-input-$route" 3 "$inband_common"
done

run_model core-rekey-inband-admit core-rekey-inband-admit.m4.ocv
expect_proved core-rekey-inband-admit 5 'secrecy of carried_secret'
expect_proved core-rekey-inband-admit 5 'secrecy of withheld_admit_key'
expect_proved core-rekey-inband-admit 5 'secrecy of withheld_instance_id'

run_model core-rekey-inband-origin core-rekey-inband-origin.m4.ocv
expect_proved core-rekey-inband-origin 2
run_model core-rekey-inband-origin-ed core-rekey-inband-origin.m4.ocv
expect_proved core-rekey-inband-origin-ed 2

run_model statement-forward-secure statement-forward-secure.ocv
expect_proved statement-forward-secure 1

for consumer in core-root-extract32-consumer core-root-extract32-consumer-pq \
	core-rekey-carried-route core-rekey-input-route core-rekey-confirmation \
	core-rekey-inband-admit core-link-rollback-pq core-link-salt-trial; do
	if ! root_bound_matches "$work/$consumer.ocv" ||
		! grep -q '^Applying equivalence root_extract32 ' "$work/$consumer.log" ||
		! grep '^RESULT Proved ' "$work/$consumer.log" | grep 'AdvRootInner(' | grep -q 'AdvRootOuter('; then
		echo "ERROR: $consumer did not apply the pinned root producer bound" >&2
		exit 1
	fi
done
root_direct=core-root-extract32-consumer
sed 's/NRoots + NRoots\*NCalls/NRoots + NCalls/' "$work/$root_direct.ocv" >"$work/root-bound-weakened.ocv"
if cmp -s "$work/$root_direct.ocv" "$work/root-bound-weakened.ocv" ||
	root_bound_matches "$work/root-bound-weakened.ocv"; then
	echo "ERROR: the root consumer bound pin accepted an undersized call cap" >&2
	exit 1
fi
record_control root-bound-weakened "$root_direct"

# expect_unproved_edit name base query -e expression ...: the base model
# edited by sed must fail to prove query.  Each expression must change the
# base by itself and the mutant must differ from the base, so an edit whose
# pattern no longer matches fails the checker instead of leaving the model
# unchanged or partly changed.  The run must end in a "RESULT Could not
# prove" line that contains query.  CryptoVerif lists every unproved query
# on that one line, in no fixed order, so query is matched as a substring,
# and that substring must occur in exactly one "RESULT Proved" line of the
# base run, so it names one query.  Three random-oracle deletions come
# before a Gap-DH step that needs the oracle step: classical-no-rom,
# accepted-fs-no-rom and inband-dh-no-rom.  They name that equivalence, and
# auth-injective-before-take names the query its own edit creates, so for
# those four it must occur in none.  Only those three deletions may instead
# end in a failed cryptographic transformation, and the last transformation
# the run attempted must be the equivalence that query names.  The fourth
# random-oracle deletion, inband-kem-no-rom, has no step after it and is
# held to the rule of every other control.  Any other outcome, including a
# syntax error, fails the checker.
expect_unproved_edit()
{
	name=$1
	base=$2
	query=$3
	shift 3
	if [ -z "$query" ] || [ "$#" -eq 0 ]; then
		echo "ERROR: $name: an expected query and an edit are required" >&2
		exit 1
	fi
	# The query must name exactly one query of the base, all of which the
	# base proved. The three random-oracle deletions before a Gap-DH step
	# name an equivalence, and auth-injective-before-take names the query
	# its own edit creates, so for those four the base must prove no query
	# that the text names.
	named=$(grep '^RESULT Proved ' "$work/$base.log" |
		grep -c -F -e "$query" || :)
	case "$name" in
	classical-no-rom | accepted-fs-no-rom | inband-dh-no-rom | \
	auth-injective-before-take)
		wanted=0 ;;
	*) wanted=1 ;;
	esac
	if [ "$named" -ne "$wanted" ]; then
		echo "ERROR: $name: '$query' names $named proved queries of" \
			"$base, not $wanted" >&2
		exit 1
	fi
	sed "$@" "$work/$base.ocv" >"$work/$name.ocv"
	if cmp -s "$work/$base.ocv" "$work/$name.ocv"; then
		echo "ERROR: $name: the edit leaves $base unchanged" >&2
		exit 1
	fi
	while [ "$#" -gt 0 ]; do
		if [ "$1" != -e ] || [ "$#" -lt 2 ]; then
			echo "ERROR: $name: each edit must be one -e expression" >&2
			exit 1
		fi
		if sed -e "$2" "$work/$base.ocv" |
			cmp -s "$work/$base.ocv" -; then
			echo "ERROR: $name: '$2' does not change $base" >&2
			exit 1
		fi
		shift 2
	done
	status=0
	base_library=$(awk -v base="$base" '$1 == base {print $2}' "$work/positives.log")
	case "$base_library" in
	pq)
		"$cryptoverif" -lib "$pq_library" "$work/$name.ocv" \
			>"$work/$name.log" 2>&1 || status=$?
		;;
	default)
		"$cryptoverif" -lib "$default_library" "$work/$name.ocv" \
			>"$work/$name.log" 2>&1 || status=$?
		;;
	*) echo "ERROR: missing or ambiguous positive library for $base" >&2; exit 1 ;;
	esac
	if grep -q '^All queries proved\.$' "$work/$name.log"; then
		cat "$work/$name.log" >&2
		echo "ERROR: $name still proved every query" >&2
		exit 1
	fi
	last=$(sed -n '$p' "$work/$name.log")
	failed=false
	if [ "$status" -eq 0 ]; then
		case "$last" in
		"RESULT Could not prove "*"$query"*) failed=true ;;
		esac
	fi
	case "$name" in
	classical-no-rom | accepted-fs-no-rom | inband-dh-no-rom)
		tried=$(grep -F -e 'Trying equivalence ' "$work/$name.log" |
			sed -n '$p')
		if [ "$status" -eq 2 ] &&
			[ "$last" = 'Error: Cryptographic transformation failed' ]; then
			case "$tried" in
			"Trying equivalence $query with "*"Failed." | \
			"Trying equivalence $query with "*"Failed:")
				failed=true ;;
			esac
		fi
		;;
	esac
	if [ "$failed" != true ]; then
		cat "$work/$name.log" >&2
		echo "ERROR: $name did not fail at $query" \
			"(exit status $status)" >&2
		exit 1
	fi
	record_control "$name" "$base"
}

# expect_unproved name base query pattern: deleting the proof-script line
# that matches pattern must leave query unproved.  The pattern must match
# exactly one line of the model, and that line must be a whole step ending
# in ";", so the deletion cannot leave half a step behind.
expect_unproved()
{
	matches=$(grep -c -e "$4" "$work/$2.ocv" || :)
	steps=$(grep -e "$4" "$work/$2.ocv" | grep -c ';$' || :)
	if [ "$matches" -ne 1 ] || [ "$steps" -ne 1 ]; then
		echo "ERROR: $1: '$4' is not exactly one whole step" >&2
		exit 1
	fi
	expect_unproved_edit "$1" "$2" "$3" -e "/$4/d"
}

# The query each mutant must leave unproved, as text of CryptoVerif's
# result line: a correspondence is named by its premise event.
taken='event(Taken('
pre_take='inj-event(PreTakeVerified('
spk='event(VerifiedSPK('
otk='event(VerifiedOTK('
taken_session='event(TakenSession('
taken_envelope='event(TakenEnvelope('
taken_slot='event(TakenSlot('
link_origin='event(LinkRecordOpened('
committed='event(ResponderCommitted('
verified='event(InitiatorVerified('
session_origin='event(SessionRecordOpened('
classical_origin='event(ClassicalRecordOpened('
first_origin='event(ResponderOpenedFirst(sid, message)) ==>'
reply_origin='event(InitiatorAcceptedReply('
next='secrecy of next_rekey_secret'
# The random-oracle deletions stop at the GDH step that needs them.
gdh='gdh(RouteDH)'

expect_unproved auth-no-initiator-ml core-auth "$taken" \
	'crypto uf_cma(MLSign) initiator_ml'
expect_unproved auth-no-responder-ml core-auth "$spk" \
	'crypto uf_cma(MLSign) responder_ml'
expect_unproved auth-no-initiator-ed core-auth-ed "$taken" \
	'crypto uf_cma(EdSign) initiator_ed'
expect_unproved auth-no-responder-ed core-auth-ed "$spk" \
	'crypto uf_cma(EdSign) responder_ed'
expect_unproved_edit auth-without-ml-check core-auth "$taken" \
    -e 's/MLCheck(rep,mp,ms) [&][&] EdCheck(rep,ep,es)/EdCheck(rep,ep,es)/'
expect_unproved_edit auth-without-ed-check core-auth-ed "$taken" \
    -e 's/MLCheck(rep,mp,ms) [&][&] EdCheck(rep,ep,es)/MLCheck(rep,mp,ms)/'
expect_unproved_edit auth-without-sha512-collision core-auth "$taken" \
    -e 's/RepresentativeFrame(SHA512Digest/RepresentativeFrame(UncheckedSHA512Digest/g'

# Exercise the observation points individually. The standalone SPK check
# has no OTK prerequisite. Non-injective signature validation may repeat.
expect_unproved_edit auth-no-standalone-spk-check core-auth "$spk" \
    -e 's/if CompositeCheck(sm,b,ssig) then (/if true then (/'
expect_unproved_edit auth-no-standalone-otk-check core-auth "$otk" \
    -e 's/if CompositeCheck(om,b,osig) then (/if true then (/'
expect_unproved_edit auth-injective-before-take core-auth "$pre_take" \
    -e 's/^  event(PreTakeVerified(a,b,m)) ==> event(Started(a,b,m))\./  inj-event(PreTakeVerified(a,b,m)) ==> inj-event(Started(a,b,m))./'
expect_unproved_edit auth-repeated-successful-take core-auth "$taken" \
    -e 's/Take(a:identity_public_t/foreach duplicate <= NDeliveries do Take(a:identity_public_t/'

expect_unproved auth-mixed-no-initiator-ml core-auth-mixed \
	"$taken_session" 'crypto uf_cma(MLSign) initiator_ml'
expect_unproved auth-mixed-no-initiator-ed core-auth-mixed-ed \
	"$taken_session" 'crypto uf_cma(EdSign) initiator_ed'
expect_unproved_edit auth-mixed-without-sha512-collision core-auth-mixed \
	"$taken_session" \
	-e 's/RepresentativeFrame(SHA512Digest/RepresentativeFrame(UncheckedSHA512Digest/g'
expect_unproved_edit auth-mixed-without-session-check core-auth-mixed \
	"$taken_session" \
	-e '/let SessionInput/,/event PreTakeSession/s/if CompositeCheck(m,a,sig) then (/if true then (/'
expect_unproved_edit auth-mixed-without-envelope-check core-auth-mixed \
	"$taken_envelope" \
	-e '/let EnvelopeInput/,/event PreTakeEnvelope/s/if CompositeCheck(m,a,sig) then (/if true then (/'
expect_unproved_edit auth-mixed-repeated-successful-take core-auth-mixed \
	"$taken_slot" \
	-e 's/^            Take(/            foreach duplicate <= NDeliveries do Take(/'

expect_unproved pq-no-kem core-pq-route "$bit" 'crypto ind_cca2(Encap)'
expect_unproved pq-no-dprf core-pq-route "$bit" 'crypto prf(CoreKDF)'
expect_unproved pq-no-aead-cpa core-pq-route "$bit" \
	'crypto ind_cpa(SealFirstRecord)'
expect_unproved pq-no-directional-prf core-pq-route "$bit" \
	'crypto prf(ExpandI2R)'
expect_unproved pq-no-aead-integrity core-pq-route "$bit" \
	'crypto int_ctxt(SealFirstRecord)'

expect_unproved_edit pq-kdf-interface-ignores-dh core-pq-kdf-interface \
	"$bit" \
	-e '/const OuterCompressionPoint: outer_point_t\./a\
const FixedDH: dh_tuple_t.' \
	-e 's/DHChaining(dh)/DHChaining(FixedDH)/'
expect_unproved_edit pq-kdf-interface-no-dh-collision core-pq-kdf-interface \
	"$bit" \
	-e '/^expand FixedCollisionResistant_hash($/,/^)\.$/c\
fun DHChaining(dh_tuple_t): dh_chaining_t.'
expect_unproved_edit pq-kdf-interface-ideal-ignores-info core-pq-kdf-interface \
	"$bit" \
	-e 's/defined(first_marker\[ri\], dh\[ri\]) [&][&] dh = dh\[ri\] then (/defined(first_marker[ri], ideal_first_root[ri], dh[ri]) \&\& dh = dh[ri] then (/' \
	-e 's/return(Result(ideal_extra_root))$/return(Result(ideal_first_root[parent_first]))/'

expect_unproved_edit chaining-ideal-ignores-c2 core-pq-kdf-chaining-pq "$equivalence" \
	-e 's/c2 = c2\[first\] \&\& info = info\[first\]/info = info[first]/' \
	-e 's/c2 = c2\[extra\] \&\& info = info\[extra\]/info = info[extra]/'
expect_unproved_edit chaining-ideal-ignores-info core-pq-kdf-chaining-pq "$equivalence" \
	-e 's/c2 = c2\[first\] \&\& info = info\[first\]/c2 = c2[first]/' \
	-e 's/c2 = c2\[extra\] \&\& info = info\[extra\]/c2 = c2[extra]/'
expect_unproved chaining-direct-no-bridge core-pq-kdf-chaining-consumer-pq \
	"$bit" 'crypto chaining_kdf'
expect_unproved_edit replay-leaf-split core-link-replay-leaf-pq "$bit" \
	-e '/^    replacement <-R leaf_t;/a\
    second_replacement <-R leaf_t;' \
	-e '/let base2 = if challenge_bit/,/else replacement in/s/else replacement in/else second_replacement in/'
expect_unproved_edit replay-leaf-refusal-alias core-link-replay-leaf-pq "$bit" \
	-e '/^process$/,$s/SessionExpand(\([^,]*\), BaseLabel)/SessionExpand(\1, RefusalLabel)/g'
expect_unproved_edit replay-leaf-other-info-alias core-link-replay-leaf-pq "$bit" \
	-e 's/let other_info = KDFInfo(KEMPublic(key_seed), ciphertext, other_fields)/let other_info = KDFInfo(KEMPublic(key_seed), ciphertext, selected_fields)/'
expect_unproved replay-leaf-no-kem core-link-replay-leaf-pq "$bit" \
	'crypto ind_cca2(Encap)'
expect_unproved replay-leaf-no-chaining core-link-replay-leaf-pq "$bit" \
	'crypto chaining_kdf'
expect_unproved replay-leaf-no-session-expand core-link-replay-leaf-pq "$bit" \
	'crypto prf(SessionExpand)'
expect_unproved_edit replay-witness-lost-take core-link-replay-witness-pq "$equivalence" \
	-e 's/insert Completed(Life2)/insert Completed(Life1)/'

# The post-quantum configuration of each base is the source of these edits.
expect_unproved root-no-inner core-root-extract32-pq "$equivalence" 'crypto root_inner32'
expect_unproved root-no-outer core-root-extract32-pq "$equivalence" 'crypto root_outer48'
expect_unproved root-direct-no-bridge core-root-extract32-consumer-pq "$bit" 'crypto root_extract32'
# Use the same changed repeat expression in the producer and the explicit
# two-call schedule. The initial reference output retains its root's PRK.
resample='s/^letfun RepeatPRK(prk: prk48_t) = prk\.$/letfun RepeatPRK(prk: prk48_t) = new fresh: prk48_t; fresh./'
expect_unproved_edit root-producer-resamples core-root-extract32-pq "$equivalence" -e "$resample"
expect_unproved_edit root-witness-resamples core-root-extract32-witness-pq "$equivalence" -e "$resample"

expect_unproved pq-bridge-no-kem core-pq-route-bridge "$bit" \
	'crypto ind_cca2(Encap)'
expect_unproved pq-bridge-no-inner-dprf core-pq-route-bridge "$bit" \
	'crypto prf(InnerDPRF)'
expect_unproved pq-bridge-no-outer-dprf core-pq-route-bridge "$bit" \
	'crypto prf(OuterDPRF)'
expect_unproved pq-bridge-no-core-expand core-pq-route-bridge "$bit" \
	'crypto prf(ExpandCore)'
expect_unproved pq-bridge-no-directional-prf core-pq-route-bridge "$bit" \
	'crypto prf(ExpandI2R)'
expect_unproved pq-bridge-no-aead-integrity core-pq-route-bridge "$bit" \
	'crypto int_ctxt(SealFirstRecord)'
expect_unproved pq-bridge-no-aead-cpa core-pq-route-bridge "$bit" \
	'crypto ind_cpa(SealFirstRecord)'
expect_unproved_edit pq-bridge-no-dh-collision core-pq-route-bridge "$bit" \
	-e '/^expand FixedCollisionResistant_hash($/,/^)\.$/c\
fun DHChaining(dh_tuple_t): dh_chaining_t.'

expect_unproved pq-kdf-no-inner core-pq-kdf "$bit" 'crypto prf(InnerDPRF)'
expect_unproved pq-kdf-no-outer core-pq-kdf "$bit" 'crypto prf(OuterDPRF)'
expect_unproved pq-kdf-no-expand core-pq-kdf "$bit" 'crypto prf(ExpandCore)'
expect_unproved pq-kdf-no-aead core-pq-kdf "$bit" \
	'crypto ind_cpa(SealWithRoot)'

expect_unproved link-rollback-no-kem core-link-rollback-pq "$bit" \
	'crypto ind_cca2(Encap)'
expect_unproved link-rollback-no-core-kdf core-link-rollback-pq "$bit" \
	'crypto prf(CoreKDF)'
expect_unproved_edit link-rollback-no-extract-root core-link-rollback-pq \
	"$bit" -e '/crypto root_extract32/d'
expect_unproved link-rollback-no-aead core-link-rollback-pq "$bit" \
	'crypto ind_cpa(SealLinkRecord)'
expect_unproved link-rollback-no-integrity core-link-rollback-pq \
	"$link_origin" 'crypto int_ctxt(SealLinkRecord)'
expect_unproved link-rollback-no-ratchet core-link-rollback-pq "$bit" \
	'crypto prf(Ratchet)'
expect_unproved_edit link-rollback-constant-salt core-link-rollback-pq \
	"$link_origin" \
	-e '/^process$/,$s/SaltInfo(salt)/SaltInfo(ConstantSalt)/g' \
		-e '/const R2IDirection: direction_t\./a\
const ConstantSalt: salt_t.'
expect_unproved_edit link-rollback-no-expand-root core-link-rollback-pq \
	"$bit" -e '/crypto prf(ExpandRoot)/d'
expect_unproved link-rollback-no-expand-session core-link-rollback-pq "$bit" \
	'crypto prf(ExpandSession)'
expect_unproved_edit link-trial-no-extract-root core-link-salt-trial \
	"$bit" -e '/crypto root_extract32/d'
expect_unproved_edit link-trial-no-expand-root core-link-salt-trial \
	"$bit" -e '/crypto prf(ExpandRoot)/d'
expect_unproved link-trial-no-integrity core-link-salt-trial \
	"$link_origin" 'crypto int_ctxt(SealLinkRecord)'
expect_unproved link-trial-no-aead core-link-salt-trial "$bit" \
	'crypto ind_cpa(SealLinkRecord)'
expect_unproved link-trial-no-ratchet core-link-salt-trial "$bit" \
	'crypto prf(Ratchet)'
expect_unproved_edit link-trial-constant-salt core-link-salt-trial \
	"$link_origin" \
	-e '/^process$/,$s/SaltInfo(salt)/SaltInfo(ConstantSalt)/g' \
		-e '/const R2IDirection: direction_t\./a\
const ConstantSalt: salt_t.'

expect_unproved chain-no-ratchet-prf core-chain "$bit" 'crypto prf(Ratchet)'
expect_unproved chain-no-aead core-chain "$bit" 'crypto ind_cpa(SealRecord)'
expect_unproved_edit chain-reveals-initial-state core-chain "$bit" \
	-e 's/                chain3/                chain0/'

expect_unproved rekey-confirmation-no-extract-root \
	core-rekey-confirmation "$committed" 'crypto root_extract32'
expect_unproved rekey-confirmation-no-confirm-mac \
	core-rekey-confirmation "$committed" 'crypto suf_cma(ConfirmationMAC)'
expect_unproved_edit rekey-confirmation-reflected-direction \
	core-rekey-confirmation "$verified" \
	-e '/Verify(value:confirmation_t)/,/event InitiatorVerified/s/ResponderDirection/InitiatorDirection/'
expect_unproved_edit rekey-confirmation-unbound-attempt \
	core-rekey-confirmation "$verified" \
	-e '/Verify(value:confirmation_t)/,/event InitiatorVerified/s/value_epoch = epoch [&][&] value_attempt = attempt [&][&]/value_epoch = epoch \&\& true \&\&/' \
	-e '/Verify(value:confirmation_t)/,/event InitiatorVerified/s/binding,value_epoch,value_attempt,ResponderDirection/binding,value_epoch,attempt,ResponderDirection/'
# One root sampled once and shared by every candidate: a tag issued for
# one candidate is accepted by another with the same binding, epoch and
# attempt, so the candidate index no longer identifies the origin.
expect_unproved_edit rekey-confirmation-shared-root \
	core-rekey-confirmation "$committed" \
	-e '/^      root <-R epoch_root_t;$/d' \
	-e '/^      let prk = Extract32(root) in$/d' \
	-e '/^process$/a\
Start() :=\
root <-R epoch_root_t;\
let prk = Extract32(root) in\
return();'
# The responder checks the received tag against its own attempt instead
# of the received one, so it commits to an attempt the initiator never
# staged.
expect_unproved_edit rekey-confirmation-received-attempt \
	core-rekey-confirmation "$committed" \
	-e '/Accept(value:confirmation_t)/,/event ResponderCommitted/s/binding,value_epoch,value_attempt,InitiatorDirection/binding,value_epoch,attempt,InitiatorDirection/'

expect_unproved session-records-no-expand core-session-records "$bit" \
	'crypto prf(ExpandSession)'
expect_unproved session-records-no-integrity core-session-records \
	"$session_origin" 'crypto int_ctxt(SealSessionRecord)'
expect_unproved session-records-no-aead core-session-records "$bit" \
	'crypto ind_cpa(SealSessionRecord)'
expect_unproved_edit session-records-no-origin-events \
	core-session-records "$session_origin" \
	-e '/^            event SessionRecordSealed(/,/^            );/d'
expect_unproved_edit session-records-no-direction-separation \
	core-session-records "$session_origin" \
	-e 's/ExpandSession(root,R2ILabel)/ExpandSession(root,I2RLabel)/'

expect_unproved classical-no-rom core-classical-route "$gdh" \
	'crypto rom(CoreHash)'
expect_unproved classical-no-gdh core-classical-route "$bit" \
	'crypto gdh(RouteDH)'
expect_unproved classical-no-directional-prf core-classical-route "$bit" \
	'crypto prf(ExpandI2R)'
expect_unproved classical-no-aead-integrity core-classical-route \
	"$classical_origin" 'crypto int_ctxt(SealFirstRecord)'
expect_unproved classical-no-aead-cpa core-classical-route "$bit" \
	'crypto ind_cpa(SealFirstRecord)'

expect_unproved confirmation-no-first-integrity core-confirmation \
	"$first_origin" 'crypto int_ctxt(SealFirstRecord)'
expect_unproved confirmation-no-reply-integrity core-confirmation \
	"$reply_origin" 'crypto int_ctxt(SealReplyRecord)'

expect_unproved accepted-fs-no-rom core-accepted-fs "$gdh" \
	'crypto rom(CoreHash)'
# This game's GDH step spans two lines; delete both.
expect_unproved_edit accepted-fs-no-gdh core-accepted-fs "$bit" \
	-e '/crypto gdh(RouteDH)/,/responder_otk -> b \.];/d'
expect_unproved accepted-fs-no-directional-prf core-accepted-fs "$bit" \
	'crypto prf(ExpandI2R)'
expect_unproved accepted-fs-no-aead-cpa core-accepted-fs "$bit" \
	'crypto ind_cpa(SealFirstRecord)'

for route in core-rekey-carried-route core-rekey-input-route; do
	expect_unproved "$route-no-hidden-prf" "$route" "$next" \
		'crypto prf(HiddenMAC)'
	expect_unproved "$route-no-xor" "$route" "$next" \
		'crypto remove_xor(Xor48)'
	expect_unproved "$route-no-combined-prf" "$route" "$next" \
		'crypto prf(CombinedMAC)'
	expect_unproved "$route-no-extract-root" "$route" "$bit" \
		'crypto root_extract32'
	expect_unproved "$route-no-expand-prf" "$route" "$bit" \
		'crypto prf(ExpandEpoch)'
	expect_unproved "$route-no-aead-cpa" "$route" "$bit" \
		'crypto ind_cpa(SealEpochRecord)'
done

# The in-band input: each route's assumption and each route's oracle step
# are deleted in turn.  The X25519 route's oracle deletion stops at the
# Gap-DH step that needs it, as the two classical ones do.
gdh_xdh='gdh(XDH)'
expect_unproved inband-kem-no-kem core-rekey-inband-input-kem \
	"$inband_input" 'crypto ind_cca2(Encap)'
expect_unproved inband-kem-no-rom core-rekey-inband-input-kem \
	"$inband_input" 'crypto rom(InbandKDF)'
expect_unproved inband-dh-no-gdh core-rekey-inband-input-dh \
	"$inband_input" 'crypto gdh(XDH)'
expect_unproved inband-dh-no-rom core-rekey-inband-input-dh \
	"$gdh_xdh" 'crypto rom(InbandKDF)'
# With the binding or the instance identifier taken out of the transcript, a
# completion on the answer core of a slot that differs from the offer slot
# in that one field returns that slot's input.  Channels may share a
# binding, so each field is taken out by itself.  With another X25519 value
# in the completion's derivation, the two endpoints of a family differ.
for route in kem dh; do
	expect_unproved_edit "inband-$route-transcript-without-binding" \
		"core-rekey-inband-input-$route" "$inband_input" \
		-e 's/Transcript(answer_binding, answer_instance,/Transcript(NoBinding, answer_instance,/' \
		-e 's/Transcript(binding, instance,/Transcript(NoBinding, instance,/'
	expect_unproved_edit "inband-$route-transcript-without-instance" \
		"core-rekey-inband-input-$route" "$inband_input" \
		-e 's/Transcript(answer_binding, answer_instance,/Transcript(answer_binding, NoInstance,/' \
		-e 's/Transcript(binding, instance,/Transcript(binding, NoInstance,/'
	expect_unproved_edit "inband-$route-initiator-other-secret" \
		"core-rekey-inband-input-$route" "$inband_common" \
		-e 's/XDH(completed_public, offer_scalar)/XDH(XDHBase, offer_scalar)/'
done
# Without the correctness of ML-KEM nothing in the X25519 game relates the
# secret the offer slot decapsulates to the one the answer slot encapsulated.
expect_unproved_edit inband-dh-no-kem-correctness core-rekey-inband-input-dh \
	"$inband_common" \
	-e '/^equation forall seed: kem_seed_t, coins: kem_coins_t;$/,/^  EncapSecret(KEMPublic(seed), coins)\.$/d'

# The admission key derived at a chain seed's input, and the instance
# identifier at the carried secret's, hand that secret to the adversary.
# The admission key derived at the identifier's input is the identifier.
i2r_seed='secrecy of i2r_seed'
carried_secret='secrecy of carried_secret'
withheld_admit_key='secrecy of withheld_admit_key'
expect_unproved inband-admit-no-extract-root core-rekey-inband-admit \
	"$i2r_seed" 'crypto root_extract32'
expect_unproved inband-admit-no-expand-root core-rekey-inband-admit \
	"$i2r_seed" 'crypto prf(ExpandRoot)'
expect_unproved_edit inband-admit-key-at-chain-input core-rekey-inband-admit \
	"$i2r_seed" \
	-e 's/ExpandRoot(prk, AdmitInput(binding, epoch))/ExpandRoot(prk, ChainInput(I2RDirection, epoch))/'
expect_unproved_edit inband-admit-instance-at-carried-input \
	core-rekey-inband-admit "$carried_secret" \
	-e 's/ExpandRoot(prk, InstanceInput(binding))/ExpandRoot(prk, CarriedInput(binding))/'
expect_unproved_edit inband-admit-key-at-instance-input \
	core-rekey-inband-admit "$withheld_admit_key" \
	-e 's/ExpandRoot(prk, AdmitInput(binding, epoch))/ExpandRoot(prk, InstanceInput(binding))/'

# An offer signed without its binding or without its instance identifier is
# accepted where that field differs, and so is an answer; an answer signed
# without the offer it answers is accepted for another offer.  With the two
# signing domains exchanged, an answer signature is accepted as an offer's.
offer_origin='event(OfferAccepted('
answer_origin='event(AnswerAccepted('
expect_unproved inband-origin-no-ml core-rekey-inband-origin \
	"$offer_origin" 'crypto uf_cma(MLSign) signer_ml'
expect_unproved inband-origin-no-ed core-rekey-inband-origin-ed \
	"$offer_origin" 'crypto uf_cma(EdSign) signer_ed'
expect_unproved_edit inband-origin-without-sha512-collision \
	core-rekey-inband-origin "$offer_origin" \
	-e 's/RepresentativeFrame(SHA512Digest/RepresentativeFrame(UncheckedSHA512Digest/g'
expect_unproved_edit inband-origin-offer-without-binding \
	core-rekey-inband-origin "$offer_origin" \
	-e 's/OfferInput(binding, instance, offer)/OfferInput(NoBinding, instance, offer)/g'
expect_unproved_edit inband-origin-offer-without-instance \
	core-rekey-inband-origin "$offer_origin" \
	-e 's/OfferInput(binding, instance, offer)/OfferInput(binding, NoInstance, offer)/g'
expect_unproved_edit inband-origin-answer-without-binding \
	core-rekey-inband-origin "$answer_origin" \
	-e 's/AnswerInput(binding, instance, offer, answer)/AnswerInput(NoBinding, instance, offer, answer)/g'
expect_unproved_edit inband-origin-answer-without-instance \
	core-rekey-inband-origin "$answer_origin" \
	-e 's/AnswerInput(binding, instance, offer, answer)/AnswerInput(binding, NoInstance, offer, answer)/g'
expect_unproved_edit inband-origin-answer-without-offer \
	core-rekey-inband-origin "$answer_origin" \
	-e 's/AnswerInput(binding, instance, offer, answer)/AnswerInput(binding, instance, NoCore, answer)/g'
expect_unproved_edit inband-origin-exchanged-domains \
	core-rekey-inband-origin "$offer_origin" \
	-e '/SignOffer(/,/event OfferSigned/s/OfferInput(binding, instance, offer)/AnswerInput(binding, instance, offer, offer)/' \
	-e '/SignAnswer(/,/event AnswerSigned/s/AnswerInput(binding, instance, offer, answer)/OfferInput(binding, instance, answer)/'

statement_origin='forall input: statement_input_t; event(PeriodAccepted(input)) ==> event(PeriodSigned(input))'
expect_unproved statement-no-xmss-unforgeability statement-forward-secure \
	"$statement_origin" 'crypto uf_cma(XMSSSign)'
expect_unproved_edit statement-no-branch-separation statement-forward-secure \
	"$statement_origin" \
	-e 's/FSGen(state0,LeafBranch)/FSGen(state0,NextBranch)/'

# The XOR-separable combiner P = F(Q, l3 || X) xor F(H, l4 || X): each
# share's message is a fixed value instead of the other input's
# commitment.  The rekey context is fixed in this game, so a fixed message
# is the separable share.
expect_unproved_edit carried-rekey-separable core-rekey-carried-route \
	"$next" \
	-e 's/TQInput(ch)/TQInput(Zero48)/' \
	-e 's/THInput(cq)/THInput(Zero48)/'

# HASH: the collision statement on HMAC under the adversary's input.
expect_unproved_edit carried-rekey-no-hash-collision core-rekey-carried-route \
	"$next" \
	-e '/^collision forall k1: secret_t, k2: secret_t, m: mac_input_t;$/,/<=(PExposedCollision)=>/d'
expect_unproved_edit input-rekey-no-hash-collision core-rekey-input-route \
	"$next" \
	-e '/^collision forall k1: secret_t, k2: secret_t, m1: mac_input_t,$/,/<=(PExposedCollision)=>/d'

for name in core-auth core-auth-ed core-auth-ml-pq; do
    grep '^RESULT Proved ' "$work/$name.log"
done
for name in core-auth-mixed core-auth-mixed-ed core-auth-mixed-ml-pq; do
	grep '^RESULT Proved ' "$work/$name.log"
done
grep "^RESULT Proved $bit" "$work/core-pq-route.log"
grep "^RESULT Proved $bit" "$work/core-pq-route-pq.log"
grep "^RESULT Proved $bit" "$work/core-pq-kdf-interface.log"
grep "^RESULT Proved $bit" "$work/core-pq-kdf-interface-pq.log"
for name in core-pq-kdf-chaining core-pq-kdf-chaining-consumer core-link-replay-leaf core-link-replay-witness core-root-extract32 core-root-extract32-consumer core-root-extract32-witness; do
	grep '^RESULT Proved ' "$work/$name.log"
	grep '^RESULT Proved ' "$work/$name-pq.log"
done
grep "^RESULT Proved $bit" "$work/core-pq-route-bridge.log"
grep "^RESULT Proved $bit" "$work/core-pq-route-bridge-pq.log"
grep "^RESULT Proved $bit" "$work/core-pq-kdf.log"
grep "^RESULT Proved $bit" "$work/core-link-rollback-pq.log"
grep '^RESULT Proved forall .*LinkRecordOpened' \
	"$work/core-link-rollback-pq.log"
grep "^RESULT Proved $bit" "$work/core-link-salt-trial.log"
grep '^RESULT Proved forall .*LinkRecordOpened' \
	"$work/core-link-salt-trial.log"
grep "^RESULT Proved $bit" "$work/core-chain.log"
grep '^RESULT Proved ' "$work/core-rekey-confirmation.log"
grep "^RESULT Proved $bit" "$work/core-session-records.log"
grep '^RESULT Proved forall .*SessionRecordOpened' \
	"$work/core-session-records.log"
grep '^RESULT Proved ' "$work/core-classical-route.log"
grep '^RESULT Proved ' "$work/core-confirmation.log"
grep '^RESULT Proved ' "$work/core-accepted-fs.log"
grep "^RESULT Proved $bit" "$work/core-rekey-carried-route.log"
grep '^RESULT Proved secrecy of next_rekey_secret' \
	"$work/core-rekey-carried-route.log"
grep "^RESULT Proved $bit" "$work/core-rekey-input-route.log"
grep '^RESULT Proved secrecy of next_rekey_secret' \
	"$work/core-rekey-input-route.log"
for name in core-rekey-inband-input-kem core-rekey-inband-input-dh \
	core-rekey-inband-admit core-rekey-inband-origin \
	core-rekey-inband-origin-ed; do
	grep '^RESULT Proved ' "$work/$name.log"
done
grep '^RESULT Proved forall .*PeriodAccepted' \
	"$work/statement-forward-secure.log"

# The bounded fork checker expands four additional games in both libraries,
# replays the shared chaining producer in both libraries, pins every RESULT
# and time line, verifies the lifecycle order in the expanded leaf game, and
# requires each of 22 semantic controls to leave its designated query unproved.
if ! python3 -I check-fork.py --jobs "${CRYPTOVERIF_JOBS:-4}" \
	--binary "$cryptoverif_path" --default-library "$default_library" \
	--pq-library "$pq_library" --output "$work/fork" \
	>"$work/fork-summary.log"; then
	cat "$work/fork-summary.log" >&2
	echo "ERROR: bounded Link fork checks failed" >&2
	exit 1
fi
cat "$work/fork-summary.log"
fork_rows=$(grep -c '^PASS ' "$work/fork-summary.log" || :)
if [ "$fork_rows" -ne 32 ]; then
	echo "ERROR: expected 32 bounded Link fork checks, ran $fork_rows" >&2
	exit 1
fi
if ! grep -Fxq 'SUMMARY 10 positive-or-producer checks; 22 controls' \
	"$work/fork-summary.log"; then
	echo "ERROR: bounded Link fork task populations were not pinned" >&2
	exit 1
fi
duplicates=$({
	awk '{print $1}' "$work/positives.log"
	awk '{print $1}' "$work/controls.log"
	awk '/^PASS / {print $2}' "$work/fork-summary.log"
} | LC_ALL=C sort | uniq -d)
if [ -n "$duplicates" ]; then
	echo "ERROR: duplicate positive or control name:" >&2
	echo "$duplicates" >&2
	exit 1
fi

main_positives=$(awk 'END {print NR}' "$work/positives.log")
main_mutations=$(awk 'END {print NR}' "$work/controls.log")
positives=$((main_positives + 8))
mutations=$((main_mutations + 22))
if [ "$positives" -ne 51 ]; then
	echo "ERROR: expected 51 positive configurations, ran $positives" >&2
	exit 1
fi
if [ "$mutations" -ne 159 ]; then
	echo "ERROR: expected 159 negative controls, ran $mutations" >&2
	exit 1
fi
echo "CryptoVerif 2.13 proved all models and selected PQ configurations with pq.ocvl;" \
	"$mutations negative controls failed."
