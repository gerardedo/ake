#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs every model (every *.pv file in this directory, each of which
# MODEL-SHA256SUMS must list) and compares the result of each query, in
# order, with the model's "(* expect: ... *)" line. An expected attack that
# is not found fails the check just like a broken proof: either the model or
# the protocol changed, and the change has to be explained.
#
# Usage: formal/proverif/check.sh   (untyped; proverif on PATH, or set PROVERIF)
#        FORMAL_TYPED=1 formal/proverif/check.sh
#
# FORMAL_SKIP names models, by file name and separated by spaces, that the run
# leaves out and reports as skipped; the static checks cover them. It is for the
# models that do not finish as whole inputs, which replay.py runs query by
# query: FORMAL_SKIP="auth.pv envelopecross.pv unconfirmed.pv".

set -u
cd "$(dirname "$0")" || exit 2
pv=${PROVERIF:-proverif}
if [ -n "${FORMAL_LOG_DIR:-}" ]; then
	logs=$FORMAL_LOG_DIR
	if ! mkdir "$logs"; then
		echo "ERROR: FORMAL_LOG_DIR already exists or cannot be created: $logs"
		exit 2
	fi
else
	logs=$(mktemp -d) || exit 2
fi
status=0

# Preserve the exact shared library and both typed and untyped source inputs
# beside the logs. This makes an external result archive self-contained rather
# than relying on the repository tree remaining unchanged after the run.
cp ake.pvl "$logs/ake.pvl"
cp check.sh "$logs/check.sh"
cp replay.py "$logs/replay.py"
cp RESULTS.md "$logs/RESULTS.md"
if [ ! -f MODEL-SHA256SUMS ]; then
	echo "ERROR: MODEL-SHA256SUMS is missing"
	exit 2
fi
cp MODEL-SHA256SUMS "$logs/MODEL-SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
	sha256sum -c MODEL-SHA256SUMS || exit 2
elif command -v shasum >/dev/null 2>&1; then
	shasum -a 256 -c MODEL-SHA256SUMS || exit 2
else
	echo "ERROR: sha256sum or shasum is required to verify model sources"
	exit 2
fi
# The run below takes every *.pv file, so a model the manifest does not list
# would run without a recorded hash; it is refused before anything runs.
for model in *.pv; do
	if ! grep -q "  $model\$" MODEL-SHA256SUMS; then
		echo "ERROR: $model is not in MODEL-SHA256SUMS"
		exit 2
	fi
done

# Seven models hold their own copy of a role of ake.pvl, a mirror that a
# change to ake.pvl does not reach:
#   rollback.pv     Accept4, to insert a private, causally ordered restore
#                   barrier (OriginalAccept4), and Responder
#                   (ResponderRolledBack);
#   unconfirmed.pv  both handshake roles, to replace built-in confirmation
#                   with consuming export, and Responder (ExportResponder,
#                   which also discloses its prekey secrets);
#   insider.pv      Accept4 and Responder, for a responder with a trust table
#                   of two peers (TrustedAcceptTail, SharedResponder);
#   dualrole.pv     Responder, for a responder that runs once
#                   (ResponderOnce);
#   envelope.pv, envelopesecret.pv, envelopecross.pv
#                   Initiator and Accept4, as the two Envelope roles, and
#                   Responder as EnvelopeRecipient, which is outside the
#                   block the three are compared on.
# Any ake.pvl change therefore requires a deliberate review of every mirror
# before the expected hash is updated.
rollback_ake_sha256=6c512278f4f1e0a8062788e8b9fcaed7c6d7fda8827ea484ecb1986cc88ad779
if command -v sha256sum >/dev/null 2>&1; then
	got_ake_sha256=$(sha256sum ake.pvl | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
	got_ake_sha256=$(shasum -a 256 ake.pvl | awk '{print $1}')
else
	echo "ERROR: sha256sum or shasum is required to check the mirrors of ake.pvl for drift"
	exit 2
fi
if [ "$got_ake_sha256" != "$rollback_ake_sha256" ]; then
	echo "ERROR: ake.pvl changed; review its mirrors in rollback.pv, unconfirmed.pv,"
	echo "       insider.pv, dualrole.pv, envelope.pv, envelopesecret.pv and envelopecross.pv"
	echo "       want: $rollback_ake_sha256"
	echo "       got:  $got_ake_sha256"
	exit 2
fi

# Seven models share one description of a Link's new-channel exchange, the
# text between two marker comments. A copy that drifted would make their
# results statements about different exchanges, so the copies are compared
# before anything runs.
link_models="linkadopt.pv linkadoptnested.pv linkadoptinj.pv linkconfirm.pv linkabandon.pv linksecret.pv linkcontrol.pv"
link_block() {
	sed -n '/^(\* BEGIN LINK EXCHANGE \*)$/,/^(\* END LINK EXCHANGE \*)$/p' "$1"
}
link_ref=$(link_block linkadopt.pv)
case "$link_ref" in
*"(* END LINK EXCHANGE *)") ;;
*)
	echo "ERROR: linkadopt.pv: the shared Link exchange block is missing or not closed"
	exit 2
	;;
esac
for model in $link_models; do
	if [ "$(link_block "$model")" != "$link_ref" ]; then
		echo "ERROR: $model: the shared Link exchange block differs from linkadopt.pv"
		exit 2
	fi
done

# Compare the Envelope roles. The origin-only model gives the encryption
# inputs to the attacker and signs a chosen ciphertext. Verify that this is
# precisely the one change from the concrete symbolic AEAD sealing step.
envelope_models="envelope.pv envelopesecret.pv envelopecross.pv"
envelope_block() {
	awk -v model="$1" '
		$0 == "(* BEGIN ENVELOPE ROLES *)" { inside = 1 }
		inside && model == "envelope.pv" && $0 == "  out(c, (xSecret(ikA), ek, r, n1));" {
			if (getline <= 0 || $0 != "  in(c, c1: bitstring);") exit 2
			print "  let c1 = aenc(i2r, n1, (th, ead), payload) in"
			selected++
			next
		}
		inside { print }
		$0 == "(* END ENVELOPE ROLES *)" { inside = 0 }
		END { if (model == "envelope.pv" && selected != 1) exit 2 }
	' "$1"
}
envelope_ref=$(envelope_block envelope.pv) || {
	echo "ERROR: envelope.pv: the chosen-ciphertext signing step has changed"
	exit 2
}
case "$envelope_ref" in
*"(* END ENVELOPE ROLES *)") ;;
*)
	echo "ERROR: envelope.pv: the shared Envelope roles block is missing or not closed"
	exit 2
	;;
esac
for model in $envelope_models; do
	if [ "$(envelope_block "$model")" != "$envelope_ref" ]; then
		echo "ERROR: $model: the shared Envelope roles block differs from envelope.pv"
		exit 2
	fi
done

# The run below leaves out a model whose file name stands in FORMAL_SKIP
# between spaces. Anything else in the variable would leave nothing out, so it
# is refused: a character other than a space and those of a plain file name
# (no path, tab, newline or pattern), and a name that is not, letter for
# letter, one of the names the run takes.
case "${FORMAL_SKIP:-}" in
*[!" "A-Za-z0-9_.-]*)
	echo "ERROR: FORMAL_SKIP takes the file names of models, separated by spaces"
	exit 2
	;;
esac
for skipped in ${FORMAL_SKIP:-}; do
	listed=0
	for known in *.pv; do
		if [ "$known" = "$skipped" ]; then
			listed=1
		fi
	done
	if [ "$listed" -eq 0 ]; then
		echo "ERROR: FORMAL_SKIP names $skipped, which is not a model in this directory"
		exit 2
	fi
done

for model in *.pv; do
	case " ${FORMAL_SKIP:-} " in
	*" $model "*)
		echo "skip  $model: named in FORMAL_SKIP"
		continue
		;;
	esac
	want=$(grep '^(\* expect: ' "$model" | sed 's/^(\* expect: //; s/ \*)$//')
	log="$logs/${model%.pv}.log"
	input=$model
	cp "$model" "$logs/untyped-$model"
	if [ "${FORMAL_TYPED:-0}" = 1 ]; then
		input="$logs/typed-$model"
		{
			echo 'set ignoreTypes = false.'
			cat "$model"
		} >"$input"
	fi
	if ! "$pv" -lib ake "$input" >"$log" 2>&1; then
		echo "ERROR $model: proverif exited non-zero, see $log"
		status=1
		continue
	fi
	# "RESULT (but ...)" follows a failed injective query and reports its
	# non-injective form; it is information, not a query of its own.
	got=$(awk '/^RESULT / && !/^RESULT \(/ {
		if ($0 ~ /is true\.$/) r = "true"
		else if ($0 ~ /is false\.$/) r = "false"
		else r = "unknown"
		printf "%s%s", sep, r; sep = " "
	}' "$log")
	if [ "$got" = "$want" ]; then
		echo "ok    $model: $got"
	else
		echo "FAIL  $model"
		echo "      want: $want"
		echo "      got:  $got"
		status=1
	fi
done

echo "logs: $logs"
exit $status
