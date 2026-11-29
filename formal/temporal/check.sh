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
if [ "${jar_digest%% *}" != \
	"ae7a33bbe99e5a3783c28d826d20e0028fc87f5a8cc8f9520afab00eabbc0bb1" ]; then
	echo "ERROR: tla2tools.jar is not the pinned TLA+ tools 1.7.3 file" >&2
	exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/ake-temporal.XXXXXX")
cleanup()
{
	rm -r "$work"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# TLC runs with -deadlock. A stable pair with an empty network has no enabled
# step, so without the flag TLC would stop at the first such state and report
# a deadlock. Each exhaustive configuration checks NoTerminalUnstable instead:
# every state without an enabled step is stable.
run_tlc()
{
	config=$1
	module=${2:-LinkConvergence.tla}
	mkdir "$work/$config-state"
	status=0
	java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
		-deadlock -workers 1 -fp 0 -metadir "$work/$config-state" \
		-config "$config.cfg" \
		"$module" >"$work/$config.log" 2>&1 || status=$?
	if ! grep -q '^TLC2 Version 2\.18 of 20 March 2023 (rev: 3ea3222)$' \
		"$work/$config.log"; then
		cat "$work/$config.log" >&2
		echo "ERROR: $config did not run under the pinned TLC" >&2
		exit 1
	fi
}

# An exhaustive configuration must prove every checked property over exactly
# the recorded graph.
run_exhaustive()
{
	config=$1
	counts=$2
	module=${3:-LinkConvergence.tla}
	run_tlc "$config" "$module"
	if [ "$status" -ne 0 ] ||
		! grep -q '^Model checking completed\. No error has been found\.$' \
			"$work/$config.log" ||
		! grep -qxF "$counts" "$work/$config.log"; then
		cat "$work/$config.log" >&2
		echo "ERROR: $config did not prove every checked property over $counts" >&2
		exit 1
	fi
	echo "$config.cfg: $counts"
}

# A statement-state control adds exactly one forbidden transition and must
# violate the named safety invariant. Its finite counterexample is part of
# the recorded boundary, just as the Link controls' cycles are.
run_invariant_control()
{
	config=$1
	invariant=$2
	counts=$3
	run_tlc "$config" StatementState.tla
	if [ "$status" -eq 0 ] ||
		! grep -qxF "Error: Invariant $invariant is violated." \
			"$work/$config.log" ||
		! grep -qxF "$counts" "$work/$config.log"; then
		cat "$work/$config.log" >&2
		echo "ERROR: $config did not violate $invariant over $counts" >&2
		exit 1
	fi
	echo "$config.cfg: $invariant violated; $counts"
}

# A control relaxes one group of premises and must violate EventuallyStable
# with a cycle that never reaches a stable state. Where TLC stops depends on
# when it checks liveness, so no state count is asserted. TLC runs with one
# worker and a fixed fingerprint polynomial (-fp 0), so each control prints
# the same counterexample on every run.
run_control()
{
	config=$1
	run_tlc "$config"
	if [ "$status" -eq 0 ] ||
		! grep -q '^Error: Temporal properties were violated\.$' \
			"$work/$config.log" ||
		! grep -q '^Back to state [0-9][0-9]*: ' "$work/$config.log"; then
		cat "$work/$config.log" >&2
		echo "ERROR: $config did not give a non-converging cycle" >&2
		exit 1
	fi
	echo "$config.cfg: temporal properties violated by a cycle"
}

run_exhaustive fresh \
	'313 states generated, 157 distinct states found, 0 states left on queue.'
run_exhaustive split \
	'345 states generated, 172 distinct states found, 0 states left on queue.'
run_exhaustive fresh-persistence \
	'313 states generated, 157 distinct states found, 0 states left on queue.'
run_exhaustive split-persistence \
	'345 states generated, 172 distinct states found, 0 states left on queue.'
run_exhaustive lossy-safety \
	'606601 states generated, 68015 distinct states found, 0 states left on queue.'
run_exhaustive loss-safety \
	'59517 states generated, 9947 distinct states found, 0 states left on queue.'

run_control weak-fairness
run_control delivery-fairness
run_control expiry
run_control loss

run_exhaustive statement-safety \
	'51 states generated, 15 distinct states found, 0 states left on queue.' \
	StatementState.tla
run_invariant_control statement-recovery-control NoRecoveredActivation \
	'16 states generated, 10 distinct states found, 3 states left on queue.'
run_invariant_control statement-rollback-control SingleUse \
	'50 states generated, 18 distinct states found, 3 states left on queue.'

echo "TLC proved every exhaustive configuration and every control reached its recorded violation."
