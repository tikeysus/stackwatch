#!/bin/sh
# Case D19: PTRACE_O_EXITKILL is set, so a crashed or killed stackwatch
# leaves no stopped orphan behind.
#
#   usage: check-exitkill.sh <exitkill_helper> <target_sleep>
#
# Lives outside tracer_tests on purpose. The thing being killed here is the
# tracer process itself, and a case inside the test binary would have to
# SIGKILL the test binary -- which cannot then report its own result.
#
# Exit codes: 0 pass, 1 fail, 77 skip (registered as ctest's
# SKIP_RETURN_CODE, so a missing fixture is not a failure).
set -eu

helper=${1:-}
target=${2:-}

if [ -z "$helper" ] || [ -z "$target" ]; then
	echo "usage: $0 <exitkill_helper> <target_sleep>" >&2
	exit 1
fi

if [ ! -x "$target" ]; then
	echo "[SKIP] D19: missing fixture $target"
	echo "       build it with tools/fixtures/build-tracer-fixtures.sh"
	exit 77
fi

# Children of a given pid. pgrep is in procps on Debian; the /proc fallback
# keeps this working on a minimal image without it.
children_of() {
	if command -v pgrep >/dev/null 2>&1; then
		pgrep -P "$1" 2>/dev/null || true
		return
	fi
	for stat in /proc/[0-9]*/stat; do
		[ -r "$stat" ] || continue
		# field 4 is ppid, but comm (field 2) may contain spaces, so cut
		# everything up to the closing paren first.
		rest=$(sed 's/^[^)]*) //' "$stat" 2>/dev/null) || continue
		ppid=$(echo "$rest" | cut -d' ' -f2)
		if [ "$ppid" = "$1" ]; then
			basename "$(dirname "$stat")"
		fi
	done
}

# Whether a pid names a process that is still running. Not just kill -0:
# that succeeds for a zombie too, because the pid stays allocated until
# someone reaps it. EXITKILL does kill the tracee, but the corpse is then
# reparented to pid 1 -- and in a container whose pid 1 is not an init that
# reaps orphans, as in the CI job, nothing ever collects it and kill -0 goes
# on answering yes for the full 5s window. That read as "the tracee outlived
# the tracer", which is the opposite of what happened.
#
# The state field is the first token after the last ')' in /proc/<pid>/stat,
# found that way because a comm can itself contain spaces and parentheses.
alive() {
	kill -0 "$1" 2>/dev/null || return 1
	state=$(sed -n 's/.*) \([A-Za-z]\).*/\1/p' "/proc/$1/stat" 2>/dev/null)
	# Unreadable means it exited between the two checks.
	[ -n "$state" ] || return 1
	[ "$state" != "Z" ]
}

cleanup() {
	# Never leave anything behind, whatever the verdict. Failure here is
	# the point of the test, not a reason to leak.
	[ -n "${tracee:-}" ] && alive "$tracee" && kill -9 "$tracee" 2>/dev/null
	[ -n "${helper_pid:-}" ] && alive "$helper_pid" && kill -9 "$helper_pid" 2>/dev/null
	return 0
}
trap cleanup EXIT

"$helper" "$target" &
helper_pid=$!

# Wait for the tracee to appear. Generous: the VM is TCG-emulated.
tracee=""
i=0
while [ "$i" -lt 100 ]; do
	tracee=$(children_of "$helper_pid" | head -n1)
	[ -n "$tracee" ] && break
	if ! alive "$helper_pid"; then
		echo "[FAIL] D19: the helper exited before launching a target"
		echo "       expected while run() is still a stub -- it throws"
		exit 1
	fi
	i=$((i + 1))
	sleep 0.1
done

if [ -z "$tracee" ]; then
	echo "[FAIL] D19: no tracee appeared under helper pid $helper_pid"
	exit 1
fi

# Kill the tracer outright. SIGKILL, not SIGTERM: the point is a tracer
# that dies without any chance to clean up after itself.
kill -9 "$helper_pid" 2>/dev/null || true
wait "$helper_pid" 2>/dev/null || true

# Without EXITKILL the tracee survives as an orphan -- target_sleep sleeps
# 30s, so there is a wide window in which to catch it.
i=0
while [ "$i" -lt 50 ]; do
	if ! alive "$tracee"; then
		echo "[PASS] D19: tracee $tracee died with the tracer"
		exit 0
	fi
	i=$((i + 1))
	sleep 0.1
done

echo "[FAIL] D19: tracee $tracee outlived the killed tracer"
echo "       PTRACE_O_EXITKILL was not set on it"
exit 1
