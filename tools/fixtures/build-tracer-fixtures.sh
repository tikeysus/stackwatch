#!/bin/sh
# Builds the tracer target fixtures used by tests/tracer_test.cpp (issue #4).
#
# Must run in an x86-64 Linux environment with gcc: the debian:trixie
# container used by CI, or the VM under tools/vm/. Same constraint as
# build-vuln-fixtures.sh.
#
# Each fixture is one terminating path the parent's wait loop must
# classify. Produces, in tests/fixtures/:
#   target_exit42      exits 42                  -> WIFEXITED, 42
#   target_exit255     exits 255                 -> WIFEXITED, 255
#   target_exit256     exits 256                 -> WIFEXITED, 0 (truncated)
#   target_segv        null write                -> stop(SIGSEGV), then WIFSIGNALED
#   target_abort       abort()                   -> stop(SIGABRT), then WIFSIGNALED
#   target_sigkill     raise(SIGKILL)            -> WIFSIGNALED, no stop first
#   target_marker      writes $STACKWATCH_MARKER -> proves the target ran
#   target_sleep       sleeps 30s                -> live tracee for the EXITKILL check
set -eu

cd "$(dirname "$0")/../.."
fixtures=tests/fixtures
src=$fixtures/target_behaviour.c

# -O0 per AGENTS.md. Unlike the hello_vuln family these need no
# -fno-builtin: nothing here is a libc call we want left as a PLT entry.
CFLAGS="-O0 -fno-omit-frame-pointer"

echo "toolchain: $(gcc -dumpmachine), $(gcc -dumpversion)"

build() {
	behaviour=$1
	out=$2
	# shellcheck disable=SC2086 # CFLAGS is deliberately word-split
	gcc $CFLAGS -DBEHAVIOUR="$behaviour" -o "$fixtures/$out" "$src"
	echo "  $out ($behaviour)"
}

build EXIT42 target_exit42
build EXIT255 target_exit255
build EXIT256 target_exit256
build SEGV target_segv
build ABORT target_abort
build SIGKILL_SELF target_sigkill
build MARKER target_marker
build SLEEP target_sleep

echo "done: 8 fixtures in $fixtures"
