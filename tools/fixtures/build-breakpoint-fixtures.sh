#!/bin/sh
# Builds the breakpoint fixtures used by tests/tracer_breakpoint_test.cpp
# (issue #6).
#
# Must run in an x86-64 Linux environment with gcc: the debian:trixie
# container used by CI, or the VM under tools/vm/. Kept separate from
# build-tracer-fixtures.sh so rebuilding these never rewrites the committed
# #4 binaries.
#
# Produces, in tests/fixtures/:
#   target_strcpy_loop           5x strcpy, self-checked     -> 5 hits, exit 0
#   target_self_trap_unhandled   strcpy, raise(SIGTRAP)      -> 1 hit, Signaled SIGTRAP
#   target_self_trap_handled     strcpy, handled SIGTRAP     -> 1 hit, exit 0
#   target_inline_int3           strcpy, handled inline int3 -> 1 hit, exit 0
set -eu

cd "$(dirname "$0")/../.."
fixtures=tests/fixtures
src=$fixtures/target_breakpoint.c

# -O0 -fno-omit-frame-pointer per AGENTS.md. -fno-builtin is the point: gcc
# would otherwise expand short strcpy/strcat calls inline, leaving no PLT
# stub to plant on and turning every hit count into 0.
CFLAGS="-O0 -fno-omit-frame-pointer -fno-builtin"

echo "toolchain: $(gcc -dumpmachine), $(gcc -dumpversion)"

build() {
	behaviour=$1
	out=$2
	# shellcheck disable=SC2086 # CFLAGS is deliberately word-split
	gcc $CFLAGS -DBEHAVIOUR="$behaviour" -o "$fixtures/$out" "$src"
	echo "  $out ($behaviour)"
}

build STRCPY_LOOP target_strcpy_loop
build SELF_TRAP_UNHANDLED target_self_trap_unhandled
build SELF_TRAP_HANDLED target_self_trap_handled
build INLINE_INT3 target_inline_int3

echo "done: 4 fixtures in $fixtures"
