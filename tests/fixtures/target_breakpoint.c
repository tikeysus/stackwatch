// Breakpoint fixtures for tests/tracer_breakpoint_test.cpp (issue #6).
//
// Separate from target_behaviour.c because these must keep their libc calls
// as real PLT calls: they are built with -fno-builtin, and the #4 fixtures
// are not. One source, one binary per behaviour via -DBEHAVIOUR=<name>; see
// tools/fixtures/build-breakpoint-fixtures.sh.
//
// Every behaviour calls strcpy exactly once or kLoopCalls times, so each case
// has a known number of hits to expect, and reports its own correctness
// through the exit code. That exit code is the oracle for "the step-over ran
// the real instruction": a botched rewind or restore executes garbage and
// crashes or corrupts the copy, which the checks below turn into a nonzero
// exit.

#include <signal.h>
#include <stdlib.h>
#include <string.h>

#define STRCPY_LOOP 1
#define SELF_TRAP_UNHANDLED 2
#define SELF_TRAP_HANDLED 3
#define INLINE_INT3 4

#ifndef BEHAVIOUR
#error "define BEHAVIOUR; see tools/fixtures/build-breakpoint-fixtures.sh"
#endif

#if BEHAVIOUR == SELF_TRAP_HANDLED || BEHAVIOUR == INLINE_INT3
// Set only if the tracer passed the SIGTRAP through. A tracer that swallows
// it leaves this 0 and the fixture exits 1 instead of 0.
static volatile sig_atomic_t g_got_trap = 0;

static void onTrap(int sig) {
	(void)sig;
	g_got_trap = 1;
}

static int installTrapHandler(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = onTrap;
	sigemptyset(&sa.sa_mask);
	return sigaction(SIGTRAP, &sa, NULL);
}
#endif

int main(void) {
#if BEHAVIOUR == STRCPY_LOOP
	// Must match kLoopCalls in tracer_breakpoint_test.cpp.
	static const char* const words[5] = {"alpha", "bravo", "charlie", "delta", "echo"};
	char bufs[5][16];
	int i;

	for (i = 0; i < 5; ++i) {
		strcpy(bufs[i], words[i]);
	}
	// Checked after the loop, not inside it: every copy must survive every
	// later step-over, not just its own.
	for (i = 0; i < 5; ++i) {
		if (strcmp(bufs[i], words[i]) != 0) {
			return 3;
		}
	}

	// Never taken: no test sets this variable. It exists so strcat gets a
	// PLT stub that is planted but never reached (case E5). Branching on the
	// environment, not a constant, so -O0 or not the call cannot be folded
	// away.
	if (getenv("STACKWATCH_E5_NEVER_SET") != NULL) {
		strcat(bufs[0], "!");
	}
	return 0;

#elif BEHAVIOUR == SELF_TRAP_UNHANDLED
	// One real hit, then a SIGTRAP that is not ours. With the default
	// disposition the target must die by it (case E11).
	{
		char buf[16];
		strcpy(buf, "before-trap");
	}
	raise(SIGTRAP);
	return 0; // unreachable if the trap is passed through

#elif BEHAVIOUR == SELF_TRAP_HANDLED
	// One real hit, then a SIGTRAP the target expects to handle itself
	// (case E12). Exit 0 proves the handler ran.
	{
		char buf[16];
		strcpy(buf, "before-trap");
	}
	if (installTrapHandler() != 0) {
		return 2;
	}
	raise(SIGTRAP);
	return g_got_trap ? 0 : 1;

#elif BEHAVIOUR == INLINE_INT3
	// One real hit, then an int3 at an address the tracer never patched
	// (case E13). The CPU leaves rip one past it, exactly like one of ours,
	// so only the address lookup tells them apart. Rewinding this one would
	// re-execute it forever: the handler returns to the int3, which traps
	// again.
	{
		char buf[16];
		strcpy(buf, "before-trap");
	}
	if (installTrapHandler() != 0) {
		return 2;
	}
	__asm__ volatile("int3");
	return g_got_trap ? 0 : 1;

#else
#error "unknown BEHAVIOUR"
#endif
}
