// Tracer fixtures for tests/tracer_test.cpp (issue #4).
//
// One source, built once per behaviour via -DBEHAVIOUR=<name> by
// tools/fixtures/build-tracer-fixtures.sh. Kept as a single file because
// the alternative is eight near-identical three-line .c files, and the
// interesting thing about these targets is the contrast between them --
// which is only readable side by side.
//
// All of these take no arguments: v1 supports argument-less targets only
// (see TODO.md). MARKER communicates via the environment instead, which
// exec preserves for free.

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

// Each behaviour is a distinct terminating path the parent's wait loop has
// to classify. See tests/tracer_test.cpp for which case consumes which.
#define EXIT42 1
#define EXIT255 2
#define EXIT256 3
#define SEGV 4
#define ABORT 5
#define SIGKILL_SELF 6
#define MARKER 7
#define SLEEP 8

#ifndef BEHAVIOUR
#error "define BEHAVIOUR; see tools/fixtures/build-tracer-fixtures.sh"
#endif

int main(void) {
#if BEHAVIOUR == EXIT42
	return 42;

#elif BEHAVIOUR == EXIT255
	// Top of the range WEXITSTATUS can represent.
	return 255;

#elif BEHAVIOUR == EXIT256
	// Deliberately out of range: wait(2) carries only the low 8 bits, so
	// the parent must observe 0, not 256. Documents the truncation rather
	// than leaving it to be rediscovered.
	return 256;

#elif BEHAVIOUR == SEGV
	// volatile so the store survives even if someone builds this without
	// -O0; an optimiser is free to delete a dead write through a null
	// pointer, which would silently turn this fixture into a clean exit.
	{
		volatile int* p = (volatile int*)0;
		*p = 1;
	}
	return 0; // unreachable

#elif BEHAVIOUR == ABORT
	// SIGABRT is what a stack-protector trip looks like in a real target,
	// so this stands in for a canary death as well as a plain abort().
	abort();
	return 0; // unreachable

#elif BEHAVIOUR == SIGKILL_SELF
	// The one signal a tracer cannot intercept: no ptrace signal-delivery
	// stop precedes this death, so the parent reaches WIFSIGNALED without
	// ever seeing WIFSTOPPED for it.
	raise(SIGKILL);
	return 0; // unreachable

#elif BEHAVIOUR == MARKER
	// Proves the target actually ran. A wait loop that mistakes the
	// post-exec SIGTRAP for termination never resumes the child, so no
	// marker appears -- which is the only way to tell that bug from a
	// correct clean exit.
	{
		const char* path = getenv("STACKWATCH_MARKER");
		FILE* f;

		if (path == NULL) {
			return 1;
		}
		f = fopen(path, "w");
		if (f == NULL) {
			return 1;
		}
		if (fputs("ran\n", f) < 0) {
			fclose(f);
			return 1;
		}
		// Checked: a silently failed flush here would look exactly like
		// the never-resumed bug this fixture exists to detect.
		if (fclose(f) != 0) {
			return 1;
		}
	}
	return 0;

#elif BEHAVIOUR == SLEEP
	// Long enough that the EXITKILL check can kill the tracer and still
	// find the tracee alive if it was not cleaned up.
	sleep(30);
	return 0;

#else
#error "unknown BEHAVIOUR"
#endif
}
