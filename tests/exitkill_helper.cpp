// Helper for tools/test/check-exitkill.sh (case D19).
//
// Does nothing but run a target under Tracer and block until it finishes.
// The script launches this, SIGKILLs it, and then checks whether the
// tracee died with it.
//
// This exists so the check exercises OUR tracer. A small ptrace program
// written inside the shell script would prove only that the kernel honours
// PTRACE_O_EXITKILL, which was never in doubt -- the question is whether
// Tracer::run() sets it.
//
// Not a test binary: it has no assertions and is never run by ctest
// directly.

#include "tracer/tracer.h"

#include <cstdio>
#include <exception>

int main(int argc, char** argv) {
	if (argc != 2) {
		std::fprintf(stderr, "usage: %s <target>\n", argv[0]);
		return 2;
	}

	stackwatch::Tracer tracer(argv[1]);
	try {
		tracer.run();
	} catch (const std::exception& e) {
		// Reported rather than swallowed: while run() is a stub this is
		// the expected path, and the script needs to tell "the tracer
		// refused to start" apart from "the tracer leaked an orphan".
		std::fprintf(stderr, "helper: run() threw: %s\n", e.what());
		return 3;
	}
	return 0;
}
