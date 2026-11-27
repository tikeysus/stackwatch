#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "elf/elf_reader.h"

namespace stackwatch {

// How the target ended. Exactly one of the two value fields is meaningful,
// selected by kind -- the same predicate-then-accessor discipline the
// wait(2) macros enforce on a raw status word, one level up.
//
// Launch failure is deliberately absent: a target that never started is
// reported by throwing, not as an outcome here. See TODO.md.
struct TargetStatus {
	enum class Kind {
		Exited,   // returned from main, or called exit
		Signaled, // killed by a signal
	};

	Kind kind;
	int exit_code = 0; // valid iff kind == Kind::Exited
	int signal = 0;    // valid iff kind == Kind::Signaled
};

struct BreakpointHit {
	uint64_t address;
	std::string function_name;
	uint64_t rdi;
	uint64_t rsi;
	uint64_t rdx;
};

// M1: forks/execs the target under PTRACE_TRACEME, plants INT3 breakpoints
// on the given PLT call sites, and reports register state (per the System V
// x86-64 calling convention) whenever one is hit.
class Tracer {
public:
	explicit Tracer(std::string target_path);

	void setBreakpoints(const std::vector<DangerousCallSite>& sites);

	// Launches the target and runs until it terminates, reporting how it
	// ended.
	//
	// Throws std::runtime_error if the target could not be launched at all
	// (missing path, not executable, not a runnable format). The child is
	// reaped before the throw: unwinding past the waitpid would leave a
	// zombie per failed launch, which a batch run would accumulate.
	TargetStatus run();

private:
	std::string target_path_;
	std::vector<DangerousCallSite> breakpoints_;
};

} // namespace stackwatch
