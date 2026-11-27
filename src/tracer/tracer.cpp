#include "tracer/tracer.h"

#include <stdexcept>
#include <utility>

namespace stackwatch {

Tracer::Tracer(std::string target_path) : target_path_(std::move(target_path)) {}

void Tracer::setBreakpoints(const std::vector<DangerousCallSite>& sites) {
	breakpoints_ = sites;
}

TargetStatus Tracer::run() {
	// TODO(#4): fork(); child does PTRACE_TRACEME + execv(target_path_);
	// parent waits for the post-exec SIGTRAP, sets PTRACE_O_EXITKILL, then
	// drives continue/wait until the child exits. Breakpoint planting is
	// #6, register reads are #7.
	throw std::logic_error("Tracer::run not implemented");
}

} // namespace stackwatch
