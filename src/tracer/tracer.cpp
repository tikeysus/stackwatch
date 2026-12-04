#include "tracer/tracer.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef __linux__
#include <cstdint>

#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace stackwatch {

Tracer::Tracer(std::string target_path) : target_path_(std::move(target_path)) {}

void Tracer::setBreakpoints(const std::vector<DangerousCallSite>& sites) {
	breakpoints_ = sites;
}

#ifdef __linux__

namespace {

// Exit code the child uses when it never managed to become the target.
// 127 mirrors the shell's "command not found" only so a stray value in a
// log is recognisable; nothing branches on it. The parent tells a failed
// launch apart structurally -- see the !saw_exec_stop branch in run().
constexpr int kLaunchFailedExit = 127;

// ptrace(2) is variadic, so its last two arguments cross the varargs ABI
// with no conversion to the unsigned long the kernel reads. Passing a bare
// int would push four bytes where eight are taken. Every data argument
// goes through this so the width is explicit at the call site.
void* asPtraceData(unsigned long value) {
	return reinterpret_cast<void*>(static_cast<std::uintptr_t>(value));
}

// Hands the parent the errno that stopped us becoming the target, then
// leaves. Must never return: a child that fell through would go on to run
// the parent's wait loop as a second copy of stackwatch.
//
// Only async-signal-safe calls here. Between fork and exec this process has
// a copy of the parent's heap but none of its locks, so anything that might
// take one -- malloc, iostreams, std::string -- can deadlock outright.
[[noreturn]] void abandonChild(int err_fd, int err) {
	const ssize_t written = write(err_fd, &err, sizeof(err));
	(void)written; // if even this fails there is nothing left to try
	_exit(kLaunchFailedExit);
}

// Closes a descriptor however the scope is left. The parent's read end has
// to survive several early throws, and one leaked fd per failed launch is
// the same class of bug as the leaked zombie case A7 guards against.
class FdGuard {
public:
	explicit FdGuard(int fd) : fd_(fd) {}
	~FdGuard() {
		if (fd_ >= 0) {
			close(fd_);
		}
	}

	FdGuard(const FdGuard&) = delete;
	FdGuard& operator=(const FdGuard&) = delete;

	int get() const { return fd_; }

private:
	int fd_;
};

// read(2) until the buffer is full. A read from /proc is not obliged to
// hand over everything in one go, and a short read mid-pair would
// resynchronise the auxv scan onto the wrong eight bytes -- every "type"
// from then on would really be a value.
bool readExactly(int fd, void* buf, std::size_t len) {
	auto* out = static_cast<unsigned char*>(buf);
	std::size_t done = 0;
	while (done < len) {
		const ssize_t n = read(fd, out + done, len - done);
		if (n == -1) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false; // ran out before AT_NULL: malformed auxv
		}
		done += static_cast<std::size_t>(n);
	}
	return true;
}

// Runtime address of the target's entry point, from the auxiliary vector
// the kernel pushed at execve: a flat array of (type, value) pairs ending
// in an AT_NULL type. Only valid while the process is alive, hence the call
// at the exec-stop.
//
// AT_ENTRY (9), emphatically not AT_BASE (7). AT_BASE is where the dynamic
// loader was mapped, so it would yield a confident bias pointing into
// ld.so's neighbourhood -- a wrong answer that pokes successfully and never
// fires.
bool auxvEntryPoint(pid_t pid, uint64_t* entry) {
	const std::string path = "/proc/" + std::to_string(pid) + "/auxv";
	const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd == -1) {
		return false;
	}
	const FdGuard guard(fd);

	for (;;) {
		Elf64_auxv_t pair;
		if (!readExactly(guard.get(), &pair, sizeof(pair))) {
			return false;
		}
		if (pair.a_type == AT_NULL) {
			return false;
		}
		if (pair.a_type == AT_ENTRY) {
			*entry = pair.a_un.a_val;
			return true;
		}
	}
}

// Why the target never started, read off the child's error pipe.
std::string launchFailureReason(int err_fd) {
	int err = 0;
	const ssize_t n = read(err_fd, &err, sizeof(err));
	if (n != static_cast<ssize_t>(sizeof(err))) {
		// Nothing was written, so the write end was closed by a
		// successful exec -- the target did start and then died before
		// its first stop. No errno exists to name.
		return "the target terminated before its first stop";
	}
	return std::strerror(err);
}

// Gives up mid-run: kills the tracee and reaps it before unwinding.
// PTRACE_O_EXITKILL may not be set yet, and even where it is, the zombie is
// ours to collect -- unwinding past it leaks one per failed run.
[[noreturn]] void abortRun(pid_t child_pid, const char* what, int err) {
	kill(child_pid, SIGKILL);
	int discard = 0;
	while (waitpid(child_pid, &discard, 0) == -1 && errno == EINTR) {
	}
	throw std::runtime_error(std::string("stackwatch: ") + what + " failed: "
		+ std::strerror(err));
}

} // namespace

TargetStatus Tracer::run() {
	// Nothing measured yet. Reset before the fork rather than after a
	// successful stop, so a run that throws cannot leave the previous run's
	// bias readable (case B8).
	load_bias_ = 0;
	has_load_bias_ = false;

	// Carries the child's errno back if it never reaches the target.
	// O_CLOEXEC is what makes this a launch-failure channel rather than
	// just a pipe: a successful execv closes the write end, so the parent
	// reads EOF and learns that nothing went wrong. A failed execv still
	// holds it open and writes the reason.
	int err_pipe[2];
	if (pipe2(err_pipe, O_CLOEXEC) == -1) {
		throw std::runtime_error(std::string("stackwatch: pipe2 failed: ")
			+ std::strerror(errno));
	}

	const pid_t child_pid = fork();
	if (child_pid == -1) {
		const int err = errno;
		close(err_pipe[0]);
		close(err_pipe[1]);
		throw std::runtime_error(std::string("stackwatch: fork failed: ")
			+ std::strerror(err));
	}

	if (child_pid == 0) {
		close(err_pipe[0]);

		// Traced from before its first instruction, rather than attached
		// to afterwards: PTRACE_ATTACH races the target's startup, and
		// the tracer has to be the direct parent in any case.
		if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == -1) {
			abandonChild(err_pipe[1], errno);
		}

		// v1 launches argument-less targets only -- see TODO.md. execv
		// takes char* const[] for historical reasons but does not write
		// through it, and on success this process is replaced wholesale,
		// so casting const off our own buffer cannot be observed.
		char* const child_argv[] = {
			const_cast<char*>(target_path_.c_str()),
			nullptr,
		};
		execv(target_path_.c_str(), child_argv);

		// Reachable only because execv failed; on success it never
		// returns at all.
		abandonChild(err_pipe[1], errno);
	}

	// Parent. Closing our copy of the write end is what lets the read in
	// launchFailureReason() see EOF instead of blocking forever.
	close(err_pipe[1]);
	const FdGuard err_read(err_pipe[0]);

	// Per-run state, deliberately a local and not a Tracer member: it
	// describes this call's progress, not anything true of the Tracer. As
	// a member it would still be set on a second run(), the exec-stop
	// would be misread as an ordinary trap, and PTRACE_O_EXITKILL would
	// silently never be set on the second target -- while D17 still
	// passed, because resuming with 0 is what that branch does anyway.
	bool saw_exec_stop = false;

	for (;;) {
		int status = 0;
		const pid_t waited = waitpid(child_pid, &status, 0);

		if (waited == -1) {
			// EINTR means a signal arrived in STACKWATCH while we were
			// parked in the kernel. The target is untouched and nothing
			// was consumed, so the retry is free and uncounted: no
			// failure accumulates across attempts for a cap to measure.
			if (errno == EINTR) {
				continue;
			}
			// ECHILD or EINVAL. Neither is a runtime condition -- we are
			// this pid's parent by construction and the options are a
			// constant -- so either means a broken premise. Retrying
			// would spin the CPU forever instead of reporting it.
			throw std::runtime_error(std::string("stackwatch: waitpid failed: ")
				+ std::strerror(errno));
		}

		if (WIFEXITED(status) || WIFSIGNALED(status)) {
			// A waitpid that reports a death IS the reaping, so there is
			// no zombie left behind the throw below. Case A7 checks it.
			if (!saw_exec_stop) {
				// A successful launch always stops first, having run
				// zero instructions, so a termination before any stop
				// means the target never started. The discriminator is
				// "stopped vs terminated", not a sentinel exit value --
				// which is why no target's own exit code can be
				// mistaken for a launch failure.
				throw std::runtime_error("stackwatch: cannot launch '" + target_path_
					+ "': " + launchFailureReason(err_read.get()));
			}

			TargetStatus out;
			if (WIFEXITED(status)) {
				out.kind = TargetStatus::Kind::Exited;
				out.exit_code = WEXITSTATUS(status);
			} else {
				// Read fresh from this status word rather than carried
				// over from the stop that preceded it: SIGKILL arrives
				// here with no preceding stop at all (case C15).
				out.kind = TargetStatus::Kind::Signaled;
				out.signal = WTERMSIG(status);
			}
			return out;
		}

		// WIFSTOPPED: alive and frozen. This can never end the loop --
		// there is nothing to report yet, and every branch below resumes.
		int inject = 0;

		if (!saw_exec_stop) {
			saw_exec_stop = true;

			// The first stop is the exec-stop by construction: the target
			// is fully loaded but has executed nothing, so it cannot have
			// hit anything of ours. Recognising it is bookkeeping, not
			// inspection. It is also the only moment we are guaranteed a
			// stopped tracee, which PTRACE_SETOPTIONS requires.
			//
			// EXITKILL so a crashed or killed stackwatch cannot strand
			// the target as a permanently stopped orphan (case D19).
			if (ptrace(PTRACE_SETOPTIONS, child_pid, nullptr,
					asPtraceData(PTRACE_O_EXITKILL)) == -1) {
				abortRun(child_pid, "PTRACE_SETOPTIONS", errno);
			}

			// The bias has to be measured here and nowhere later: this is
			// the only moment the image is mapped, /proc/<pid>/ still
			// exists, and nothing of the target has run. By the time run()
			// returns, the process is gone and so is its auxv.
			uint64_t runtime_entry = 0;
			if (!auxvEntryPoint(child_pid, &runtime_entry)) {
				// Our own stopped child, same uid, and we are its tracer,
				// so a failure here is a broken premise rather than a
				// runtime condition. Reported, not swallowed: a silently
				// absent bias becomes an unplantable breakpoint in #6 and
				// then a clean bill of health for a vulnerable binary.
				abortRun(child_pid, "reading /proc/<pid>/auxv", errno);
			}

			// Parsed here rather than handed in, because Tracer's contract
			// is a path (see the constructor). A parse failure leaves the
			// bias unavailable and the run going: policing what counts as
			// a supported target belongs to the ELF layer and main.cpp,
			// not to the tracer, which is an observer.
			ElfReader reader(target_path_);
			if (reader.load()) {
				// Unsigned subtraction, and deliberately not clamped: for
				// ET_EXEC the two are equal and this is 0, which is AC 3.
				// A negative result would mean the kernel placed the image
				// below its link-time address, which it has no reason to
				// do for either e_type.
				load_bias_ = runtime_entry - reader.entryPoint();
				has_load_bias_ = true;
			}
		} else if (WSTOPSIG(status) != SIGTRAP) {
			// Our own traps are absorbed; the target's signals are passed
			// through. Resuming a pending SIGSEGV with 0 would re-execute
			// the faulting instruction forever -- a hang, not a crash.
			// Everything else passes through because stackwatch is an
			// observer and not a policy: swallowing SIGINT would make the
			// target unkillable from the terminal, and swallowing
			// SIGCHLD would break any target that waits on its own
			// children. The one case this gets wrong is a target that
			// raises SIGSTOP, which becomes a group-stop and ping-pongs
			// here -- out of scope for v1, see TODO.md.
			inject = WSTOPSIG(status);
		}

		if (ptrace(PTRACE_CONT, child_pid, nullptr, asPtraceData(inject)) == -1) {
			abortRun(child_pid, "PTRACE_CONT", errno);
		}
	}
}

#else // !__linux__

TargetStatus Tracer::run() {
	// ptrace is Linux-only, and so is stackwatch (see AGENTS.md). This
	// stub exists so the host build still links on macOS for ELF-layer
	// work; tracer_tests is registered on Linux only.
	throw std::runtime_error("stackwatch: tracing the target requires Linux");
}

#endif // __linux__

// Outside the platform split: it only reads members, and the header
// declares it unconditionally so the macOS build still links.
uint64_t Tracer::loadBias() const {
	if (!has_load_bias_) {
		throw std::logic_error(
			"Tracer::loadBias called before a run() that measured one");
	}
	return load_bias_;
}

} // namespace stackwatch
