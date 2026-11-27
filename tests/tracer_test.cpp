// Tests for Tracer::run() -- issue #4: launch the target under
// PTRACE_TRACEME and drive the wait loop. No breakpoints are planted here;
// that is #6.
//
// Linux-only: every case forks and ptraces. The suite is registered by
// CMakeLists.txt only on Linux, and is run via tools/vm/stackwatch-vm test.
//
// Harness note: unlike elf_reader_test.cpp, each case runs in its own
// forked child. Getting the wait loop wrong does not produce a wrong
// answer, it produces a HANG -- a swallowed SIGSEGV leaves the tracee
// faulting on the same instruction forever. A hang in CI is far worse than
// a failed assertion, so every case is bounded by a wall-clock timeout and
// a case that exceeds it is reported as a failure.

#include "tracer/tracer.h"

#include <cerrno>
#include <stdexcept>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>

#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace {

int g_failures = 0;
int g_skipped = 0;
int g_cases = 0;

// Default per-case budget. Generous: the VM is TCG-emulated, so a fixture
// that runs in microseconds on real hardware can take a noticeable moment
// here. Only target_sleep needs a shorter budget than it sleeps for.
constexpr unsigned kDefaultTimeoutMs = 10000;

std::string fixture(const std::string& name) {
	return std::string(FIXTURES_DIR) + "/" + name;
}

bool fixtureExists(const std::string& name) {
	std::error_code ec;
	return std::filesystem::is_regular_file(fixture(name), ec);
}

void skip(const std::string& case_name, const std::string& reason) {
	std::printf("[SKIP] %s (%s)\n", case_name.c_str(), reason.c_str());
	++g_skipped;
}

void pass(const std::string& case_name) {
	std::printf("[PASS] %s\n", case_name.c_str());
}

void fail(const std::string& case_name, const std::string& reason) {
	std::printf("[FAIL] %s (%s)\n", case_name.c_str(), reason.c_str());
	++g_failures;
}

// Reaps `pid`, waiting at most timeout_ms. Returns true and fills status if
// it terminated in time; returns false if the budget ran out, in which case
// the child has been SIGKILLed and reaped before returning.
bool waitWithTimeout(pid_t pid, unsigned timeout_ms, int* status) {
	constexpr long kPollNs = 5 * 1000 * 1000; // 5ms
	const unsigned polls = (timeout_ms * 1000000L) / kPollNs + 1;

	for (unsigned i = 0; i < polls; ++i) {
		const pid_t r = waitpid(pid, status, WNOHANG);
		if (r == pid) {
			return true;
		}
		if (r < 0 && errno != EINTR) {
			return false;
		}
		const struct timespec ts = {0, kPollNs};
		nanosleep(&ts, nullptr);
	}

	// Out of budget. SIGKILL rather than SIGTERM: the case child may be
	// wedged inside the wait loop and is not expected to handle signals.
	// Reaping it also cleans up its tracee, which inherits EXITKILL.
	kill(pid, SIGKILL);
	int discard = 0;
	waitpid(pid, &discard, 0);
	return false;
}

// Runs one case in a forked child, bounded by timeout_ms. The case function
// returns true to pass; anything else -- false, a crash, a hang -- fails.
//
// Forking per case is what makes the timeout enforceable: a case that hangs
// is stuck inside Tracer::run()'s own waitpid, so it cannot police itself.
template <typename Fn>
void runCase(const std::string& case_name, Fn fn, unsigned timeout_ms = kDefaultTimeoutMs) {
	++g_cases;

	// Flush before forking: anything still buffered would otherwise be
	// duplicated, once by the child and once by us.
	std::fflush(nullptr);

	const pid_t pid = fork();
	if (pid < 0) {
		fail(case_name, std::string("fork failed: ") + std::strerror(errno));
		return;
	}

	if (pid == 0) {
		bool ok = false;
		try {
			ok = fn();
		} catch (const std::exception& e) {
			std::printf("    (threw: %s)\n", e.what());
			ok = false;
		} catch (...) {
			std::printf("    (threw: unknown exception)\n");
			ok = false;
		}
		// _exit, not exit: this child is a copy of the test process, and
		// exit() would run its atexit handlers and flush its streams a
		// second time. Flush explicitly first so case diagnostics survive.
		std::fflush(nullptr);
		_exit(ok ? 0 : 1);
	}

	int status = 0;
	if (!waitWithTimeout(pid, timeout_ms, &status)) {
		fail(case_name, "timed out after " + std::to_string(timeout_ms) + "ms");
		return;
	}

	if (WIFSIGNALED(status)) {
		fail(case_name, std::string("case crashed: signal ") + std::to_string(WTERMSIG(status)));
		return;
	}
	if (!WIFEXITED(status)) {
		fail(case_name, "case neither exited nor was signalled");
		return;
	}
	if (WEXITSTATUS(status) != 0) {
		fail(case_name, "assertion failed");
		return;
	}
	pass(case_name);
}

// --- Fixture inventory -----------------------------------------------------
//
// Reported as a case of its own so a suite full of [SKIP] lines has an
// obvious cause: the fixtures are built by tools/fixtures/build-tracer-
// fixtures.sh, which needs an x86-64 toolchain and is not run by the build.

const char* const kTargetFixtures[] = {
	"target_exit42",
	"target_exit255",
	"target_exit256",
	"target_segv",
	"target_abort",
	"target_sigkill",
	"target_marker",
	"target_sleep",
};

void reportFixtureInventory() {
	int missing = 0;
	for (const char* name : kTargetFixtures) {
		if (!fixtureExists(name)) {
			std::printf("    missing fixture: %s\n", name);
			++missing;
		}
	}
	if (missing == 0) {
		std::printf("fixtures: all %zu tracer targets present\n",
			sizeof(kTargetFixtures) / sizeof(kTargetFixtures[0]));
	} else {
		std::printf("fixtures: %d missing -- run tools/fixtures/build-tracer-fixtures.sh\n",
			missing);
	}
}

// --- Assertion helpers -----------------------------------------------------

// True iff run() on this path throws. Deliberately catches runtime_error
// and not std::exception: the unimplemented stub throws logic_error, which
// must NOT satisfy these cases.
bool throwsOn(const std::string& path) {
	stackwatch::Tracer tracer(path);
	try {
		tracer.run();
	} catch (const std::runtime_error&) {
		return true;
	}
	std::printf("    expected a throw, got a normal return\n");
	return false;
}

// True iff this process has no unreaped children left.
bool nothingUnreaped() {
	int status = 0;
	errno = 0;
	const pid_t r = waitpid(-1, &status, WNOHANG);
	if (r == -1 && errno == ECHILD) {
		return true;
	}
	std::printf("    waitpid(-1) returned %d (errno %d) -- a child was left behind\n",
		static_cast<int>(r), errno);
	return false;
}

// Copies a fixture to a temp path and makes it executable. Several launch
// failures need a file that is readable and +x but not runnable, which no
// committed fixture is: the repo's non-ELF files are mode 644, so without
// this they would fail with EACCES and never reach ENOEXEC.
std::string executableCopy(const std::string& fixture_name, const std::string& stem) {
	const std::filesystem::path dst =
		std::filesystem::temp_directory_path() / ("stackwatch_" + stem);
	std::error_code ec;
	std::filesystem::remove(dst, ec);
	std::filesystem::copy_file(fixture(fixture_name), dst, ec);
	if (ec) {
		return std::string();
	}
	std::filesystem::permissions(dst, std::filesystem::perms::owner_all, ec);
	return dst.string();
}

// --- A: launch failure -----------------------------------------------------
//
// Every case here asserts a throw rather than a hang. The AC wording is
// "surfaces as an error, not a hang", and the harness timeout is what makes
// the second half of that enforceable.

void casesLaunchFailure() {
	runCase("A1 missing path throws", [] {
		return throwsOn(fixture("no_such_target_a1"));
	});

	runCase("A2 non-executable file throws", [] {
		// target_behaviour.c is committed mode 644: readable, not +x.
		return throwsOn(fixture("target_behaviour.c"));
	});

	runCase("A3 directory throws", [] {
		return throwsOn(std::string(FIXTURES_DIR));
	});

	runCase("A4 non-ELF executable file throws", [] {
		const std::string path = executableCopy("hello_nonelf_text.txt", "a4_text");
		if (path.empty()) {
			std::printf("    could not stage the copy\n");
			return false;
		}
		return throwsOn(path);
	});

	runCase("A5 zero-byte executable file throws", [] {
		const std::string path = executableCopy("hello_empty", "a5_empty");
		if (path.empty()) {
			std::printf("    could not stage the copy\n");
			return false;
		}
		return throwsOn(path);
	});

	runCase("A6 empty path throws", [] {
		return throwsOn("");
	});

	runCase("A7 failed launch leaves nothing unreaped", [] {
		// The trap this exists for: throwing on exec failure unwinds past
		// the waitpid unless the implementation reaps first, leaking one
		// zombie per failed launch.
		if (!throwsOn(fixture("no_such_target_a7"))) {
			return false;
		}
		return nothingUnreaped();
	});
}

// Skips rather than fails when the fixture is absent: the tracer targets
// are built by tools/fixtures/build-tracer-fixtures.sh, which needs an
// x86-64 toolchain and is not run by the build. Same convention as
// elf_reader_test.cpp.
template <typename Fn>
void runFixtureCase(const std::string& case_name, const std::string& fixture_name, Fn fn,
	unsigned timeout_ms = kDefaultTimeoutMs) {
	if (!fixtureExists(fixture_name)) {
		skip(case_name, "missing fixture " + fixture_name);
		return;
	}
	runCase(case_name, fn, timeout_ms);
}

bool expectExited(const std::string& path, int want_code) {
	stackwatch::Tracer tracer(path);
	const stackwatch::TargetStatus status = tracer.run();

	if (status.kind != stackwatch::TargetStatus::Kind::Exited) {
		std::printf("    expected Exited, got Signaled (signal %d)\n", status.signal);
		return false;
	}
	if (status.exit_code != want_code) {
		std::printf("    expected exit code %d, got %d\n", want_code, status.exit_code);
		return false;
	}
	return true;
}

bool expectSignaled(const std::string& path, int want_signal) {
	stackwatch::Tracer tracer(path);
	const stackwatch::TargetStatus status = tracer.run();

	if (status.kind != stackwatch::TargetStatus::Kind::Signaled) {
		std::printf("    expected Signaled, got Exited (code %d)\n", status.exit_code);
		return false;
	}
	if (status.signal != want_signal) {
		std::printf("    expected signal %d, got %d\n", want_signal, status.signal);
		return false;
	}
	return true;
}

// --- B: normal termination -------------------------------------------------
//
// Expected values measured in the x86-64 VM on 2026-11-26 with a bare
// fork/exec/waitpid harness, no ptrace involved:
//
//   target_exit42   raw=0x2a00  WIFEXITED  42
//   target_exit255  raw=0xff00  WIFEXITED  255
//   target_exit256  raw=0x0000  WIFEXITED  0
//   hello_dyn       raw=0x0000  WIFEXITED  0
//
// Tracing must not change any of them: stackwatch is an observer.

void casesNormalTermination() {
	runFixtureCase("B8 hello_dyn exits 0", "hello_dyn", [] {
		return expectExited(fixture("hello_dyn"), 0);
	});

	runFixtureCase("B9 target_exit42 exits 42", "target_exit42", [] {
		return expectExited(fixture("target_exit42"), 42);
	});

	runFixtureCase("B10 target_exit255 exits 255", "target_exit255", [] {
		return expectExited(fixture("target_exit255"), 255);
	});

	runFixtureCase("B11 target_exit256 exits 0 (8-bit truncation)", "target_exit256", [] {
		// Not a bug. wait(2) carries the exit code in one byte, so 256
		// cannot be represented and arrives as 0, indistinguishable from
		// a clean exit. Pinned so nobody "fixes" it later.
		return expectExited(fixture("target_exit256"), 0);
	});

	runFixtureCase("B12 target_marker actually runs", "target_marker", [] {
		// The only case that proves the target executed at all. A wait
		// loop that mistakes the post-exec SIGTRAP for termination never
		// resumes the child, and then B8-B11 still pass by accident
		// because the exit code it reports happens to be right.
		const std::filesystem::path marker =
			std::filesystem::temp_directory_path() / "stackwatch_b12_marker";
		std::error_code ec;
		std::filesystem::remove(marker, ec);

		// The target reads this out of its environment, which exec
		// preserves -- no argv needed, which v1 does not support.
		setenv("STACKWATCH_MARKER", marker.c_str(), 1);

		if (!expectExited(fixture("target_marker"), 0)) {
			return false;
		}
		if (!std::filesystem::is_regular_file(marker, ec)) {
			std::printf("    target exited 0 but never wrote %s\n", marker.c_str());
			return false;
		}
		std::filesystem::remove(marker, ec);
		return true;
	});
}

// --- C: death by signal ----------------------------------------------------
//
// The hard group. Under ptrace a signal aimed at the tracee is intercepted:
// the tracer sees WIFSTOPPED with that signal while the child is still
// ALIVE, and must re-inject it with PTRACE_CONT for the death to happen.
// Resuming with 0 instead swallows it, the child re-executes the same
// faulting instruction, and the loop spins forever -- so the failure mode
// of getting this wrong is a hang, which is why every case is bounded.
//
// Measured un-traced in the VM on 2026-11-26 (ulimit -c 0, so no core-dump
// bit): segv 0x000b/11, abort 0x0006/6, sigkill 0x0009/9.

void casesSignalDeath() {
	runFixtureCase("C13 target_segv dies by SIGSEGV", "target_segv", [] {
		return expectSignaled(fixture("target_segv"), SIGSEGV);
	});

	runFixtureCase("C14 target_abort dies by SIGABRT", "target_abort", [] {
		// abort() looks like the process choosing to stop, but it works
		// by raising SIGABRT -- so this is a signal death, not an exit.
		// Also what a stack-protector trip looks like in a real target.
		return expectSignaled(fixture("target_abort"), SIGABRT);
	});

	runFixtureCase("C15 target_sigkill dies by SIGKILL", "target_sigkill", [] {
		// The one signal a tracer cannot intercept, so this reaches
		// WIFSIGNALED with no preceding stop. Catches a loop that reports
		// the last signal it saw stopped rather than reading WTERMSIG
		// fresh -- a bug C13 hides, because there both numbers are 11.
		return expectSignaled(fixture("target_sigkill"), SIGKILL);
	});

	// C16: the same fixture as C13 on a deliberately tight budget. Asserts
	// a property of the suite rather than of run(): a swallowed signal is
	// reported as a timeout failure, not left to wedge CI.
	runFixtureCase("C16 a swallowed signal fails fast, not hangs", "target_segv", [] {
		return expectSignaled(fixture("target_segv"), SIGSEGV);
	}, 5000);
}

// --- D: loop reuse and inherited stdio -------------------------------------

void casesLoopBehaviour() {
	runFixtureCase("D17 two sequential runs, nothing unreaped", "target_exit42", [] {
		stackwatch::Tracer tracer(fixture("target_exit42"));

		for (int i = 0; i < 2; ++i) {
			const stackwatch::TargetStatus status = tracer.run();
			if (status.kind != stackwatch::TargetStatus::Kind::Exited
				|| status.exit_code != 42) {
				std::printf("    run %d reported the wrong status\n", i + 1);
				return false;
			}
		}
		return nothingUnreaped();
	});

	runFixtureCase("D18 target writing to stdout completes", "hello_vuln", [] {
		// hello_vuln calls puts(). The target inherits our stdout through
		// fork and keeps it across exec, so its output lands on our
		// terminal and nothing has to drain a pipe. Guards against a
		// future version that plumbs stdio and then deadlocks on a full
		// pipe buffer instead of reading it.
		return expectExited(fixture("hello_vuln"), 0);
	});
}

} // namespace

int main() {
	std::printf("--- tracer_tests ---\n");
	reportFixtureInventory();

	casesLaunchFailure();
	casesNormalTermination();
	casesSignalDeath();
	casesLoopBehaviour();

	std::printf("--- %d case(s): %d failed, %d skipped ---\n",
		g_cases, g_failures, g_skipped);
	return g_failures == 0 ? 0 : 1;
}
