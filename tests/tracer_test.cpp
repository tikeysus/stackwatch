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
#include <cstdio>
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

// --- Cases -----------------------------------------------------------------
//
// TODO(#4): the case bodies land once the TargetStatus shape is settled --
// they cannot be written against a signature that does not exist yet. The
// agreed set is A1-A7 (launch failure), B8-B12 (normal termination),
// C13-C16 (death by signal), D17-D18 (loop reuse, stdout). D19 (EXITKILL)
// is a separate ctest entry, tools/test/check-exitkill.sh, not a case here.

} // namespace

int main() {
	std::printf("--- tracer_tests ---\n");
	reportFixtureInventory();

	std::printf("--- %d case(s): %d failed, %d skipped ---\n",
		g_cases, g_failures, g_skipped);
	return g_failures == 0 ? 0 : 1;
}
