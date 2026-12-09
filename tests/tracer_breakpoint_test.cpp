// Tests for issue #6: plant INT3 on PLT stubs, step over each hit, re-arm.
//
// Written before the implementation, so this file does NOT compile yet and
// is deliberately not registered in CMakeLists.txt (same as the #5 bias
// tests were). It needs one API that does not exist:
//
//   using HitHandler = std::function<void(const BreakpointHit&)>;
//   void Tracer::setOnHit(HitHandler handler);
//
// The handler is called synchronously from inside run(), once per hit, while
// the target is stopped at the trap -- before the rewind/restore/step/re-arm
// cycle. Only BreakpointHit::address and ::function_name are asserted here;
// the registers are #7.
//
// Linux-only: every case forks and ptraces. Same harness as
// tracer_test.cpp, for the same reason: a broken breakpoint cycle does not
// fail, it HANGS (a rewound foreign int3 re-executes forever) or kills the
// target with a SIGTRAP nobody handles. Every case runs in its own forked
// child under a wall-clock budget.
//
// Fixtures come from two scripts, both needing an x86-64 toolchain:
//   tools/fixtures/build-vuln-fixtures.sh        hello_vuln family
//   tools/fixtures/build-breakpoint-fixtures.sh  target_* below
// A missing fixture is a [SKIP], not a failure.

#include "elf/elf_reader.h"
#include "tracer/tracer.h"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace {

using stackwatch::BreakpointHit;
using stackwatch::DangerousCallSite;
using stackwatch::ElfReader;
using stackwatch::TargetStatus;
using stackwatch::Tracer;

int g_failures = 0;
int g_skipped = 0;
int g_cases = 0;

// Same budget as tracer_test.cpp: the VM is TCG-emulated, and each hit costs
// two stops plus several ptrace calls, so even a 5-call loop is not instant.
constexpr unsigned kDefaultTimeoutMs = 10000;

// The cases whose failure mode is a hang, not a wrong answer. Shorter so a
// broken run does not cost the whole default budget.
constexpr unsigned kHangTimeoutMs = 5000;

// Must match the loop in target_breakpoint.c (STRCPY_LOOP).
constexpr std::size_t kLoopCalls = 5;

std::string fixture(const std::string& name) {
	return std::string(FIXTURES_DIR) + "/" + name;
}

bool fixtureExists(const std::string& name) {
	std::error_code ec;
	return std::filesystem::is_regular_file(fixture(name), ec);
}

void skip(const std::string& case_name, const std::string& reason) {
	++g_cases;
	++g_skipped;
	std::printf("[SKIP] %s (%s)\n", case_name.c_str(), reason.c_str());
}

void pass(const std::string& case_name) {
	std::printf("[PASS] %s\n", case_name.c_str());
}

void fail(const std::string& case_name, const std::string& reason) {
	std::printf("[FAIL] %s (%s)\n", case_name.c_str(), reason.c_str());
	++g_failures;
}

// --- Harness: one forked child per case, bounded --------------------------
//
// Copied from tracer_test.cpp rather than shared: the test binaries are
// deliberately independent, and a shared header would be the first piece of
// test infrastructure in the repo. Worth extracting if a fourth tracer suite
// appears.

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

	// SIGKILL the case child; its tracee goes with it via EXITKILL.
	kill(pid, SIGKILL);
	int discard = 0;
	waitpid(pid, &discard, 0);
	return false;
}

template <typename Fn>
void runCase(const std::string& case_name, Fn fn, unsigned timeout_ms = kDefaultTimeoutMs) {
	++g_cases;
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
		} catch (...) {
			std::printf("    (threw: unknown exception)\n");
		}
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
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fail(case_name, "assertion failed");
		return;
	}
	pass(case_name);
}

template <typename Fn>
void runFixtureCase(const std::string& case_name, const std::string& fixture_name, Fn fn,
	unsigned timeout_ms = kDefaultTimeoutMs) {
	if (!fixtureExists(fixture_name)) {
		skip(case_name, "missing fixture " + fixture_name);
		return;
	}
	runCase(case_name, fn, timeout_ms);
}

// --- Assertion helpers -----------------------------------------------------

// The link-time site for `name`, as ElfReader resolves it. Taken from the ELF
// layer rather than hard-coded because that is exactly the input main.cpp
// will hand the Tracer; ElfReader's own correctness is elf_reader_tests'
// job, cross-checked there against objdump.
std::optional<DangerousCallSite> siteFor(const std::string& fixture_name,
	const std::string& name) {
	ElfReader reader(fixture(fixture_name));
	if (!reader.load()) {
		std::printf("    ElfReader could not load %s\n", fixture_name.c_str());
		return std::nullopt;
	}
	for (const DangerousCallSite& site : reader.findDangerousPltEntries()) {
		if (site.function_name == name) {
			return site;
		}
	}
	std::printf("    %s has no PLT stub for %s\n", fixture_name.c_str(), name.c_str());
	return std::nullopt;
}

// What one traced run produced: how the target ended, and every hit the
// callback saw, in order.
struct Traced {
	TargetStatus status;
	std::vector<BreakpointHit> hits;
	uint64_t bias = 0;
};

// Runs `fixture_name` with `sites` planted and a callback that records every
// hit. The vector lives here, in the caller -- the Tracer stores nothing.
Traced traceWith(const std::string& fixture_name, const std::vector<DangerousCallSite>& sites) {
	Traced out;
	Tracer tracer(fixture(fixture_name));
	tracer.setBreakpoints(sites);
	tracer.setOnHit([&out](const BreakpointHit& hit) {
		out.hits.push_back(hit);
	});
	out.status = tracer.run();
	out.bias = tracer.loadBias();
	return out;
}

bool expectExited(const Traced& t, int want_code) {
	if (t.status.kind != TargetStatus::Kind::Exited) {
		std::printf("    expected Exited(%d), got Signaled(%d)\n", want_code, t.status.signal);
		return false;
	}
	if (t.status.exit_code != want_code) {
		std::printf("    expected exit code %d, got %d\n", want_code, t.status.exit_code);
		return false;
	}
	return true;
}

bool expectHitCount(const Traced& t, std::size_t want) {
	if (t.hits.size() != want) {
		std::printf("    expected %zu hit(s), got %zu\n", want, t.hits.size());
		return false;
	}
	return true;
}

// Checks one hit against the site it should have come from. The address is
// the stub itself (the rewound rip), not one past it.
bool expectHitAt(const BreakpointHit& hit, const DangerousCallSite& site, uint64_t bias) {
	const uint64_t want = bias + site.plt_address;
	bool ok = true;
	if (hit.address != want) {
		std::printf("    hit address 0x%llx, expected 0x%llx (bias 0x%llx + plt 0x%llx)\n",
			static_cast<unsigned long long>(hit.address),
			static_cast<unsigned long long>(want),
			static_cast<unsigned long long>(bias),
			static_cast<unsigned long long>(site.plt_address));
		if (hit.address == want + 1) {
			std::printf("    (one past the stub: rip was not rewound before reporting)\n");
		}
		ok = false;
	}
	if (hit.function_name != site.function_name) {
		std::printf("    hit name \"%s\", expected \"%s\"\n",
			hit.function_name.c_str(), site.function_name.c_str());
		ok = false;
	}
	return ok;
}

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

std::optional<std::string> fileBytes(const std::string& path) {
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		return std::nullopt;
	}
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// --- Fixture inventory -----------------------------------------------------

const char* const kFixtures[] = {
	"hello_vuln",
	"hello_vuln_nocet",
	"hello_vuln_nopie",
	"target_strcpy_loop",
	"target_self_trap_unhandled",
	"target_self_trap_handled",
	"target_inline_int3",
};

void reportFixtureInventory() {
	int missing = 0;
	for (const char* name : kFixtures) {
		if (!fixtureExists(name)) {
			std::printf("    missing fixture: %s\n", name);
			++missing;
		}
	}
	if (missing == 0) {
		std::printf("fixtures: all %zu present\n", sizeof(kFixtures) / sizeof(kFixtures[0]));
	} else {
		std::printf("fixtures: %d missing -- run tools/fixtures/build-vuln-fixtures.sh "
			"and tools/fixtures/build-breakpoint-fixtures.sh\n", missing);
	}
}

// --- A: happy path ---------------------------------------------------------

void casesHappyPath() {
	runFixtureCase("E1 single strcpy hit on hello_vuln (PIE, .plt.sec)", "hello_vuln", [] {
		const auto strcpy_site = siteFor("hello_vuln", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("hello_vuln", {*strcpy_site});
		return expectExited(t, 0) && expectHitCount(t, 1)
			&& expectHitAt(t.hits[0], *strcpy_site, t.bias);
	});

	runFixtureCase("E2 strcpy in a loop hits exactly N times", "target_strcpy_loop", [] {
		// Exit 0 matters as much as the count: the fixture checks all five
		// copies after the loop, so a botched step-over shows up as exit 3
		// or a crash, not just a wrong number.
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_strcpy_loop", {*strcpy_site});
		if (!expectExited(t, 0) || !expectHitCount(t, kLoopCalls)) {
			if (t.hits.size() == 1) {
				std::printf("    (exactly 1: the breakpoint was never re-armed)\n");
			}
			return false;
		}
		for (const BreakpointHit& hit : t.hits) {
			if (!expectHitAt(hit, *strcpy_site, t.bias)) {
				return false;
			}
		}
		return true;
	});

	runFixtureCase("E3 four dangerous imports hit once each, in call order", "hello_vuln", [] {
		// hello_vuln.c calls them in this order. puts/printf are imported
		// too but are not in the dangerous set, so they must not appear.
		const char* const order[] = {"strcpy", "sprintf", "strcat", "memcpy"};
		std::vector<DangerousCallSite> sites;
		for (const char* name : order) {
			const auto site = siteFor("hello_vuln", name);
			if (!site) {
				return false;
			}
			sites.push_back(*site);
		}
		const Traced t = traceWith("hello_vuln", sites);
		if (!expectExited(t, 0) || !expectHitCount(t, sites.size())) {
			return false;
		}
		for (std::size_t i = 0; i < sites.size(); ++i) {
			if (!expectHitAt(t.hits[i], sites[i], t.bias)) {
				std::printf("    (at hit #%zu)\n", i);
				return false;
			}
		}
		return true;
	});
}

// --- B: boundary values ----------------------------------------------------

void casesBoundary() {
	runFixtureCase("E4 no breakpoints: zero hits, unchanged exit", "hello_vuln", [] {
		const Traced t = traceWith("hello_vuln", {});
		return expectExited(t, 0) && expectHitCount(t, 0);
	});

	runFixtureCase("E5 planted but never-called function: zero hits", "target_strcpy_loop", [] {
		// strcat has a stub in target_strcpy_loop but sits behind a branch
		// no test takes. Planting it must not disturb the run.
		const auto strcat_site = siteFor("target_strcpy_loop", "strcat");
		if (!strcat_site) {
			return false;
		}
		const Traced t = traceWith("target_strcpy_loop", {*strcat_site});
		return expectExited(t, 0) && expectHitCount(t, 0);
	});
}

// --- C: one case per binary layout -----------------------------------------

void casesLayouts() {
	runFixtureCase("E6 ET_EXEC (hello_vuln_nopie): hit at the link-time address",
		"hello_vuln_nopie", [] {
		const auto strcpy_site = siteFor("hello_vuln_nopie", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("hello_vuln_nopie", {*strcpy_site});
		if (t.bias != 0) {
			std::printf("    ET_EXEC bias should be 0, got 0x%llx\n",
				static_cast<unsigned long long>(t.bias));
			return false;
		}
		return expectExited(t, 0) && expectHitCount(t, 1)
			&& expectHitAt(t.hits[0], *strcpy_site, 0);
	});

	runFixtureCase("E7 classic .plt only (hello_vuln_nocet): single hit", "hello_vuln_nocet", [] {
		const auto strcpy_site = siteFor("hello_vuln_nocet", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("hello_vuln_nocet", {*strcpy_site});
		return expectExited(t, 0) && expectHitCount(t, 1)
			&& expectHitAt(t.hits[0], *strcpy_site, t.bias);
	});
}

// --- D: edge cases ---------------------------------------------------------

void casesEdge() {
	runFixtureCase("E8 the same site passed twice is planted once", "target_strcpy_loop", [] {
		// Planting naively twice saves 0xCC as the "original" on the second
		// pass. The first restore then writes 0xCC back, and the step-over
		// traps instead of running endbr64 -- typically a SIGTRAP death or a
		// hit count that runs away. The loop fixture makes that visible on
		// every iteration, not just once.
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_strcpy_loop", {*strcpy_site, *strcpy_site});
		return expectExited(t, 0) && expectHitCount(t, kLoopCalls);
	}, kHangTimeoutMs);

	runFixtureCase("E9 the single-step trap is not reported as a hit", "target_strcpy_loop", [] {
		// Each call produces two SIGTRAP stops: the int3, then the
		// single-step. Only the first is a hit. 2N means the step was
		// counted; a SIGTRAP death means it was passed to the target.
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_strcpy_loop", {*strcpy_site});
		if (t.hits.size() == 2 * kLoopCalls) {
			std::printf("    got 2N hits: the single-step SIGTRAP was counted\n");
			return false;
		}
		if (t.status.kind == TargetStatus::Kind::Signaled && t.status.signal == SIGTRAP) {
			std::printf("    target died by SIGTRAP: the single-step trap was injected\n");
			return false;
		}
		return expectExited(t, 0) && expectHitCount(t, kLoopCalls);
	});

	runFixtureCase("E10 two runs on one Tracer each report only their own hits",
		"target_strcpy_loop", [] {
		// Per-run state, like the bias: the second process is fresh, its
		// base may differ, and neither the saved bytes nor the hit stream
		// of run 1 may leak into run 2. The vector is cleared by the test
		// between runs; anything above N in run 2 came from the Tracer.
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		std::vector<BreakpointHit> seen;
		Tracer tracer(fixture("target_strcpy_loop"));
		tracer.setBreakpoints({*strcpy_site});
		tracer.setOnHit([&seen](const BreakpointHit& hit) {
			seen.push_back(hit);
		});

		for (int run = 1; run <= 2; ++run) {
			seen.clear();
			Traced t;
			t.status = tracer.run();
			t.hits = seen;
			t.bias = tracer.loadBias();
			if (!expectExited(t, 0) || !expectHitCount(t, kLoopCalls)) {
				std::printf("    (in run %d)\n", run);
				return false;
			}
			for (const BreakpointHit& hit : t.hits) {
				if (!expectHitAt(hit, *strcpy_site, t.bias)) {
					std::printf("    (in run %d: planted against a stale bias?)\n", run);
					return false;
				}
			}
		}
		return nothingUnreaped();
	});
}

// --- E: traps that are not ours, and failures ------------------------------
//
// Each foreign-trap fixture also calls strcpy once with a breakpoint on it,
// so the Tracer has a live table and has to make a real ours-or-not decision
// in the same run, rather than passing trivially with nothing planted.

void casesForeignTraps() {
	runFixtureCase("E11 unhandled foreign SIGTRAP kills the target", "target_self_trap_unhandled", [] {
		const auto strcpy_site = siteFor("target_self_trap_unhandled", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_self_trap_unhandled", {*strcpy_site});
		if (t.status.kind != TargetStatus::Kind::Signaled || t.status.signal != SIGTRAP) {
			std::printf("    expected Signaled(SIGTRAP); the trap was swallowed\n");
			return false;
		}
		return expectHitCount(t, 1) && expectHitAt(t.hits[0], *strcpy_site, t.bias);
	});

	runFixtureCase("E12 handled foreign SIGTRAP reaches the target's handler",
		"target_self_trap_handled", [] {
		// Exit 1 from the fixture means the handler never ran.
		const auto strcpy_site = siteFor("target_self_trap_handled", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_self_trap_handled", {*strcpy_site});
		return expectExited(t, 0) && expectHitCount(t, 1)
			&& expectHitAt(t.hits[0], *strcpy_site, t.bias);
	});

	runFixtureCase("E13 foreign int3 is passed through, not rewound", "target_inline_int3", [] {
		// The dangerous one: rip-1 really is a 0xCC, just not ours. If it
		// is rewound, the handler returns onto the int3 and traps forever,
		// which the short budget turns into a failure. Exit 1 means it was
		// swallowed instead.
		const auto strcpy_site = siteFor("target_inline_int3", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_inline_int3", {*strcpy_site});
		return expectExited(t, 0) && expectHitCount(t, 1)
			&& expectHitAt(t.hits[0], *strcpy_site, t.bias);
	}, kHangTimeoutMs);
}

void casesFailures() {
	runFixtureCase("E14 site at an unmapped address throws, nothing unreaped",
		"hello_vuln_nopie", [] {
		// ET_EXEC so the bias is 0 and 0x10 stays 0x10: below
		// vm.mmap_min_addr, so guaranteed unmapped. On a PIE target,
		// bias + 0x10 would land inside the mapped ELF header and the
		// poke would quietly succeed.
		const DangerousCallSite bogus{"strcpy", 0x10};
		Tracer tracer(fixture("hello_vuln_nopie"));
		tracer.setBreakpoints({bogus});
		tracer.setOnHit([](const BreakpointHit&) {});
		try {
			tracer.run();
		} catch (const std::runtime_error& e) {
			if (std::strstr(e.what(), "PEEKTEXT") == nullptr) {
				std::printf("    threw, but the message does not name PEEKTEXT: %s\n", e.what());
				return false;
			}
			return nothingUnreaped();
		}
		std::printf("    expected run() to throw, it returned normally\n");
		return false;
	});

	runFixtureCase("E17 a throwing callback ends the run cleanly", "target_strcpy_loop", [] {
		// The callback throws mid-cycle, before the rewind. run() must kill
		// and reap the target, then let the callback's own exception out
		// unchanged -- not swallow it, not wrap it, and not leave a stopped
		// tracee behind.
		struct CallbackError : std::runtime_error {
			CallbackError() : std::runtime_error("E17 callback") {}
		};
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		int calls = 0;
		Tracer tracer(fixture("target_strcpy_loop"));
		tracer.setBreakpoints({*strcpy_site});
		tracer.setOnHit([&calls](const BreakpointHit&) {
			++calls;
			throw CallbackError();
		});
		try {
			tracer.run();
		} catch (const CallbackError&) {
			if (calls != 1) {
				std::printf("    callback ran %d times, expected exactly 1\n", calls);
				return false;
			}
			return nothingUnreaped();
		}
		std::printf("    the callback's exception did not reach the caller\n");
		return false;
	}, kHangTimeoutMs);

	runFixtureCase("E18 no callback set: breakpoints still cycle, no throw",
		"target_strcpy_loop", [] {
		// Calling an empty std::function throws std::bad_function_call,
		// so this fails loudly if run() calls the handler unchecked.
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!strcpy_site) {
			return false;
		}
		Tracer tracer(fixture("target_strcpy_loop"));
		tracer.setBreakpoints({*strcpy_site});
		Traced t;
		t.status = tracer.run();
		return expectExited(t, 0);
	});
}

// --- F: state --------------------------------------------------------------

void casesState() {
	runFixtureCase("E16 original bytes intact: correct results, binary untouched on disk",
		"target_strcpy_loop", [] {
		// v1 never detaches, so "restored on detach" has no literal test
		// (parked in NOTES.md). This is the behavioural stand-in: five
		// step-overs that each ran the real instruction (the fixture's own
		// check, exit 0), and POKETEXT never reaching the file -- it writes
		// the process's private copy-on-write page, not the inode.
		const std::string path = fixture("target_strcpy_loop");
		const auto before = fileBytes(path);
		const auto strcpy_site = siteFor("target_strcpy_loop", "strcpy");
		if (!before || !strcpy_site) {
			return false;
		}
		const Traced t = traceWith("target_strcpy_loop", {*strcpy_site});
		const auto after = fileBytes(path);
		if (!after || *after != *before) {
			std::printf("    %s changed on disk during the run\n", path.c_str());
			return false;
		}
		return expectExited(t, 0) && expectHitCount(t, kLoopCalls);
	});
}

} // namespace

int main() {
	std::printf("--- tracer_breakpoint_tests ---\n");
	reportFixtureInventory();

	casesHappyPath();
	casesBoundary();
	casesLayouts();
	casesEdge();
	casesForeignTraps();
	casesFailures();
	casesState();

	std::printf("--- %d case(s): %d failed, %d skipped ---\n",
		g_cases, g_failures, g_skipped);
	return g_failures == 0 ? 0 : 1;
}
