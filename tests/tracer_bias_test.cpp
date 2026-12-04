// Tests for issue #5: translate link-time PLT addresses to runtime via the
// PIE load bias. Written before the implementation, so this file does NOT
// compile yet -- it is deliberately not registered in CMakeLists.txt. It
// needs three accessors that do not exist:
//
//   ElfReader::isPositionIndependent()  e_type == ET_DYN
//   ElfReader::firstLoadVaddr()         VirtAddr of the first PT_LOAD
//   Tracer::loadBias()                  bias of the last exec'd target
//
// Linux-only: every case forks, execs and reads /proc.
//
// Harness note on determinism. AC 2 wants the bias checked against
// /proc/<pid>/maps, but Tracer::run() returns only after the target has
// exited, so its /proc entry is gone by then. Rather than adding a stop
// hook to Tracer, the cases below disable ASLR for this test process with
// personality(ADDR_NO_RANDOMIZE). That flag is inherited across fork and
// survives execve, so an independently launched copy of the same fixture
// lands at the same base as the one Tracer traced, and its maps can be read
// while it is alive. Case B5 is the one case that re-enables randomization,
// to prove the bias is read per-process rather than cached.

#include "elf/elf_reader.h"
#include "tracer/tracer.h"

#include <cstdint>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <signal.h>
#include <sys/ptrace.h>
#include <sys/personality.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

int g_failures = 0;
int g_skipped = 0;
int g_cases = 0;

// Whether personality(ADDR_NO_RANDOMIZE) took. Docker's default seccomp
// profile refuses that call, so it is false under a containerised CI job
// even though it succeeds on a normal host and in the qemu VM. B5 needs it:
// its oracle is a second launch of the same fixture, which only lands at the
// same base while randomization is off.
bool g_aslr_disabled = false;

constexpr uint64_t kPageSize = 4096;

std::string fixture(const std::string& name) {
	return std::string(FIXTURES_DIR) + "/" + name;
}

bool fixtureExists(const std::string& name) {
	std::error_code ec;
	return std::filesystem::is_regular_file(fixture(name), ec);
}

void check(bool condition, const std::string& case_name) {
	++g_cases;
	std::printf(condition ? "[PASS] %s\n" : "[FAIL] %s\n", case_name.c_str());
	if (!condition) {
		++g_failures;
	}
}

void skip(const std::string& case_name, const std::string& reason) {
	++g_cases;
	++g_skipped;
	std::printf("[SKIP] %s (%s)\n", case_name.c_str(), reason.c_str());
}

// One parsed line of /proc/<pid>/maps.
struct Mapping {
	uint64_t start = 0;
	uint64_t end = 0;
	std::string perms;
	uint64_t file_offset = 0;
	std::string path;
};

// Parses /proc/<pid>/maps. The path is the rest of the line after the five
// fixed fields, because mapped paths may contain spaces.
std::vector<Mapping> readMaps(pid_t pid) {
	std::vector<Mapping> maps;
	std::ifstream in("/proc/" + std::to_string(pid) + "/maps");
	std::string line;
	while (std::getline(in, line)) {
		Mapping m;
		std::istringstream fields(line);
		std::string range;
		std::string dev;
		std::string inode;
		if (!(fields >> range >> m.perms >> std::hex >> m.file_offset >> dev >> inode)) {
			continue;
		}
		const std::size_t dash = range.find('-');
		if (dash == std::string::npos) {
			continue;
		}
		m.start = std::stoull(range.substr(0, dash), nullptr, 16);
		m.end = std::stoull(range.substr(dash + 1), nullptr, 16);
		std::string rest;
		std::getline(fields, rest);
		const std::size_t first = rest.find_first_not_of(" \t");
		if (first != std::string::npos) {
			m.path = rest.substr(first);
		}
		maps.push_back(m);
	}
	return maps;
}

// The mapping of the first LOAD segment: the one at file offset 0 for the
// target's own path. Its start is the runtime image base. Deliberately not
// "the first line mentioning the path" -- that happens to be the same line
// today, and would silently stop being so if the loader changed order.
bool imageBase(pid_t pid, const std::string& target, uint64_t* base) {
	std::error_code ec;
	const std::string canonical = std::filesystem::canonical(target, ec).string();
	if (ec) {
		return false;
	}
	for (const Mapping& m : readMaps(pid)) {
		if (m.file_offset == 0 && m.path == canonical) {
			*base = m.start;
			return true;
		}
	}
	return false;
}

bool mappingContains(pid_t pid, uint64_t address, const std::string& perms_contains) {
	for (const Mapping& m : readMaps(pid)) {
		if (address >= m.start && address < m.end
			&& m.perms.find(perms_contains) != std::string::npos) {
			return true;
		}
	}
	return false;
}

// Launches `path` and leaves it stopped at the post-exec SIGTRAP, with the
// new image mapped and nothing of the target's own code run yet. Uses
// PTRACE_TRACEME for the same reason Tracer does: the stop is guaranteed by
// the kernel at exec, with no race against a fixture that would otherwise
// run to completion before we could read its maps. Returns 0 on failure.
pid_t launchStopped(const std::string& path) {
	const pid_t pid = fork();
	if (pid < 0) {
		return 0;
	}
	if (pid == 0) {
		if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) < 0) {
			_exit(127);
		}
		execl(path.c_str(), path.c_str(), static_cast<char*>(nullptr));
		_exit(127);
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
		return 0;
	}
	return pid;
}

// Kills a traced, stopped child and reaps it. SIGKILL rather than
// PTRACE_KILL: the latter only takes effect once the tracee is resumed.
void reap(pid_t pid) {
	if (pid <= 0) {
		return;
	}
	kill(pid, SIGKILL);
	int status = 0;
	waitpid(pid, &status, 0);
}

// Runs a fixture under Tracer to completion and returns its reported bias,
// or nothing if the run never got that far.
//
// The catch is not politeness: run() throws on a launch failure, and an
// escaping exception terminates the whole binary, so one unrunnable fixture
// would cost every case its result and print no case names at all -- which
// is exactly how the mode-644 fixtures presented in CI. Returning an empty
// optional rather than 0 because 0 is a real, correct bias for a non-PIE
// target: B3 would have passed on a launch that never happened.
std::optional<uint64_t> biasOf(const std::string& fixture_name) {
	try {
		stackwatch::Tracer tracer(fixture(fixture_name));
		tracer.run();
		return tracer.loadBias();
	} catch (const std::exception& e) {
		std::printf("    %s: %s\n", fixture_name.c_str(), e.what());
		return std::nullopt;
	}
}

// --- AC 1 and AC 3: the bias itself -----------------------------------------
//
// The ELF half of the formula -- e_type and the first PT_LOAD vaddr -- is
// covered by elf_reader_tests cases 30-32, which need no ptrace. A failure
// here with those green isolates the fault to the /proc side.

void casesBiasValue() {
	// B1. PIE target: the bias is nonzero. The weakest possible form of
	// "we actually looked it up" -- a stub returning 0 passes nothing else
	// in this file, but this is the case that names the symptom from the
	// issue: planting at the link-time address writes into an unmapped page.
	if (!fixtureExists("hello_vuln")) {
		skip("B1 PIE target reports a nonzero bias", "fixture not built");
	} else {
		const std::optional<uint64_t> bias = biasOf("hello_vuln");
		check(bias.has_value() && *bias != 0, "B1 PIE target reports a nonzero bias");
	}

	// B2. PIE target: the bias is page-aligned. The kernel mmaps segments on
	// page boundaries, so any value with low bits set came from arithmetic
	// against the wrong segment or a misparsed maps line.
	if (!fixtureExists("hello_vuln")) {
		skip("B2 PIE bias is page-aligned", "fixture not built");
	} else {
		const std::optional<uint64_t> bias = biasOf("hello_vuln");
		check(bias.has_value() && *bias % kPageSize == 0, "B2 PIE bias is page-aligned");
	}

	// B3. ET_EXEC target: the bias is exactly 0. AC 3. The fixture is
	// -no-pie but still dynamically linked, so it keeps a PT_DYNAMIC segment
	// and passes ElfReader::load() -- unlike hello_static, which is
	// rejected. The expected result is 0 by computation, not by a branch on
	// e_type: maps start 0x400000 minus first LOAD VirtAddr 0x400000.
	if (!fixtureExists("hello_vuln_nopie")) {
		skip("B3 non-PIE target reports a zero bias", "fixture not built");
	} else {
		const std::optional<uint64_t> bias = biasOf("hello_vuln_nopie");
		check(bias.has_value() && *bias == 0, "B3 non-PIE target reports a zero bias");
	}

}

// --- AC 2: agreement with /proc/<pid>/maps ----------------------------------

void casesMapsAgreement() {
	// B5. The bias equals the image base an independent launch of the same
	// fixture gets, read out of /proc/<pid>/maps while that copy is alive.
	// ASLR is off for this process (see the header note), so the two copies
	// share a base and the comparison is exact rather than approximate.
	if (!fixtureExists("hello_vuln")) {
		skip("B5 PIE bias equals the image base in /proc/<pid>/maps", "fixture not built");
	} else if (!g_aslr_disabled) {
		// Skipped, not failed: with ASLR on, the two launches land at
		// independently randomized bases and the comparison says nothing
		// either way. B6 still checks the translated address against this
		// process's own mappings, so AC 2 keeps a live witness here.
		skip("B5 PIE bias equals the image base in /proc/<pid>/maps",
			"ASLR could not be disabled");
	} else {
		const pid_t pid = launchStopped(fixture("hello_vuln"));
		uint64_t observed = 0;
		const bool read = pid > 0 && imageBase(pid, fixture("hello_vuln"), &observed);
		reap(pid);
		const std::optional<uint64_t> bias = biasOf("hello_vuln");
		check(read && observed != 0 && bias.has_value() && *bias == observed,
			"B5 PIE bias equals the image base in /proc/<pid>/maps");
	}

	// B6. The whole point of the issue: bias + link-time stub address lands
	// inside an executable mapping of the target. B5 proves the number is
	// right; this proves the arithmetic on top of it puts INT3 somewhere the
	// CPU will actually fetch, which is what the breakpoint issue needs.
	if (!fixtureExists("hello_vuln")) {
		skip("B6 translated stub address lands in an executable mapping", "fixture not built");
	} else {
		stackwatch::ElfReader reader(fixture("hello_vuln"));
		const bool loaded = reader.load();
		const std::vector<stackwatch::DangerousCallSite> sites =
			loaded ? reader.findDangerousPltEntries()
				: std::vector<stackwatch::DangerousCallSite>();
		const pid_t pid = launchStopped(fixture("hello_vuln"));
		uint64_t base = 0;
		bool ok = pid > 0 && !sites.empty()
			&& imageBase(pid, fixture("hello_vuln"), &base);
		if (ok) {
			for (const stackwatch::DangerousCallSite& site : sites) {
				if (!mappingContains(pid, base + site.plt_address, "x")) {
					ok = false;
				}
			}
		}
		reap(pid);
		check(ok, "B6 translated stub address lands in an executable mapping");
	}

	// B7. Non-PIE: the untranslated link-time address is already inside an
	// executable mapping, so bias 0 is not merely conventional -- adding
	// anything would move the address out of the image.
	if (!fixtureExists("hello_vuln_nopie")) {
		skip("B7 non-PIE link-time address needs no translation", "fixture not built");
	} else {
		stackwatch::ElfReader reader(fixture("hello_vuln_nopie"));
		const bool loaded = reader.load();
		const std::vector<stackwatch::DangerousCallSite> sites =
			loaded ? reader.findDangerousPltEntries()
				: std::vector<stackwatch::DangerousCallSite>();
		const pid_t pid = launchStopped(fixture("hello_vuln_nopie"));
		bool ok = pid > 0 && !sites.empty();
		if (ok) {
			for (const stackwatch::DangerousCallSite& site : sites) {
				if (!mappingContains(pid, site.plt_address, "x")) {
					ok = false;
				}
			}
		}
		reap(pid);
		check(ok, "B7 non-PIE link-time address needs no translation");
	}
}

// --- Per-process freshness --------------------------------------------------

void casesPerProcess() {
	// B8. With randomization restored, two runs of the same PIE target give
	// two different biases. Guards against the bias being computed once and
	// cached across runs, or being derived from the file instead of the
	// process -- both of which pass every case above, since those run with
	// ASLR disabled.
	if (!fixtureExists("hello_vuln")) {
		skip("B8 each run reads its own bias", "fixture not built");
		return;
	}
	const int previous = personality(0xffffffff);
	personality(static_cast<unsigned long>(previous) & ~ADDR_NO_RANDOMIZE);
	const std::optional<uint64_t> first = biasOf("hello_vuln");
	const std::optional<uint64_t> second = biasOf("hello_vuln");
	personality(static_cast<unsigned long>(previous));
	check(first.has_value() && second.has_value() && *first != 0 && *second != 0
			&& *first != *second,
		"B8 each run reads its own bias");
}

// --- Preconditions ----------------------------------------------------------

void casesPreconditions() {
	// B9. loadBias() before a successful run() throws rather than returning
	// a plausible-looking 0, which would be indistinguishable from a
	// correctly computed non-PIE bias. Mirrors the precondition style of
	// ElfReader::findDangerousPltEntries().
	//
	// API ASSUMPTION: that loadBias() has this precondition at all. If it
	// instead returns std::optional<uint64_t>, this case changes shape.
	if (!fixtureExists("hello_vuln")) {
		skip("B9 loadBias() before run() throws", "fixture not built");
		return;
	}
	stackwatch::Tracer tracer(fixture("hello_vuln"));
	bool threw = false;
	try {
		tracer.loadBias();
	} catch (const std::logic_error&) {
		threw = true;
	}
	check(threw, "B9 loadBias() before run() throws");
}

} // namespace

int main() {
	std::printf("--- tracer_bias_tests ---\n");

	// Deterministic bases for B1-B7; B8 restores randomization itself.
	g_aslr_disabled = personality(ADDR_NO_RANDOMIZE) >= 0;
	if (!g_aslr_disabled) {
		std::printf("[WARN] could not disable ASLR (%s); B5 will skip\n",
			std::strerror(errno));
	}

	casesBiasValue();
	casesMapsAgreement();
	casesPerProcess();
	casesPreconditions();

	std::printf("--- %d case(s): %d failed, %d skipped ---\n",
		g_cases, g_failures, g_skipped);
	return g_failures == 0 ? 0 : 1;
}
