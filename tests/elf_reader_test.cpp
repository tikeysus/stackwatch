#include "elf/elf_reader.h"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <string>

#include <elfio/elfio.hpp>

namespace {

int g_failures = 0;

void check(bool condition, const std::string& case_name) {
	if (condition) {
		std::printf("[PASS] %s\n", case_name.c_str());
	} else {
		std::printf("[FAIL] %s\n", case_name.c_str());
		++g_failures;
	}
}

std::string fixture(const std::string& name) {
	return std::string(FIXTURES_DIR) + "/" + name;
}

bool loadOf(const std::string& fixture_name) {
	stackwatch::ElfReader reader(fixture(fixture_name));
	return reader.load();
}

int g_skipped = 0;

void skip(const std::string& case_name, const std::string& reason) {
	std::printf("[SKIP] %s (%s)\n", case_name.c_str(), reason.c_str());
	++g_skipped;
}

bool fixtureExists(const std::string& name) {
	std::error_code ec;
	return std::filesystem::is_regular_file(fixture(name), ec);
}

// Expected {symbol, PLT stub address} pairs, generated from objdump by
// tools/fixtures/build-vuln-fixtures.sh. objdump derives stub addresses
// independently of ElfReader, so comparing against it is a real cross-check
// rather than asserting our own arithmetic against itself.
std::map<std::string, uint64_t> readOracle(const std::string& name) {
	std::map<std::string, uint64_t> expected;
	std::ifstream in(fixture(name));
	std::string symbol;
	std::string address;
	while (in >> symbol >> address) {
		expected[symbol] = std::stoull(address, nullptr, 16);
	}
	return expected;
}

std::map<std::string, uint64_t> resolvedSites(const std::string& fixture_name) {
	std::map<std::string, uint64_t> sites;
	stackwatch::ElfReader reader(fixture(fixture_name));
	if (!reader.load()) {
		return sites;
	}
	for (const stackwatch::DangerousCallSite& site : reader.findDangerousPltEntries()) {
		sites[site.function_name] = site.plt_address;
	}
	return sites;
}

// Entry size for the rung-1 layout invariants below. Deliberately a second,
// independent copy of elf_reader.cpp's kPltEntrySize: a test that imported the
// constant under test would still pass if that constant were wrong.
constexpr uint64_t kPltEntryBytes = 16;

// The hello_vuln family needs an x86-64 Linux toolchain to produce, so every
// case using it is skipped rather than failed when the binary or its oracle
// is missing.
bool vulnFixtureReady(const std::string& binary) {
	return fixtureExists(binary) && fixtureExists(binary + ".plt.expected");
}

// --- Rung-2/3 helpers: cross-check a resolved stub against the binary's own
// bytes, independently of objdump and of ElfReader's arithmetic.

const ELFIO::section* sectionNamed(const ELFIO::elfio& elf, const char* name) {
	return elf.sections[name];
}

// Number of 16-byte entries in a section, or 0 if it is absent.
uint64_t entryCount(const ELFIO::elfio& elf, const char* name) {
	const ELFIO::section* sec = sectionNamed(elf, name);
	return sec == nullptr ? 0 : sec->get_size() / kPltEntryBytes;
}

uint64_t jumpSlotCount(const ELFIO::elfio& elf) {
	const ELFIO::section* relplt = elf.sections[".rela.plt"];
	if (relplt == nullptr) {
		return 0;
	}
	ELFIO::relocation_section_accessor rela(elf, const_cast<ELFIO::section*>(relplt));
	uint64_t count = 0;
	for (ELFIO::Elf_Xword i = 0; i < rela.get_entries_num(); ++i) {
		ELFIO::Elf64_Addr offset = 0;
		ELFIO::Elf64_Addr value = 0;
		std::string name;
		unsigned type = 0;
		ELFIO::Elf_Sxword addend = 0;
		ELFIO::Elf_Sxword calc = 0;
		if (rela.get_entry(i, offset, value, name, type, addend, calc)
			&& type == ELFIO::R_X86_64_JUMP_SLOT) {
			++count;
		}
	}
	return count;
}

// symbol -> r_offset: the GOT slot each JUMP_SLOT relocation patches.
std::map<std::string, uint64_t> jumpSlotTargets(const ELFIO::elfio& elf) {
	std::map<std::string, uint64_t> slots;
	const ELFIO::section* relplt = elf.sections[".rela.plt"];
	if (relplt == nullptr) {
		return slots;
	}
	ELFIO::relocation_section_accessor rela(elf, const_cast<ELFIO::section*>(relplt));
	for (ELFIO::Elf_Xword i = 0; i < rela.get_entries_num(); ++i) {
		ELFIO::Elf64_Addr offset = 0;
		ELFIO::Elf64_Addr value = 0;
		std::string name;
		unsigned type = 0;
		ELFIO::Elf_Sxword addend = 0;
		ELFIO::Elf_Sxword calc = 0;
		if (rela.get_entry(i, offset, value, name, type, addend, calc)
			&& type == ELFIO::R_X86_64_JUMP_SLOT) {
			slots[name] = offset;
		}
	}
	return slots;
}

// Decodes the GOT slot a PLT stub jumps through, by reading the stub's own
// instruction bytes: an optional 4-byte endbr64, then ff 25 <disp32>, which
// is a rip-relative indirect jmp whose target is (end of insn) + disp32.
// Returns 0 if the stub does not have that shape.
uint64_t stubGotTarget(const ELFIO::elfio& elf, uint64_t stub) {
	for (unsigned int i = 0; i < elf.sections.size(); ++i) {
		const ELFIO::section* sec = elf.sections[i];
		const uint64_t low = sec->get_address();
		if (low == 0 || stub < low || stub >= low + sec->get_size()) {
			continue;
		}
		const char* data = sec->get_data();
		if (data == nullptr) {
			return 0;
		}
		const unsigned char* bytes =
			reinterpret_cast<const unsigned char*>(data) + (stub - low);
		uint64_t off = 0;
		if (bytes[0] == 0xf3 && bytes[1] == 0x0f && bytes[2] == 0x1e && bytes[3] == 0xfa) {
			off = 4; // endbr64, present on CET stubs only
		}
		if (bytes[off] != 0xff || bytes[off + 1] != 0x25) {
			return 0;
		}
		int32_t disp = 0;
		std::memcpy(&disp, bytes + off + 2, sizeof(disp));
		// rip points at the next instruction: 2 opcode bytes + 4 disp bytes.
		return stub + off + 6 + static_cast<uint64_t>(static_cast<int64_t>(disp));
	}
	return 0;
}

} // namespace

int main() {
	// 1. Valid ELF64 x86-64 dynamic executable.
	check(loadOf("hello_dyn") == true, "dynamic executable loads");

	// 2. Valid ELF64 x86-64 shared object.
	check(loadOf("libhello.so") == true, "shared object loads");

	// 3. Valid ELF32 is rejected.
	check(loadOf("hello_32") == false, "ELF32 binary rejected");

	// 4. Valid ELF64 but EM_AARCH64 is rejected.
	check(loadOf("hello_aarch64") == false, "AArch64 binary rejected");

	// 5. Valid ELF64 but EM_386 is rejected.
	check(loadOf("hello_em386") == false, "EM_386 binary rejected");

	// 6. Nonexistent path.
	check(loadOf("does_not_exist") == false, "nonexistent path rejected");

	// 7. Empty file.
	check(loadOf("hello_empty") == false, "empty file rejected");

	// 8. Non-ELF file.
	check(loadOf("hello_nonelf_text.txt") == false, "non-ELF text file rejected");

	// 9. Truncated ELF header.
	check(loadOf("hello_truncated") == false, "truncated ELF header rejected");

	// 10. Directory path. Created here rather than checked into git, since
	// git doesn't track empty directories.
	std::filesystem::create_directories(fixture("hello_directory"));
	check(loadOf("hello_directory") == false, "directory path rejected");

	// 11. Statically-linked ELF64 x86-64 is rejected (no PT_DYNAMIC segment).
	// See AGENTS.md: "Decision: reject statically-linked binaries".
	check(loadOf("hello_static") == false, "static binary rejected");

	// 12. load() is idempotent across repeated calls.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		bool first = reader.load();
		bool second = reader.load();
		check(first == true && second == true, "load() twice on valid file both succeed");
	}

	// 13. findDangerousPltEntries() before a successful load() throws loudly.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		bool threw = false;
		try {
			reader.findDangerousPltEntries();
		} catch (const std::logic_error&) {
			threw = true;
		}
		check(threw, "findDangerousPltEntries() before load() throws");
	}

	// 14. Dynamic binary with no dangerous calls resolves to an empty list.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		reader.load();
		check(reader.findDangerousPltEntries().empty(),
			"findDangerousPltEntries() on hello_dyn returns no entries");
	}

	// 15. Shared object with no dangerous calls resolves to an empty list.
	{
		stackwatch::ElfReader reader(fixture("libhello.so"));
		reader.load();
		check(reader.findDangerousPltEntries().empty(),
			"findDangerousPltEntries() on libhello.so returns no entries");
	}

	// 16. findDangerousPltEntries() throws on a rejected static binary
	// (load() returned false, so loaded_ stays false).
	{
		stackwatch::ElfReader reader(fixture("hello_static"));
		reader.load();
		bool threw = false;
		try {
			reader.findDangerousPltEntries();
		} catch (const std::logic_error&) {
			threw = true;
		}
		check(threw, "findDangerousPltEntries() throws after rejected static binary");
	}

	// 17. findDangerousPltEntries() is stable across repeated calls.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		reader.load();
		auto first = reader.findDangerousPltEntries();
		auto second = reader.findDangerousPltEntries();
		check(first.size() == second.size(),
			"findDangerousPltEntries() returns consistent results across calls");
	}

	// --- .plt.sec / positive-resolution cases, against the hello_vuln family
	// built by tools/fixtures/build-vuln-fixtures.sh. See THEORY.md for why
	// CET binaries need a different stub index.

	// 18. CET binary: every dangerous import resolves to the address objdump
	// reports for its .plt.sec stub. This is the case the current
	// PLT0 + 16*i arithmetic is expected to get wrong.
	if (!vulnFixtureReady("hello_vuln")) {
		skip("CET fixture matches objdump .plt.sec addresses", "fixture not built");
	} else {
		const std::map<std::string, uint64_t> expected = readOracle("hello_vuln.plt.expected");
		check(!expected.empty() && resolvedSites("hello_vuln") == expected,
			"CET fixture matches objdump .plt.sec addresses");
	}

	// 19. Non-CET binary: the classic single-.plt layout still resolves, so
	// adding .plt.sec support doesn't regress the PLT0 + 16*i path.
	if (!vulnFixtureReady("hello_vuln_nocet")) {
		skip("non-CET fixture matches objdump .plt addresses", "fixture not built");
	} else {
		const std::map<std::string, uint64_t> expected =
			readOracle("hello_vuln_nocet.plt.expected");
		check(!expected.empty() && resolvedSites("hello_vuln_nocet") == expected,
			"non-CET fixture matches objdump .plt addresses");
	}

	// 20. Several dangerous imports in one binary each land on their own
	// stub -- no two symbols sharing a computed address.
	if (!vulnFixtureReady("hello_vuln")) {
		skip("multiple dangerous imports resolve to distinct stubs", "fixture not built");
	} else {
		const std::map<std::string, uint64_t> sites = resolvedSites("hello_vuln");
		std::set<uint64_t> addresses;
		for (const auto& entry : sites) {
			addresses.insert(entry.second);
		}
		check(sites.size() >= 3 && addresses.size() == sites.size(),
			"multiple dangerous imports resolve to distinct stubs");
	}

	// 21. Harmless imports interleaved with dangerous ones are filtered out.
	// The fixture calls puts/printf between its strcpy/sprintf/strcat/memcpy;
	// an implementation that indexed stubs by match count instead of by
	// .rela.plt index would still pass here but fail case 18's addresses.
	if (!vulnFixtureReady("hello_vuln")) {
		skip("harmless imports excluded from results", "fixture not built");
	} else {
		const std::map<std::string, uint64_t> sites = resolvedSites("hello_vuln");
		check(sites.count("puts") == 0 && sites.count("printf") == 0,
			"harmless imports excluded from results");
	}

	// 22. Bounds invariant: each resolved address lies within the section it
	// was computed from. Catches an off-by-one stub even without an oracle.
	if (!fixtureExists("hello_vuln")) {
		skip("resolved addresses fall inside their PLT section", "fixture not built");
	} else {
		ELFIO::elfio elf;
		bool in_bounds = elf.load(fixture("hello_vuln"));
		if (in_bounds) {
			const ELFIO::section* plt = elf.sections[".plt.sec"];
			if (plt == nullptr) {
				plt = elf.sections[".plt"];
			}
			in_bounds = plt != nullptr;
			if (in_bounds) {
				const uint64_t low = plt->get_address();
				const uint64_t high = low + plt->get_size();
				for (const auto& entry : resolvedSites("hello_vuln")) {
					if (entry.second < low || entry.second >= high) {
						in_bounds = false;
					}
				}
			}
		}
		check(in_bounds, "resolved addresses fall inside their PLT section");
	}

	// 23. .plt present but .rela.plt stripped: an empty list, not a crash.
	if (!fixtureExists("hello_vuln_norelaplt")) {
		skip("binary with no .rela.plt resolves to empty", "fixture not built");
	} else {
		stackwatch::ElfReader reader(fixture("hello_vuln_norelaplt"));
		const bool loaded = reader.load();
		check(loaded && reader.findDangerousPltEntries().empty(),
			"binary with no .rela.plt resolves to empty");
	}

	// 24. PLT0 is skipped. On the single-.plt layout the first 16 bytes of
	// .plt are the resolver header, not a stub, so no resolved address may
	// fall inside them. Case 22 cannot catch this: an implementation that
	// forgot the skip lands one entry low but still inside the section.
	if (!vulnFixtureReady("hello_vuln_nocet")) {
		skip("non-CET addresses skip the PLT0 header", "fixture not built");
	} else {
		ELFIO::elfio elf;
		bool skips_header = elf.load(fixture("hello_vuln_nocet"));
		const ELFIO::section* plt = skips_header ? elf.sections[".plt"] : nullptr;
		skips_header = plt != nullptr;
		if (skips_header) {
			const uint64_t first_stub = plt->get_address() + kPltEntryBytes;
			const std::map<std::string, uint64_t> sites = resolvedSites("hello_vuln_nocet");
			skips_header = !sites.empty();
			for (const auto& entry : sites) {
				if (entry.second < first_stub) {
					skips_header = false;
				}
			}
		}
		check(skips_header, "non-CET addresses skip the PLT0 header");
	}

	// 25. Entry stride. Every resolved address sits on a 16-byte boundary
	// measured from the first stub, so .rela.plt index i maps onto exactly
	// one entry. A wrong entry size passes case 24 but fails here.
	if (!vulnFixtureReady("hello_vuln_nocet")) {
		skip("non-CET addresses land on entry boundaries", "fixture not built");
	} else {
		ELFIO::elfio elf;
		bool aligned = elf.load(fixture("hello_vuln_nocet"));
		const ELFIO::section* plt = aligned ? elf.sections[".plt"] : nullptr;
		aligned = plt != nullptr;
		if (aligned) {
			const uint64_t first_stub = plt->get_address() + kPltEntryBytes;
			const std::map<std::string, uint64_t> sites = resolvedSites("hello_vuln_nocet");
			aligned = !sites.empty();
			for (const auto& entry : sites) {
				if ((entry.second - first_stub) % kPltEntryBytes != 0) {
					aligned = false;
				}
			}
		}
		check(aligned, "non-CET addresses land on entry boundaries");
	}

	// 26. .plt.sec carries no resolver header. One entry per JUMP_SLOT in
	// .plt.sec, and exactly one extra in .plt -- PLT0. This is the fixture-
	// shape assumption firstPltStubAddress() is built on, so it is asserted
	// rather than assumed: a toolchain change that reintroduced a header
	// would otherwise shift every CET address by one entry undetected.
	if (!fixtureExists("hello_vuln")) {
		skip(".plt.sec has no header entry", "fixture not built");
	} else {
		ELFIO::elfio elf;
		bool shaped = elf.load(fixture("hello_vuln"));
		if (shaped) {
			const uint64_t slots = jumpSlotCount(elf);
			shaped = slots > 0
				&& entryCount(elf, ".plt.sec") == slots
				&& entryCount(elf, ".plt") == slots + 1;
		}
		check(shaped, ".plt.sec has no header entry");
	}

	// 27. Section selection. On a binary carrying both arrays, every resolved
	// address lies in .plt.sec and none in .plt -- .plt.sec is what call
	// sites target, so a breakpoint in .plt would fire on the first call per
	// function and never again.
	if (!vulnFixtureReady("hello_vuln")) {
		skip("CET addresses come from .plt.sec, not .plt", "fixture not built");
	} else {
		ELFIO::elfio elf;
		bool from_sec = elf.load(fixture("hello_vuln"));
		const ELFIO::section* plt_sec = from_sec ? sectionNamed(elf, ".plt.sec") : nullptr;
		const ELFIO::section* plt = from_sec ? sectionNamed(elf, ".plt") : nullptr;
		from_sec = plt_sec != nullptr && plt != nullptr;
		if (from_sec) {
			const std::map<std::string, uint64_t> sites = resolvedSites("hello_vuln");
			from_sec = !sites.empty();
			for (const auto& entry : sites) {
				const bool in_sec = entry.second >= plt_sec->get_address()
					&& entry.second < plt_sec->get_address() + plt_sec->get_size();
				const bool in_plt = entry.second >= plt->get_address()
					&& entry.second < plt->get_address() + plt->get_size();
				if (!in_sec || in_plt) {
					from_sec = false;
				}
			}
		}
		check(from_sec, "CET addresses come from .plt.sec, not .plt");
	}

	// 28. Index correspondence, checked against the stub's own bytes. Each
	// resolved stub is decoded and its rip-relative jmp target compared with
	// the r_offset of the JUMP_SLOT relocation for that same symbol. This is
	// the invariant behind base + i*entry_size: stub i must jump through the
	// GOT slot that relocation i patches. An off-by-one in the index passes
	// the bounds and alignment cases but lands on another function's slot.
	for (const char* binary : {"hello_vuln", "hello_vuln_nocet", "hello_vuln_nopie"}) {
		const std::string name = std::string(binary) + ": stub jumps through its own GOT slot";
		if (!vulnFixtureReady(binary)) {
			skip(name, "fixture not built");
			continue;
		}
		ELFIO::elfio elf;
		bool matched = elf.load(fixture(binary));
		if (matched) {
			const std::map<std::string, uint64_t> slots = jumpSlotTargets(elf);
			const std::map<std::string, uint64_t> sites = resolvedSites(binary);
			matched = !sites.empty();
			for (const auto& entry : sites) {
				const auto slot = slots.find(entry.first);
				if (slot == slots.end()
					|| stubGotTarget(elf, entry.second) != slot->second) {
					matched = false;
				}
			}
		}
		check(matched, name);
	}

	// 29. ET_EXEC binary resolves to the link-time addresses objdump reports,
	// unbiased. Issue #5 AC 4: translation to runtime addresses belongs to
	// Tracer, so ElfReader must keep reporting the raw file values here --
	// 0x401030 and friends, not 0x1030 and not anything bias-adjusted.
	if (!vulnFixtureReady("hello_vuln_nopie")) {
		skip("non-PIE fixture matches objdump .plt addresses", "fixture not built");
	} else {
		const std::map<std::string, uint64_t> expected =
			readOracle("hello_vuln_nopie.plt.expected");
		check(!expected.empty() && resolvedSites("hello_vuln_nopie") == expected,
			"non-PIE fixture matches objdump .plt addresses");
	}

	// 30. The two ELF facts Tracer's bias formula needs. Asserted here
	// rather than in tracer_bias_tests because neither one involves ptrace:
	// with this case green, a wrong bias there is isolated to the /proc
	// side. 0x400000 is the linker's default text base for non-PIE
	// x86-64, read from readelf -lW, not a convention assumed here.
	if (!fixtureExists("hello_vuln") || !fixtureExists("hello_vuln_nopie")) {
		skip("ELF reports e_type and first LOAD vaddr", "fixture not built");
	} else {
		stackwatch::ElfReader pie(fixture("hello_vuln"));
		stackwatch::ElfReader nopie(fixture("hello_vuln_nopie"));
		const bool loaded = pie.load() && nopie.load();
		check(loaded
				&& pie.isPositionIndependent()
				&& pie.firstLoadVaddr() == 0
				&& !nopie.isPositionIndependent()
				&& nopie.firstLoadVaddr() == 0x400000,
			"ELF reports e_type and first LOAD vaddr");
	}

	// 31. Neither accessor may answer before a successful load(). Returning
	// a default would be worse than throwing: "not position independent,
	// first LOAD at 0" is indistinguishable from a real answer for an
	// ET_EXEC binary, so a caller that skipped load() would silently get a
	// bias of 0 and plant breakpoints at link-time addresses.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		bool threw = false;
		try {
			reader.isPositionIndependent();
		} catch (const std::logic_error&) {
			threw = true;
		}
		check(threw, "isPositionIndependent() before load() throws");
	}

	// 32. Same precondition on the other accessor.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		bool threw = false;
		try {
			reader.firstLoadVaddr();
		} catch (const std::logic_error&) {
			threw = true;
		}
		check(threw, "firstLoadVaddr() before load() throws");
	}

	// 33. The link-time half of the AT_ENTRY bias formula: bias =
	// AT_ENTRY - entryPoint(). Exact values rather than "nonzero", because
	// the whole point is that ElfReader reports the raw file value --
	// 0x401090 for the non-PIE build, not 0x1090 and nothing bias-adjusted.
	// Read from readelf -hW.
	if (!fixtureExists("hello_vuln") || !fixtureExists("hello_vuln_nopie")) {
		skip("ELF reports the link-time entry point", "fixture not built");
	} else {
		stackwatch::ElfReader pie(fixture("hello_vuln"));
		stackwatch::ElfReader nopie(fixture("hello_vuln_nopie"));
		const bool loaded = pie.load() && nopie.load();
		check(loaded
				&& pie.entryPoint() == 0x1100
				&& nopie.entryPoint() == 0x401090,
			"ELF reports the link-time entry point");
	}

	// 34. Same precondition as 31 and 32, load-bearing for the same reason:
	// a silent 0 from an unloaded reader would make Tracer compute
	// bias = AT_ENTRY - 0, i.e. the runtime entry address itself, and plant
	// breakpoints a whole image away.
	{
		stackwatch::ElfReader reader(fixture("hello_dyn"));
		bool threw = false;
		try {
			reader.entryPoint();
		} catch (const std::logic_error&) {
			threw = true;
		}
		check(threw, "entryPoint() before load() throws");
	}

	// 35. A shared object has no entry point, and 0 is its honest answer --
	// not a sentinel for "unloaded", which 34 covers. Pins that the two stay
	// distinguishable: Tracer must not read entryPoint() == 0 as an error,
	// and does not have to, because exec'ing an interpreter-less .so fails at
	// launch long before the bias is computed.
	if (!fixtureExists("libhello.so")) {
		skip("a shared object reports entry point 0", "fixture not built");
	} else {
		stackwatch::ElfReader lib(fixture("libhello.so"));
		check(lib.load() && lib.entryPoint() == 0,
			"a shared object reports entry point 0");
	}

	if (g_skipped > 0) {
		std::printf(
			"\n%d case(s) skipped: run tools/fixtures/build-vuln-fixtures.sh\n"
			"on an x86-64 Linux host to build the hello_vuln fixtures.\n",
			g_skipped);
	}

	if (g_failures == 0) {
		std::printf("\nAll executed test cases passed.\n");
		return 0;
	}
	std::printf("\n%d test case(s) failed.\n", g_failures);
	return 1;
}
