#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace stackwatch {

struct DangerousCallSite {
	std::string function_name;
	uint64_t plt_address;
};

// M0: parses the target's ELF64 header, section headers, and .dynsym via
// ELFIO to resolve PLT stub addresses for a fixed set of dangerous libc
// functions (strcpy, gets, sprintf, strcat, memcpy).
class ElfReader {
public:
	explicit ElfReader(std::string path);

	// Loads and parses the ELF file. Returns false on parse failure.
	bool load();

	// Returns PLT call sites for any dangerous function present in the
	// binary's dynamic symbol table. Precondition: load() must have
	// returned true. Throws std::logic_error otherwise.
	std::vector<DangerousCallSite> findDangerousPltEntries() const;

	// M1: the link-time facts Tracer needs to turn the addresses above into
	// runtime ones. All are captured during load() rather than read on
	// demand, because load()'s ELFIO::elfio is a local and the file is not
	// kept open past it.
	//
	// Precondition on all: load() must have returned true. Throws
	// std::logic_error otherwise -- an unloaded reader cannot report
	// "false, 0", because that is exactly what a valid ET_EXEC binary
	// looks like.

	// True for ET_DYN, false for ET_EXEC. ET_DYN images are relocated by
	// the kernel to an arbitrary base, so they are the only ones that need
	// a bias applied.
	bool isPositionIndependent() const;

	// Virtual address of the first PT_LOAD segment: the link-time address
	// the runtime image base corresponds to. 0 for a typical PIE build,
	// 0x400000 for a typical non-PIE x86-64 one.
	//
	// Not what Tracer measures the bias at. It would work --
	// bias = runtime_base - firstLoadVaddr(), with runtime_base read from
	// the offset-0 line of /proc/<pid>/maps -- but identifying that line
	// means string-matching the target's path against the loader's and
	// libc's, and picking wrong yields a plausible, wrong bias. entryPoint()
	// below is the landmark Tracer uses instead, because auxv names the main
	// executable by definition. Kept because it is the honest answer to
	// "where does this image expect to live", and it is what makes the
	// ET_EXEC case legible.
	uint64_t firstLoadVaddr() const;

	// Link-time virtual address of the entry point (e_entry): the address
	// the kernel sets RIP to at execve. The landmark Tracer's bias formula
	// measures at: bias = AT_ENTRY - entryPoint(), taken at the post-exec
	// stop, where RIP is sitting on it and no target instruction has run --
	// the entry point is only a landmark there, never written to.
	//
	// 0 for a shared object, which has no entry point. That is real data,
	// not an "unset" marker; the precondition above is what distinguishes
	// the two.
	uint64_t entryPoint() const;

private:
	std::string path_;
	bool loaded_ = false;
	std::vector<DangerousCallSite> dangerous_sites_;
	bool position_independent_ = false;
	uint64_t first_load_vaddr_ = 0;
	uint64_t entry_point_ = 0;
};

} // namespace stackwatch
