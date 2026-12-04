# TODO

## M0: ELF parsing — complete

- [x] Parse ELF64 header via ELFIO, validate ELFCLASS64 + EM_X86_64
- [x] Reject statically-linked binaries (no `PT_DYNAMIC`) — see AGENTS.md
- [x] Enumerate `.dynsym` entries (resolved via ELFIO's relocation accessor)
- [x] Resolve PLT stub addresses for `strcpy`, `gets`, `sprintf`, `strcat`, `memcpy` via `.rela.plt`
- [x] Print found call sites for a sample dynamically-linked binary
- [x] Prefer `.plt.sec` over `.plt` on CET binaries — see THEORY.md
- [x] Cross-compile a `hello_vuln` fixture (calls e.g. `strcpy`) to add a positive findDangerousPltEntries() test asserting the resolved PLT address is correct

## M1: ptrace harness — in progress

### #4: launch the target and drive the wait loop

- [x] `TargetStatus` return type for `Tracer::run()` (Exited / Signaled)
- [x] Test cases first: A1-A7 launch failure, B8-B12 normal termination,
      C13-C16 death by signal, D17-D18 loop reuse and inherited stdio
- [x] D19 `PTRACE_O_EXITKILL` check as its own ctest entry
      (`tools/test/check-exitkill.sh`)
- [x] `fork()` + `PTRACE_TRACEME` + `execv()` child half
- [x] Parent wait loop: classify and re-inject signals, set
      `PTRACE_O_EXITKILL` at the post-exec stop

Green in the x86-64 VM on 2026-11-30: 18/18 cases in `tracer_tests` with 0
skipped, plus `tracer_exitkill` (D19), plus `elf_reader_tests` unchanged.

### #4: explicitly out of scope

- **`argv` / stdin passthrough.** v1 launches argument-less targets only:
  `execv` gets `{ target_path, nullptr }`. Targets needing input are not
  supported, and the tracer plumbs no pipes — the target inherits
  stackwatch's own stdio across `fork`/`exec`, which is why its output
  lands on our terminal without any draining on our part. A future version
  that pipes stdio has to drain it or deadlock on a full pipe buffer; D18
  guards that.
- **Targets that fork.** A multi-process target needs
  `PTRACE_O_TRACEFORK` and a pid-to-state map rather than one tracee, so
  the wait loop would stop being a loop over a single child. Same spirit as
  the multi-threaded exclusion in `AGENTS.md`.
- **Targets that stop themselves** (`raise(SIGSTOP)`). Under ptrace this
  becomes a *group-stop*, which has its own `waitpid` semantics distinct
  from a signal-delivery stop, and distinguishing the two needs
  `PTRACE_GETSIGINFO`. Not worth it for v1.

Both exclusions mean a hang rather than a wrong answer if one is fed in,
which the test harness's per-case timeout turns into a failure. Revisit if
a real CVE target from M5 needs either.

### Deferred from #4

- **Structured launch-failure reason.** `run()` throws on launch failure
  and the `errno` reaches a human via `strerror` in the message, but
  nothing can branch on it programmatically. Revisit if #8 wants a
  different stackwatch exit code per failure reason.
- **stackwatch's own exit code vs. the target's.** Mirroring the target's
  destroys the signal — "target exited 1" becomes indistinguishable from
  "overflow detected". Likely 0 = ran clean, 1 = overflow found, 2 =
  launch error, with the target's status in the output text. An M3/#8
  reporting decision; `TargetStatus` keeps both options open.

### #5: translate link-time PLT addresses to runtime via the PIE load bias

- [x] `ElfReader` reports the link-time facts: `e_type`, the first `PT_LOAD`
      vaddr, and `e_entry` -- additions only, no signature changes, so the
      reader still reports link-time addresses and the arithmetic stays in
      `Tracer`
- [x] Test cases first: B1-B3 the bias itself, B5-B7 agreement with
      `/proc/<pid>/maps`, B8 per-run freshness, B9 the precondition
- [x] `Tracer::loadBias()`, measured at the post-exec stop as
      `AT_ENTRY - ElfReader::entryPoint()`
- [x] `tracer_bias_tests` registered as its own ctest entry

Green in the x86-64 VM on 2026-12-04: 4/4 ctest entries, with
`tracer_bias_tests` at 8/8 and 0 skipped.

#### #5 decisions

- **`auxv`/`AT_ENTRY`, not the offset-0 line of `/proc/<pid>/maps`.** Both
  formulas are correct, and the landmark is free to choose: the image is a
  rigid block, so the gap measured at any known address holds at every
  other. `maps` needs the target's own line identified by path, against
  `ld.so`'s and libc's -- which costs `canonical()`, breaks on a `(deleted)`
  suffix, and on a mismatch yields a plausible bias measured from the wrong
  image. `auxv` names the main executable by definition. It also keeps the
  `maps` parse in `tracer_bias_test.cpp` as an independent oracle for AC 2
  rather than a second copy of the implementation.
- **`AT_ENTRY` (9), emphatically not `AT_BASE` (7).** `AT_BASE` is where the
  dynamic loader was mapped, so it yields a confident bias pointing into
  `ld.so`'s neighbourhood -- breakpoints that poke successfully and never
  fire.
- **Asymmetric failure handling.** An unreadable `auxv` aborts the run: our
  own stopped child, same uid, so it is a broken premise, and a silently
  absent bias becomes a clean bill of health for a vulnerable binary. An
  ELF parse failure only leaves the bias unavailable and lets the run
  continue -- policing what counts as a supported target belongs to the ELF
  layer and `main.cpp`, not to an observer.
- **Linking `tracer.cpp` now pulls in the ELF layer.** `Tracer` parses the
  target itself because its contract is a path; `tracer_tests` and
  `tracer_exitkill_helper` gained `elf_reader.cpp` and the ELFIO include as
  a result.

### Deferred from #5

- **`personality(ADDR_NO_RANDOMIZE)` in the child.** Would go beside
  `PTRACE_TRACEME` in the child half, and makes a PIE target land at a
  fixed `0x555555554000` every run, so a logged address stays meaningful
  across runs and M5's CVE traces become comparable. Deliberately left out
  of #5: it does *not* make the bias zero, so it changes nothing about the
  translation, and it is a deliberate weakening of a mitigation in a
  process we launch -- an awkward posture for a tool whose output would
  then only reproduce with ASLR off. `tracer_bias_test.cpp` sets the flag
  on *itself* for determinism, which is a test harness concern and
  unaffected either way. Revisit if #7's argument reporting or M5 wants
  reproducible logs.

See `AGENTS.md` for the full milestone list (M0-M6) and `THEORY.md` for
background on the PLT/GOT layout.
