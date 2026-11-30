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

See `AGENTS.md` for the full milestone list (M0-M6) and `THEORY.md` for
background on the PLT/GOT layout.
