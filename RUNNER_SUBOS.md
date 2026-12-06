# musl libc for Runner SubOS (`rbc64-runner`)

Fork maintained on branch **`runner-subos`** providing the native 64-bit LP64 C standard library (`libc.ldl`) and startup object (`crt1.o`) for Runner SubOS, compiled directly with `clang --target=rbc64-runner` and linked with `rbc-ld` (**zero WebAssembly**).

## What Was Changed

All Runner SubOS integration lives under `arch/runner/` (plus minimal Runner-guarded stdio stream accessors in `include/stdio.h`):

- **64-bit LP64 ABI headers (`arch/runner/bits/`):**
  - `alltypes.h.in`, `stdint.h`, `posix.h`, `stat.h`, `limits.h` (`PAGESIZE = 65536`), `signal.h`, `user.h`, `fenv.h`, `reg.h`, `setjmp.h`.
  - `float.h`: IEEE-754 double (`LDBL_MANT_DIG = 53`), matching `rbc64` without `fp128` soft-float libraries.
  - `syscall.h.in`: LP64 Linux syscall table (using `SYS_statx` for `fstatat`/`stat`).
- **Atomics & Syscall Macros (`arch/runner/`):**
  - `atomic_arch.h`: lock-free 32-bit `a_cas`, 64-bit pointer `a_cas_p`, `a_swap`, `a_fetch_add`, `a_barrier`, `a_crash`.
  - `syscall_arch.h`, `pthread_arch.h`, `reloc.h`.
- **Runner SubOS Syscall & Runtime Bridge (`arch/runner/runner_syscall.c`):**
  - Routes POSIX syscalls (`read`/`write`/`pread`/`readv`/`writev`, `openat`/`close`/`dup`/`lseek`/`truncate`/`ftruncate`/`fchown`, `statx`/`getdents64`/`getcwd`/`chdir`/`mkdirat`/`unlinkat`/`renameat2`, `brk`/`mmap` via `__rbc_memory_size` & `__rbc_memory_grow`, `clock_gettime`/`clock_nanosleep`/`nanosleep`, `getrandom`, `sched_yield`/`sched_getaffinity`, `getrusage`/`prlimit64`, `sigaction`/`sigprocmask`, `getsid`/`gethostname`, `futex`, `pthread_create`/`pthread_join`) directly to `runner.core.ldl`, `runner.io.ldl`, and `runner.crypto.ldl` via `import_module`/`import_name` attributes (`0` raw `@syscall` imports).
  - Implements per-thread `.tdata` allocation, `robust_list.head` initialization (for `PTHREAD_MUTEX_RECURSIVE` / `std::recursive_mutex`), and TSD storage for C++ `thread_local` and POSIX threads.
- **Startup Object (`arch/runner/crt1.c`):**
  - Implements `_start()` (dynamically allocates `argc`/`argv` from `System.argc`/`System.argvCopyMem`, registers thread trampoline, calls `main(argc, argv)`, runs TLS/TSD/`atexit` destructors and `__runner_fini()`), per-module `qsort`/`qsort_r`/`bsearch` (invoking comparators on the caller `.ran`'s function table), `pthread_once`, `pthread_key_*`, `__cxa_thread_atexit`, and weak `operator new`/`delete`.

## Build Steps

Requires the `rbc64-runner` Clang/LLVM build (`build/llvm/bin/clang.exe` and `build/llvm/bin/rbc-ld.exe`) from `https://github.com/JEYFAR/llvm-project` (branch `runner-subos`):

```powershell
# From the RunnerECO workspace root:
python RunnerECO\tools\build_libc.py
```

Outputs:
- `build/bin/libc.ldl` — native 64-bit PIC shared library (801 musl units, 41 clean `runner.*.ldl` imports, 0 `@syscall`, 0 self-imports).
- `build/musl/crt1.o` — startup object automatically linked by `clang --target=rbc64-runner`.
- `build/musl/include/` — generated `bits/alltypes.h`, `bits/syscall.h`, and `version.h`.

### Optional: Sign `libc.ldl` for Runner SubOS Trust Store

```powershell
.\build\bin\runner.exe build\bin\novasigner_signed.ran `
  /cwd/build/musl/libc_unsigned.ldl `
  --sign /cwd/build/bin/JAN_Software_Distribution.pfx --pass 1234 `
  -o /cwd/build/bin/libc.ldl
```
