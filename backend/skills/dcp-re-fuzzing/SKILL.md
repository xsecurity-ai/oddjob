---
name: "Coverage-Guided Fuzzing Playbook"
description: "Coverage-guided fuzzing methodology for compiled binaries and libraries: target scoping, fuzzer selection (AFL++/libFuzzer/Honggfuzz), harness skeleton, ASan+UBSan flags, corpus curation, crash triage and minimization (afl-tmin/minimize_corpus), exploitability rubric. Outputs corpora and crashes to ./. Triggers on: 'fuzz', 'fuzzing', 'AFL', 'libFuzzer', 'harness', 'crash triage', 'coverage-guided', 'afl-tmin', 'sanitizer', 'corpus'."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Coverage-Guided Fuzzing Playbook

Find memory-corruption and logic bugs by systematically mutating inputs
while tracking code coverage. Works on parsers, network protocol
handlers, file format readers, crypto implementations.

## 1. Target Scoping

Before writing a harness, answer:
- What is the attack surface? (file parser / network socket / library API)
- What input format does the target consume? (binary struct / text / TLV)
- Is source available? (instrumented build) or binary-only? (QEMU/Frida mode)

```bash
# Quick API surface for a library
nm -D ./target.so | grep ' T ' | awk '{print $3}' | sort > ./exports.txt
# or via radare2
r2 -q -e bin.demangle=true -c "aaa; afl~pub" ./target.so 2>/dev/null | head -40
```

## 2. Fuzzer Selection

| Scenario | Fuzzer | Rationale |
|----------|--------|-----------|
| Source available, C/C++ | AFL++ | Best coverage feedback, mutator ecosystem |
| Source available, any lang | libFuzzer | In-process, lower overhead, LLVM native |
| Binary-only | AFL++ QEMU mode | `AFL_USE_QEMU=1` |
| Binary-only (faster) | AFL++ Frida mode | Lighter than QEMU on some targets |
| Multi-CPU farm | AFL++ + honggfuzz | honggfuzz for socket fuzzing |
| Go / Rust | native `go-fuzz` / `cargo fuzz` | Language-native instrumentation |
| Network protocol daemon | AFL++ persistent + preeny | Desock the accept() loop |

## 3. Instrumented Build (source-available)

```bash
# AFL++
CC=afl-clang-fast CXX=afl-clang-fast++ \
  cmake -DCMAKE_BUILD_TYPE=Debug \
        -DCMAKE_C_FLAGS="-fsanitize=address,undefined -g -O1" \
        -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -g -O1" \
        -S ./src -B ./build-afl
cmake --build ./build-afl -j$(nproc)

# libFuzzer (alternative)
CC=clang CXX=clang++ \
  cmake -DCMAKE_BUILD_TYPE=Debug \
        -DCMAKE_C_FLAGS="-fsanitize=fuzzer,address,undefined -g" \
        -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer,address,undefined -g" \
        -S ./src -B ./build-lf
cmake --build ./build-lf -j$(nproc)
```

Minimum sanitizer flags: `-fsanitize=address,undefined`. Add
`-fsanitize=memory` (MSan) on a separate build for uninit reads.
Do NOT combine MSan with ASan — they conflict.

## 4. Harness Skeleton

### AFL++ persistent-mode harness (C)
```c
/* harness.c — compile with afl-clang-fast */
#include <stdint.h>
#include <string.h>

/* Include target headers */
#include "target_api.h"

/* AFL++ persistent mode — loops inside the same process (~20x faster) */
__AFL_FUZZ_INIT();

int main(void) {
    __AFL_INIT();
    const uint8_t *buf = __AFL_FUZZ_TESTCASE_BUF;
    while (__AFL_LOOP(10000)) {
        size_t len = __AFL_FUZZ_TESTCASE_LEN;
        /* Call the target function directly */
        target_parse(buf, len);   /* replace with actual API */
    }
    return 0;
}
```

### libFuzzer target (C)
```c
/* fuzz_target.cc */
#include <stdint.h>
#include <stddef.h>
#include "target_api.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Wrap any setup in thread_local or static init if needed */
    target_parse(data, size);
    return 0;  /* non-zero aborts fuzzer */
}
```

Key harness rules:
- Allocate nothing that leaks between iterations (use arena or reset)
- Do not call `exit()` or `abort()` inside the harness — let ASan terminate
- Minimize initialization overhead outside the fuzz loop
- If target needs a null-terminated string: `strndup((char*)data, size)`

## 5. Seed Corpus Curation

```bash
# Create corpus dir
mkdir -p ./corpus/initial

# If target is a file parser, seed with real samples
find /usr/share -name "*.png" 2>/dev/null | head -10 | \
  xargs -I{} cp {} ./corpus/initial/

# For binary protocols, create minimal valid inputs by hand
# For text protocols, minimal valid requests:
printf 'GET / HTTP/1.0\r\n\r\n' > ./corpus/initial/http_get.bin

# AFL++ minimize corpus to remove redundant seeds
afl-cmin -i ./corpus/initial \
         -o ./corpus/minimized \
         -- ./build-afl/harness @@
```

Good seed = valid, minimal, diverse. 5–50 seeds beats 5000 random bytes.

## 6. Run AFL++

```bash
mkdir -p ././evidence/afl

# Single-core
AFL_SKIP_CPUFREQ=1 \
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
afl-fuzz \
  -i ./corpus/minimized \
  -o ././evidence/afl \
  -t 1000 \           # timeout per testcase (ms)
  -- ./build-afl/harness @@

# Multi-core (1 main + N-1 secondary)
# Main:
afl-fuzz -M main-fuzzer -i ./corpus/minimized \
  -o ././evidence/afl -- ./build-afl/harness @@
# Secondary (run in parallel):
afl-fuzz -S sec-01 -i ./corpus/minimized \
  -o ././evidence/afl -- ./build-afl/harness @@
```

### Key AFL++ environment flags

| Flag | Effect |
|------|--------|
| `AFL_USE_ASAN=1` | Enable ASan in afl-fuzz without recompile |
| `AFL_DISABLE_TRIM=1` | Skip trim step (faster iteration) |
| `AFL_FAST_CAL=1` | Reduce calibration cycles |
| `AFL_CUSTOM_MUTATOR_LIBRARY` | Load grammar/structure-aware mutator |
| `AFL_LLVM_CMPLOG=1` + `-c cmplog_binary` | Token extraction from cmp instructions |

## 7. Run libFuzzer

```bash
mkdir -p ././evidence/lf ./corpus/lf-work

# Merge initial corpus into working corpus first
./build-lf/fuzz_target \
  -merge=1 \
  ./corpus/lf-work \
  ./corpus/minimized

# Fuzz with ASAN_OPTIONS for cleaner reports
ASAN_OPTIONS=halt_on_error=1:print_stats=1 \
./build-lf/fuzz_target \
  -max_total_time=3600 \
  -artifact_prefix=././evidence/lf/ \
  -jobs=$(nproc) \
  -workers=$(nproc) \
  ./corpus/lf-work
```

## 8. Crash Triage

### Reproduce a crash
```bash
# AFL++ crash
ASAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
./build-afl/harness ././evidence/afl/default/crashes/id:000000*

# libFuzzer crash
ASAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
./build-lf/fuzz_target ././evidence/lf/crash-*
```

### Minimize crash (AFL++)
```bash
afl-tmin \
  -i ././evidence/afl/default/crashes/id:000000 \
  -o ././evidence/crash-min.bin \
  -- ./build-afl/harness @@
```

### Parse crash output

| ASan report prefix | Bug class | Exploitability |
|-------------------|-----------|---------------|
| `heap-buffer-overflow` | OOB read/write on heap | Write → HIGH, Read → MEDIUM |
| `stack-buffer-overflow` | OOB on stack | Often HIGH (canary missing → RCE) |
| `heap-use-after-free` | UAF | HIGH — check if write capability |
| `global-buffer-overflow` | OOB on global | Context-dependent |
| `null-dereference` | NULL deref | LOW-MEDIUM (usually DoS) |
| `double-free` | Double free | HIGH in glibc < 2.35 |
| UBSan `signed-integer-overflow` | Integer overflow | Context-dependent |
| UBSan `shift-exponent` | Undefined shift | Usually LOW |

## 9. Exploitability Rubric

Assess each unique crash:

1. **Is it write or read?** Write-anywhere = HIGH. Read = may still be HIGH
   (information leak) or MEDIUM (crash only).
2. **Is address attacker-controlled?** Check if `addr` in the ASan report
   correlates with bytes from the fuzz input.
3. **Is there a canary?** `checksec --file=./build-afl/harness`.
   No canary on a stack overflow = trivially exploitable.
4. **Unique crash count:** Run `afl-whatsup -s ././evidence/afl/`.
   Deduplicate by first 3 frames of the stack trace.

```bash
# Deduplicate crashes by backtrace hash (quick)
for f in ././evidence/afl/default/crashes/id:*; do
  ASAN_OPTIONS=halt_on_error=1 \
  ./build-afl/harness "$f" 2>&1 | \
  grep "^    #[0-2] " | md5sum | cut -d' ' -f1
done | sort | uniq -c | sort -rn | head -20
```

## 10. Persist and validate crash evidence

For each unique crash, preserve:

- the minimized input and its SHA-256;
- complete sanitizer output and the first stable stack frames;
- pinned compiler, sanitizer, and target-binary build identity;
- the exact reproduction command;
- a benign corpus input run through the same harness.

Use a reproduction with a negative control with the crash signature as the positive
signal and the benign execution as the negative control. Save its JSON output
under ``./evidence/`` before creating a finding. A sanitizer line alone
is a triage lead; a reportable issue needs a reproducible minimized input and a
baseline that does not emit the same signature.

## Tools Quick Reference

| Tool | Install | Use |
|------|---------|-----|
| `afl-fuzz` | `apt install afl++` | Coverage-guided mutation fuzzer |
| `afl-clang-fast` | bundled with afl++ | Instrumented compilation |
| `afl-tmin` | bundled | Test case minimization |
| `afl-cmin` | bundled | Corpus minimization |
| `afl-whatsup` | bundled | Multi-instance status summary |
| libFuzzer | clang built-in | In-process fuzzer (LLVM) |
| `cargo fuzz` | `cargo install cargo-fuzz` | Rust fuzzing (libFuzzer backend) |
