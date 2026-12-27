"""Run the worker image, as docker-compose.yml runs it, on programs made here.

    uv run --project backend python ghidra/test/check.py

Needs the image as oddjob-ghidra:local, or its name in GHIDRA_IMAGE. Checks what
it finds, that the server accepts it, and that the container reaches nothing.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
# Only the parser is used. It never connects, and must not to a real one.
os.environ.update(ODDJOB_DATABASE_URL="postgresql://x:x@127.0.0.1:1/none", ODDJOB_SECRET="c" * 48)
from app.binaries import Result  # noqa: E402

GCC = next(line.split()[1] for line in (ROOT / "ghidra/Dockerfile").read_text().splitlines()
           if line.startswith("FROM gcc:"))
PROJECT = f"oddjob-ghidra-check-{os.getpid()}"
ENV = {**os.environ, "POSTGRES_PASSWORD": "unused", "ODDJOB_GHIDRA_SECRET": "c" * 64}
COMPOSE = ["docker", "compose", "--env-file", os.devnull, "-p", PROJECT, "--profile", "ghidra"]
RUN = [*COMPOSE, "run", "--rm", "--no-deps", "-T"]
failed = 0


def check(label, good, extra=""):
    global failed
    failed += not good
    print(f"  {'PASS' if good else 'FAIL'}  {label}{'' if good else f'  {extra}'}")


def inside(script):
    return subprocess.run([*RUN, "--entrypoint", "bash", "ghidra", "-c", script], cwd=ROOT, env=ENV,
                          capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL)


def analyze(program):
    p = subprocess.run([*RUN, "ghidra", "analyze"], cwd=ROOT, env=ENV, check=False,
                       input=program.read_bytes(), capture_output=True)
    if p.returncode:
        print(p.stderr.decode("utf-8", "replace")[-3000:])
        return None
    rows = [json.loads(line) for line in p.stdout.splitlines()]
    server = Result(1)
    server.feed(p.stdout)
    check("the server accepts the answer", len(server.parts()) >= 4)
    return rows


try:
    with tempfile.TemporaryDirectory(dir=ROOT / "ghidra/test") as tmp:
        subprocess.run(
            ["docker", "run", "--rm", "--network", "none", "-u", f"{os.getuid()}:{os.getgid()}",
             "-v", f"{ROOT}/ghidra/test/unsafe.c:/s.c:ro", "-v", f"{tmp}:/o", GCC, "sh", "-c",
             "gcc -O1 -fno-stack-protector -U_FORTIFY_SOURCE -o /o/plain /s.c "
             "&& strip -s -o /o/stripped /o/plain"], check=True)
        for name in ("plain", "stripped"):
            print(f"-- {name}")
            rows = analyze(Path(tmp) / name)
            if rows is None:
                check("it finished", False)
                continue
            listed = {f[1]: f for r in rows if r["k"] == "functions" for f in r["v"]}
            code = {r["at"]: r for r in rows if r["k"] == "code"}
            unsafe = [r for r in code.values() if "strcpy(" in (r["c"] or "") and "Hello" in r["c"]]
            check("the unsafe call is in the decompiled code", len(unsafe) == 1, list(listed))
            if unsafe:
                check("...with strcpy among what it calls",
                      "strcpy" in [n for _, n in unsafe[0]["callees"]], unsafe[0]["callees"])
                check("...which says who calls it", any(unsafe[0]["at"] in [a for a, _ in r["callers"]] and r["c"] is None
                                                        for r in code.values()))
                check("...and one caller", len(unsafe[0]["callers"]) == 1, unsafe[0]["callers"])
                at = unsafe[0]["at"]
                check("its name is kept" if name == "plain" else "a stripped one is named by address",
                      at == listed.get("greet" if name == "plain" else f"FUN_{at}", [None])[0], listed)
            check("strcpy is imported", any(n == "strcpy" for r in rows if r["k"] == "imports"
                                            for _, n in r["v"]))
            check("its strings are there", any(t == "oddjob-worker-test" for r in rows
                                               if r["k"] == "strings" for _, t in r["v"]))
    print("-- the container")
    p = inside("timeout 5 bash -c '</dev/tcp/1.1.1.1/443' && echo REACHED; "
               "timeout 5 getent hosts github.com && echo REACHED; echo ran")
    check("no address outside answers, and no name resolves",
          "ran" in p.stdout and "REACHED" not in p.stdout, p.stdout + p.stderr)
    p = inside("id -u; touch /opt/x /etc/x 2>&1 | grep -c 'Read-only'; "
               "grep -E '^(CapEff|CapBnd|NoNewPrivs)' /proc/self/status | tr -s '\\t' ' '; "
               "cp /bin/true /work/t && /work/t 2>&1 | grep -c 'Permission denied'")
    check("not root, read-only, no capabilities, and /work does not execute", p.stdout.splitlines() == [
        "10001", "2", "CapEff: 0000000000000000", "CapBnd: 0000000000000000", "NoNewPrivs: 1", "1"],
          p.stdout + p.stderr)
    # A stand-in for Ghidra taken over: the same user, beside the running worker.
    p = inside("java -Xmx96m -XX:+DisableAttachMechanism -XX:-UsePerfData --enable-native-access=ALL-UNNAMED "
               "-cp /opt/oddjob/classes Worker >/dev/null 2>&1 & sleep 4; kill -0 $! && echo alive; "
               "cat /proc/$!/environ /proc/$!/maps /proc/$!/mem 2>&1 | head -c 2000; ls /proc/$!/fd 2>&1; kill -9 $!")
    check("what runs beside the worker cannot read its secret",
          "alive" in p.stdout and p.stdout.count("Permission denied") >= 4 and "c" * 64 not in p.stdout,
          p.stdout + p.stderr)
finally:
    subprocess.run([*COMPOSE, "down", "-v", "--remove-orphans"], cwd=ROOT, env=ENV, check=False,
                   capture_output=True)
print("failed" if failed else "all good")
sys.exit(1 if failed else 0)
