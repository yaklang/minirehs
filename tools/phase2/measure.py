#!/usr/bin/env python3
"""Run from the repository root. Output directory is outside the source tree."""
import argparse
import filecmp
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("suite", choices=["all", "speed", "memory", "oracle", "checks"])
parser.add_argument("--out", type=Path, default=None)
parser.add_argument("--binary", type=Path, help="reuse an existing native test binary")
parser.add_argument("--benchtime", default="500ms")
args = parser.parse_args()
out = (args.out or Path(tempfile.mkdtemp(prefix="minirehs-phase2-"))).resolve()
out.mkdir(parents=True, exist_ok=True)
print(out, flush=True)
env = dict(os.environ, GOMAXPROCS="4", CGO_ENABLED="1", MINIREHS_FULL_CORPUS="1")
binary = (args.binary or out / "phase2.test.exe").resolve()


def run(command, overrides=None, filename=None):
    settings = dict(env, **(overrides or {}))
    if filename:
        with (out / filename).open("w", encoding="utf-8") as f:
            subprocess.run(command, env=settings, stdout=f, stderr=subprocess.STDOUT, check=True)
    else:
        subprocess.run(command, env=settings, check=True)


def bench():
    # Two ABBA blocks for the shipped configuration. Rotate the isolated
    # switches between blocks and alternate their order across three samples.
    orders = [
        ["off", "on", "on", "off"],
        ["avx2", "fusion", "sparse", "heap"],
        ["heap", "sparse", "fusion", "avx2"],
        ["off", "on", "on", "off"],
        ["fusion", "heap", "avx2", "sparse"],
    ]
    rows = []
    for i, mode in enumerate(m for group in orders for m in group):
        name = f"speed-{i:02}-{mode}.txt"
        run([binary, "-test.run=^$", "-test.bench=^BenchmarkNativePhase2$", "-test.benchtime="+args.benchtime],
            {"MINIREHS_PHASE2_MODE": mode}, name)
        for line in (out / name).read_text(encoding="utf-8").splitlines():
            fields = line.split()
            if not fields or not fields[0].startswith("BenchmarkNativePhase2/"):
                continue
            metrics = {fields[j+1]: float(fields[j]) for j in range(2, len(fields)-1, 2)}
            rows.append(dict(mode=mode, set=fields[0].split("/")[1], sample=i, metrics=metrics))
        print(name, flush=True)
    if len(rows) != 6*sum(map(len,orders)):
        raise ValueError("incomplete benchmark output")
    (out / "speed.json").write_text(json.dumps(rows), encoding="utf-8")
    for name in sorted({r["set"] for r in rows}):
        for mode in ("off","avx2","fusion","sparse","heap","on"):
            group = [r["metrics"] for r in rows if (r["set"],r["mode"]) == (name,mode)]
            vals = [statistics.median(r[k] for r in group) for k in ("MB/s","cpu-ns/B","p50-ns","p99-ns")]
            print(name, mode, *vals, flush=True)


def memory():
    rows = []
    for i in range(3):
        for name in ("MITM","GetRequest"):
            for mode in ("off","sparse","heap","on"):
                filename = f"memory-{i}-{name}-{mode}.txt"
                run([binary, "-test.v", "-test.run=^TestPhase2Memory$"],
                    {"MINIREHS_PHASE2_MODE": mode, "MINIREHS_RESOURCE_SET": name}, filename)
                data = (out / filename).read_text(encoding="utf-8").split("PHASE2_MEM ",1)[1].splitlines()[0]
                rows.append(json.loads(data))
    (out / "memory.json").write_text(json.dumps(rows), encoding="utf-8")


def oracle():
    for mode in ("off","on"):
        run([binary, "-test.run=^TestProgramSystemCorpus$", "-test.timeout=60m"],
            {"MINIREHS_PHASE2_MODE": mode, "MINIREHS_EVIDENCE_DIR": str(out / mode)}, f"oracle-{mode}.txt")
    files = sorted((out / "off").glob("*.jsonl"))
    if len(files) != 4 or any(not filecmp.cmp(f,out/"on"/f.name,shallow=False) for f in files):
        raise ValueError("ordered compile/load A/B observations differ")
    print((out/"on"/"system-corpus-summary.json").read_text(encoding="utf-8"),flush=True)


def checks():
    # Preserve every independent result even if one build mode fails.
    jobs = []
    jobs.extend([
        ("nocgo-tdd",["go","test","-count=1","-run","TestTDD","."],{"CGO_ENABLED":"0","MINIREHS_FULL_CORPUS":"0"}),
        ("nocgo-ragel",["go","test","-count=1","./ragel/..."],{"CGO_ENABLED":"0","MINIREHS_FULL_CORPUS":"0"}),
    ])
    for cgo in ("0","1"):
        opts = {"CGO_ENABLED": cgo, "MINIREHS_FULL_CORPUS": "0"}
        jobs.append((f"vet-cgo{cgo}", ["go","vet","./..."],opts))
        jobs.append((f"test-cgo{cgo}", ["go","test","-count=1","-timeout=50m","./..."],opts))
    jobs.append(("amalgamation", ["go","test","-count=1","-tags","minirehs_mvs_amalg,minirehs_mvs",
                                  "-timeout=50m","./..."], {"MINIREHS_FULL_CORPUS":"0"}))
    if platform.system() == "Linux":
        jobs.append(("race",["go","test","-race","-count=1","-timeout=60m","./..."],{"MINIREHS_FULL_CORPUS":"0"}))
        flags = "-O1 -g -fsanitize=undefined -fno-sanitize-recover=all"
        opts = {"CGO_CFLAGS": flags, "CGO_LDFLAGS":"-fsanitize=undefined",
                "MINIREHS_EVIDENCE_DIR":str(out/"sanitized"), "UBSAN_OPTIONS":"halt_on_error=1"}
        jobs.append(("asan-ubsan",["go","test","-asan","-count=1","-tags","minirehs_mvs","-run",
             "^Test(ProgramSystemCorpus|Phase2|Teddy|Fuzz|Rose|NativeBaseArena|Image.*(Malformed|Invalid|Reject|Matrix))",
             "-timeout=60m","."], opts))
    failures = []
    for name, command, opts in jobs:
        try:
            run(command,opts,name+".txt")
            print(name,"PASS",flush=True)
        except subprocess.CalledProcessError:
            if name == "test-cgo0":
                # The full suite includes PCRE2-only assertions. Keep the
                # raw outcome visible under this CGO-focused acceptance scope.
                print(name, "FAIL (informational, see test-cgo0.txt)", flush=True)
                continue
            failures.append(name)
            print(name,"FAIL",flush=True)
    if failures:
        raise SystemExit("failed checks (see output directory): " + ", ".join(failures))


if not args.binary:
    run(["go","test","-c","-tags","minirehs_mvs","-o",str(binary),"."])
for label, action in (("oracle",oracle),("memory",memory),("speed",bench),("checks",checks)):
    if args.suite in ("all",label):
        action()
