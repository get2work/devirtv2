"""Batch dynamic census of the TVM devirtualization remainder.

Runs the Unicorn concrete oracle (tvm_emu.Oracle) over every function the
static devirtualizer left incomplete, across all ACE modules. For each it
records: stop reason, blocks executed, concrete indirect-dispatch targets,
guest calls (the capability signal), and runtime buffers touched outside the
image. This is the dynamic complement to the static patched PEs: where native
recovery is runtime-gated, the trace shows what the function actually does.

Read-only against the real binaries (mapped into an emulator). Output:
  census.json  - full per-function results
  census.md    - summary tables + capability roll-up

Usage: python batch_emu.py [--only ACE-CORE] [--steps 300000] [--timeout 10]
"""
import argparse
import gc
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tvm_emu as T

GAME = Path(r"D:\SilverPalaceGamesGlobal\Silver Palace\SilverPalace\Binaries\Win64\AntiCheatExpert")
LOGS = HERE.parent / "patched2"
OUT = HERE / "census"

# log stem -> original binary file name in the game folder
BINMAP = {
    "ACE-CORE.log": "ACE-CORE.sys",
    "ACE-BASE.log": "ACE-BASE.sys",
    "ACE-CORE.sys2.log": "ACE-CORE.sys2",
    "ACE-Base64.log": "ACE-Base64.dll",
    "ACE-Service64.log": "ACE-Service64.exe",
}
INCOMPLETE = re.compile(r"recover \[\s*\d+/\d+\]\s+(0x[0-9a-fA-F]+): incomplete \(([^)]*)\)")


def remainder(logpath):
    out = []
    for line in logpath.read_text(errors="replace").splitlines():
        m = INCOMPLETE.search(line)
        if m:
            out.append((int(m.group(1), 16), m.group(2)))
    return out


def compact(orc, va, reason_static):
    targets = sorted({e["target"] for e in orc.disp_events if e.get("target") is not None})
    apis = sorted({c["api"] for c in orc.guest_calls})
    return {
        "va": hex(va),
        "static_reason": reason_static,
        "stop": orc.stop_reason,
        "blocks": orc.block_count,
        "vm_blocks": orc.vm_blocks,
        "elapsed_s": round(orc._elapsed(), 3),
        "dispatch_total": orc.disp_total,
        "dispatch_targets": [hex(t) for t in targets],
        "n_targets": len(targets),
        "guest_calls": apis,
        "n_guest_calls": len(orc.guest_calls),
        "runtime_buffers": sorted({b["addr"] for b in orc.runtime_buffers}),
        "exit_state": ({k: (hex(v) if isinstance(v, int) else v)
                        for k, v in orc.exit_state.items()} if orc.exit_state else None),
    }


def main():
    global GAME, LOGS, OUT
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--steps", type=int, default=300000)
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--game", default=str(GAME), help="folder holding the original ACE binaries")
    ap.add_argument("--logs", default=str(LOGS), help="folder of write-devirt logs naming the incomplete functions")
    ap.add_argument("--out", default=str(OUT), help="census output folder")
    a = ap.parse_args()
    GAME, LOGS, OUT = Path(a.game), Path(a.logs), Path(a.out)
    OUT.mkdir(parents=True, exist_ok=True)

    census = {}
    api_users = {}
    t0 = time.time()
    for logname, binname in BINMAP.items():
        if a.only and a.only not in logname:
            continue
        logpath = LOGS / logname
        binpath = GAME / binname
        if not logpath.exists() or not binpath.exists():
            print("SKIP", logname, "missing log or binary")
            continue
        rem = remainder(logpath)
        if a.limit:
            rem = rem[:a.limit]
        print(f"\n=== {binname}: {len(rem)} incomplete functions ===", flush=True)
        img = T.Image(str(binpath))
        results = []
        for i, (va, reason) in enumerate(rem):
            try:
                orc = T.Oracle(img, [], [], a.steps, a.timeout, "fake")
                # follow trampoline E9
                start = va
                code = img.read(va, 5)
                if code and code[0] == 0xE9:
                    import struct
                    start = va + 5 + struct.unpack("<i", code[1:5])[0]
                orc.run(start)
                rec = compact(orc, va, reason)
                for api in rec["guest_calls"]:
                    api_users.setdefault(binname, {}).setdefault(api, []).append(hex(va))
                results.append(rec)
                del orc
            except Exception as e:
                results.append({"va": hex(va), "static_reason": reason,
                                "error": f"{type(e).__name__}: {e}"})
            gc.collect()
            if (i + 1) % 40 == 0:
                print(f"  {i+1}/{len(rem)} done ({time.time()-t0:.0f}s)", flush=True)
        census[binname] = results
        # per-binary write so a crash keeps partial data
        (OUT / (binname + ".census.json")).write_text(json.dumps(results, indent=0))
        print(f"  wrote {binname}: {len(results)} functions", flush=True)

    (OUT / "census.json").write_text(json.dumps(census, indent=0))
    write_md(census, api_users)
    print(f"\nDONE in {time.time()-t0:.0f}s -> {OUT}", flush=True)


def write_md(census, api_users):
    lines = ["# TVM devirtualization remainder — dynamic census",
             "Unicorn concrete oracle over every statically-incomplete function.",
             "Read-only emulation; synthetic (fake) arguments. Targets are the concrete",
             "indirect-dispatch destinations the static evaluator could not fold.", ""]
    grand = 0
    reached = 0
    for binname, results in census.items():
        grand += len(results)
        ok = [r for r in results if "error" not in r]
        ret = [r for r in ok if r.get("stop", "").startswith("guest return")]
        reached += len(ret)
        lines.append(f"## {binname} — {len(results)} functions")
        lines.append(f"- ran clean: {len(ok)}, reached a guest return: {len(ret)}")
        tg = sum(r.get("n_targets", 0) for r in ok)
        lines.append(f"- total distinct dispatch targets observed: {tg}")
        lines.append("")
        lines.append("| va | blocks | targets | guest calls | stop |")
        lines.append("|----|--------|---------|-------------|------|")
        for r in ok:
            stop = r.get("stop", "")[:48]
            calls = ",".join(r.get("guest_calls", []))[:60] or "-"
            lines.append(f"| {r['va']} | {r.get('blocks',0)} | {r.get('n_targets',0)} | {calls} | {stop} |")
        for r in results:
            if "error" in r:
                lines.append(f"| {r['va']} | ERR | - | - | {r['error'][:60]} |")
        lines.append("")
    lines.append(f"## Total: {grand} remainder functions, {reached} reached a guest return under emulation")
    lines.append("")
    lines.append("## Capability roll-up (APIs called by remainder functions)")
    for binname, apis in api_users.items():
        lines.append(f"### {binname}")
        for api in sorted(apis):
            lines.append(f"- {api}: {len(apis[api])} funcs")
        lines.append("")
    (OUT / "census.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
