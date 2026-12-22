"""Unicorn concrete oracle for TVM-protected ACE functions (dynamic devirt round).

TVM handlers are native x86 in .tvm0, so Unicorn executes the real dispatcher
directly -- no bytecode interpretation. We run a function from its trampoline
with concrete inputs, let the VM build its own guest context on the fake stack,
and record:
  * the execution path (block trace, VM vs native),
  * concrete dispatch targets at requested sites (the `jmp r8` the static
    evaluator could not fold),
  * guest calls into imports (stubbed),
  * runtime buffers touched outside the image (auto-mapped + logged),
  * a runtime-memory overlay (fake-stack window + runtime buffers) for feeding
    back into tvm-devirt's symbolic `image_u8` fallback.

Read-only against the real target: nothing here writes the game or the driver.
The PE is mapped into an emulator; the only writes are to emulator memory.

Usage:
  python tvm_emu.py <pe> <trampoline_va> [--args 0x..,0x..,0x..,0x..]
      [--steps 5000000] [--timeout 60] [--out DIR]
      [--sites 0x14028b07a,0x1402bfe4f] [--arg-mode zero|fake|ptr]
"""
import argparse
import json
import struct
import sys
import time
from pathlib import Path

import pefile
from unicorn import (
    Uc, UC_ARCH_X86, UC_MODE_64, UcError, UC_PROT_ALL,
    UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_INTR,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED,
)
from unicorn.x86_const import (
    UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
    UC_X86_REG_RIP, UC_X86_REG_RFLAGS, UC_X86_REG_GS_BASE, UC_X86_REG_FS_BASE,
)
import capstone

STACK_BASE = 0x7FFFFFFEFDA0      # tvm-devirt DEFAULT_STACK_BASE
STACK_LO = 0x7FFFFF000000
STACK_SIZE = 0x1000000           # 16 MB, up to the canonical boundary
EXIT_PAGE = 0x0000DEAD00000000   # sentinel guest-return target
FAKE_LO = 0x0000020000000000     # fake argument structures + API return bump
FAKE_SIZE = 0x200000
STUB_LO = 0x0000020100000000     # one 16-byte import stub per IAT slot
PAGE = 0x1000

GPR = [
    ("rax", UC_X86_REG_RAX), ("rbx", UC_X86_REG_RBX),
    ("rcx", UC_X86_REG_RCX), ("rdx", UC_X86_REG_RDX),
    ("rsi", UC_X86_REG_RSI), ("rdi", UC_X86_REG_RDI),
    ("rbp", UC_X86_REG_RBP), ("rsp", UC_X86_REG_RSP),
    ("r8", UC_X86_REG_R8), ("r9", UC_X86_REG_R9),
    ("r10", UC_X86_REG_R10), ("r11", UC_X86_REG_R11),
    ("r12", UC_X86_REG_R12), ("r13", UC_X86_REG_R13),
    ("r14", UC_X86_REG_R14), ("r15", UC_X86_REG_R15),
]

# APIs that return a pointer we must hand back as a readable fake object.
PTR_APIS = {
    "ExAllocatePoolWithTag", "ExAllocatePool", "ExAllocatePool2",
    "MmGetSystemRoutineAddress", "MmAllocateContiguousMemory",
    "IoGetCurrentProcess", "PsGetCurrentProcess", "PsGetCurrentThread",
    "IoAllocateIrp", "IoAllocateMdl", "ExAllocateCallBack",
    "MmMapIoSpace", "MmMapLockedPagesSpecifyCache",
    "FltAllocateContext", "FltGetFileNameInformation",
    "ZwQuerySystemInformation",  # writes a buffer; return STATUS_SUCCESS below
}
# NTSTATUS success for the common case.
STATUS_SUCCESS = 0


def align_down(x, a=PAGE):
    return x & ~(a - 1)


class Image:
    def __init__(self, path):
        self.path = str(path)
        self.pe = pefile.PE(self.path, fast_load=True)
        self.pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.data = Path(self.path).read_bytes()
        self.sections = []
        for s in self.pe.sections:
            va = self.base + s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            self.sections.append((va, va + span, s.Name.rstrip(b"\x00").decode(),
                                  s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
        self.vm_lo = self.vm_hi = 0
        for va, hi, nm, *_ in self.sections:
            if nm == ".tvm0":
                self.vm_lo, self.vm_hi = va, hi
        # IAT slot -> (dll, sym); and the FF25 thunk -> slot.
        self.iat = {}
        for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode()
            for imp in entry.imports:
                if imp.name:
                    self.iat[imp.address] = (dll, imp.name.decode())
        self.imports = sorted(self.iat.items())  # [(slot, (dll, sym))]

    def secname(self, va):
        for lo, hi, nm, *_ in self.sections:
            if lo <= va < hi:
                return nm
        return "?"

    def in_vm(self, va):
        return self.vm_lo <= va < self.vm_hi

    def read(self, va, n):
        for lo, hi, nm, ro, rs, ch in self.sections:
            if lo <= va < hi:
                off = ro + (va - lo)
                return self.data[off:off + n]
        return b""


class Oracle:
    def __init__(self, img, args, sites, steps, timeout, arg_mode):
        self.img = img
        self.mu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.steps = steps
        self.timeout = timeout
        self.arg_mode = arg_mode
        self.sites = set(sites)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.stop_reason = None
        self.exit_state = None
        self.block_count = 0
        self.vm_blocks = 0
        self.native_funcs = {}
        self.dispatch_events = []
        self.guest_calls = []
        self.runtime_buffers = []
        self.auto_maps = 0
        self.trace = []
        self.trace_cap = 300000
        self.fake_bump = FAKE_LO + 0x10000
        self.t0 = time.time()
        self._map_all(args)
        self._bind_imports()
        self._hooks()

    # ---- memory setup -----------------------------------------------------
    def _map_all(self, args):
        mu = self.mu
        # PE headers: the VM may integrity-check its own image; give it real bytes.
        hdr = self.img.pe.OPTIONAL_HEADER.SizeOfHeaders
        mu.mem_map(self.img.base, PAGE, UC_PROT_ALL)
        mu.mem_write(self.img.base, self.img.data[:min(hdr, PAGE)])
        for lo, hi, nm, ro, rs, ch in self.img.sections:
            size = (hi - lo + PAGE - 1) & ~(PAGE - 1)
            mu.mem_map(lo, size, UC_PROT_ALL)
            raw = self.img.data[ro:ro + rs]
            if raw:
                mu.mem_write(lo, raw)
        mu.mem_map(STACK_LO, STACK_SIZE, UC_PROT_ALL)
        mu.mem_map(EXIT_PAGE, PAGE, UC_PROT_ALL)
        mu.mem_write(EXIT_PAGE, b"\xf4" * 16)  # hlt
        mu.mem_map(FAKE_LO, FAKE_SIZE, UC_PROT_ALL)
        # generic "resolved routine" stub: xor eax,eax; ret -- for routines the
        # VM resolves via MmGetSystemRoutineAddress and then calls.
        self.ret0 = 0x0000020200000000
        mu.mem_map(self.ret0, PAGE, UC_PROT_ALL)
        mu.mem_write(self.ret0, b"\x31\xc0\xc3")
        # fake KPCR-ish page for gs:[...] if a boxed instruction touches it
        mu.reg_write(UC_X86_REG_GS_BASE, FAKE_LO)
        mu.reg_write(UC_X86_REG_FS_BASE, FAKE_LO)
        # registers
        mu.reg_write(UC_X86_REG_RSP, STACK_BASE)
        mu.reg_write(UC_X86_REG_RBP, STACK_BASE)
        mu.reg_write(UC_X86_REG_RFLAGS, 0x2)
        mu.mem_write(STACK_BASE, struct.pack("<Q", EXIT_PAGE))
        # arguments
        regs = [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9]
        for i, r in enumerate(regs):
            v = args[i] if i < len(args) and args[i] is not None else self._default_arg(i)
            mu.reg_write(r, v)
        self.args_used = [mu.reg_read(r) for r in regs]

    def _default_arg(self, i):
        if self.arg_mode == "zero":
            return 0
        # fake: a pointer to a zeroed fake object in FAKE region
        p = self.fake_bump
        self.fake_bump += 0x1000
        return p

    def _fake_ptr(self):
        p = self.fake_bump
        self.fake_bump += 0x1000
        if p + 0x1000 > FAKE_LO + FAKE_SIZE:
            p = FAKE_LO + 0x10000
            self.fake_bump = p + 0x1000
        return p

    def _bind_imports(self):
        """Point every IAT slot at a unique stub so `call [IAT]` and the FF25
        thunk both land in our API emulation, uniformly."""
        mu = self.mu
        n = len(self.img.imports)
        size = (n * 16 + PAGE - 1) & ~(PAGE - 1)
        mu.mem_map(STUB_LO, max(size, PAGE), UC_PROT_ALL)
        mu.mem_write(STUB_LO, b"\xf4" * max(size, PAGE))
        self.stub_to_imp = {}
        for i, (slot, (dll, sym)) in enumerate(self.img.imports):
            stub = STUB_LO + i * 16
            self.stub_to_imp[stub] = (dll, sym, slot)
            try:
                mu.mem_write(slot, struct.pack("<Q", stub))
            except UcError:
                pass
        self.stub_lo = STUB_LO
        self.stub_hi = STUB_LO + n * 16

    # ---- hooks ------------------------------------------------------------
    def _hooks(self):
        mu = self.mu
        mu.hook_add(UC_HOOK_BLOCK, self._on_block)
        mu.hook_add(UC_HOOK_INTR, self._on_intr)
        mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, self._on_unmapped)
        mu.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, self._on_unmapped)
        mu.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, self._on_unmapped)
        # import stubs
        if self.stub_hi > self.stub_lo:
            mu.hook_add(UC_HOOK_CODE, self._on_stub, begin=self.stub_lo, end=self.stub_hi)
        # exit sentinel
        mu.hook_add(UC_HOOK_CODE, self._on_exit, begin=EXIT_PAGE, end=EXIT_PAGE)
        # dispatch sites of interest (detailed register-window capture)
        for s in self.sites:
            mu.hook_add(UC_HOOK_CODE, self._on_site, begin=s, end=s)
        # auto-capture every indirect dispatch in the VM section (cached)
        self.disp_cache = {}
        self.disp_events = []
        self.disp_total = 0
        if self.img.vm_hi > self.img.vm_lo:
            mu.hook_add(UC_HOOK_CODE, self._on_vm_instr,
                        begin=self.img.vm_lo, end=self.img.vm_hi - 1)

    def _on_vm_instr(self, mu, address, size, user):
        ent = self.disp_cache.get(address)
        if ent is None:
            code = bytes(mu.mem_read(address, 16))
            ent = (False, None)
            try:
                ins = next(self.md.disasm(code, address))
                if ins.mnemonic in ("jmp", "call") and ins.operands:
                    op = ins.operands[0]
                    if op.type == capstone.x86.X86_OP_REG:
                        ent = (True, ins.reg_name(op.reg))
                    elif op.type == capstone.x86.X86_OP_MEM:
                        ent = (True, "mem:" + ins.op_str(0))
            except (StopIteration, UcError):
                pass
            self.disp_cache[address] = ent
        is_disp, operand = ent
        if not is_disp:
            return
        self.disp_total += 1
        target = None
        if operand and not operand.startswith("mem:"):
            reg = dict(GPR).get(operand)
            if reg is not None:
                target = mu.reg_read(reg)
        if len(self.disp_events) < 4000:
            self.disp_events.append({"site": address, "operand": operand,
                                     "target": target, "block": self.block_count})

    def _elapsed(self):
        return time.time() - self.t0

    def _on_block(self, mu, address, size, user):
        self.block_count += 1
        if len(self.trace) < self.trace_cap:
            self.trace.append(address)
        if self.img.in_vm(address):
            self.vm_blocks += 1
        else:
            nm = self.img.secname(address)
            if nm in (".text", "PAGE", "INIT"):
                self.native_funcs[address] = self.native_funcs.get(address, 0) + 1
        if self.block_count % 4096 == 0 and self._elapsed() > self.timeout:
            self.stop_reason = f"wall-clock timeout at block {self.block_count} ({address:#x})"
            mu.emu_stop()

    def _on_exit(self, mu, address, size, user):
        self.stop_reason = f"guest return to EXIT_PAGE (block {self.block_count})"
        mu.emu_stop()

    def _on_intr(self, mu, intno, user):
        rip = mu.reg_read(UC_X86_REG_RIP)
        rsp = mu.reg_read(UC_X86_REG_RSP)
        try:
            at_rsp = struct.unpack("<Q", bytes(mu.mem_read(rsp, 8)))[0]
        except UcError:
            at_rsp = None
        # the int3 site is rip-1 (int3 advances rip); read its current byte
        site = rip - 1
        try:
            site_byte = bytes(mu.mem_read(site, 1))[0]
        except UcError:
            site_byte = None
        self.exit_state = {"rip": rip, "site": site, "rsp": rsp,
                           "at_rsp": at_rsp, "site_byte": site_byte,
                           "rax": mu.reg_read(UC_X86_REG_RAX),
                           "rcx": mu.reg_read(UC_X86_REG_RCX),
                           "r11": mu.reg_read(UC_X86_REG_R11)}
        if intno == 0x29:
            self.stop_reason = f"__fastfail int 29h at {rip:#x} (block {self.block_count})"
        elif intno == 3:
            # The VM exit stub restores guest state then ends in int3 (the ret
            # byte is a placeholder): `... mov rsp,[rsp]; int3`. Recognize it.
            is_exit = False
            try:
                pre = bytes(mu.mem_read(site - 4, 4))
                is_exit = pre == b"\x48\x8b\x24\x24"  # mov rsp,[rsp]
            except UcError:
                pass
            if is_exit:
                self.stop_reason = (f"guest return via exit stub at {site:#x}; "
                                    f"guest rax={self.exit_state['rax']:#x} rsp={rsp:#x} "
                                    f"(block {self.block_count})")
            elif at_rsp == EXIT_PAGE:
                self.stop_reason = f"guest return to EXIT_PAGE at {site:#x} (block {self.block_count})"
            else:
                self.stop_reason = f"int3 at {site:#x} rsp={rsp:#x} [rsp]={at_rsp:#x} byte={site_byte:#x} (block {self.block_count})" if at_rsp is not None else f"int3 at {rip:#x}"
        else:
            self.stop_reason = f"interrupt {intno:#x} at {rip:#x}"
        mu.emu_stop()

    def _on_unmapped(self, mu, access, address, size, value, user):
        page = align_down(address)
        if self.auto_maps >= 8192:
            self.stop_reason = f"too many auto-maps; fault {address:#x} rip {mu.reg_read(UC_X86_REG_RIP):#x}"
            return False
        try:
            mu.mem_map(page, PAGE, UC_PROT_ALL)
        except UcError:
            pass  # already mapped by a concurrent fault in the same page
        self.auto_maps += 1
        kind = {1: "read", 2: "write", 3: "fetch"}.get(access, str(access))
        # only record buffers outside the image + stack (the runtime remainder)
        if not (self.img.base <= address < self.img.base + 0x500000) and \
           not (STACK_LO <= address < STACK_LO + STACK_SIZE):
            self.runtime_buffers.append(
                {"addr": address, "page": page, "size": size, "kind": kind,
                 "rip": mu.reg_read(UC_X86_REG_RIP)})
        return True

    def _on_stub(self, mu, address, size, user):
        imp = self.stub_to_imp.get(address)
        if not imp:
            return
        dll, sym, slot = imp
        # the call pushed a return address; emulate `ret` with a return value
        rsp = mu.reg_read(UC_X86_REG_RSP)
        try:
            retaddr = struct.unpack("<Q", mu.mem_read(rsp, 8))[0]
        except UcError:
            retaddr = EXIT_PAGE
        args = [mu.reg_read(r) for _, r in GPR[:4]]  # rcx,rdx,r8,r9? GPR order is rax,rbx,rcx,rdx
        rcx = mu.reg_read(UC_X86_REG_RCX); rdx = mu.reg_read(UC_X86_REG_RDX)
        r8 = mu.reg_read(UC_X86_REG_R8); r9 = mu.reg_read(UC_X86_REG_R9)
        if sym == "RtlPcToFileHeader":
            # PVOID RtlPcToFileHeader(PVOID PcValue, PVOID *BaseAddress):
            # returns the image base AND writes it to *BaseAddress. The VM then
            # self-parses its PE (reads e_lfanew at base+0x3c), so 0 here causes
            # a null deref and an early error exit.
            ret = self.img.base
            try:
                mu.mem_write(rdx, struct.pack("<Q", self.img.base))
            except UcError:
                pass
        elif sym == "MmGetSystemRoutineAddress":
            ret = self.ret0  # a callable stub returning 0
        elif sym in PTR_APIS:
            ret = self._fake_ptr()
        else:
            ret = STATUS_SUCCESS
        mu.reg_write(UC_X86_REG_RAX, ret)
        mu.reg_write(UC_X86_REG_RSP, rsp + 8)
        mu.reg_write(UC_X86_REG_RIP, retaddr)
        self.guest_calls.append({"api": sym, "dll": dll, "args": [rcx, rdx, r8, r9],
                                 "ret": ret, "retaddr": retaddr, "block": self.block_count})

    def _on_site(self, mu, address, size, user):
        regs = {nm: mu.reg_read(r) for nm, r in GPR}
        # disassemble the site to find the indirect-jmp operand register
        target = None
        jmp_reg = None
        code = self.img.read(address, 16)
        try:
            ins = next(self.md.disasm(code, address))
            if ins.mnemonic.startswith("jmp") and ins.operands:
                op = ins.operands[0]
                if op.type == capstone.x86.X86_OP_REG:
                    jmp_reg = ins.reg_name(op.reg)
                    target = regs.get(jmp_reg)
        except StopIteration:
            pass
        rbp = regs["rbp"]
        window = {}
        try:
            raw = bytes(mu.mem_read(rbp - 0x40, 0x240))
            window = {"base": rbp - 0x40, "hex": raw.hex()}
        except UcError:
            pass
        self.dispatch_events.append(
            {"site": address, "jmp_reg": jmp_reg, "target": target,
             "regs": regs, "window": window, "block": self.block_count})

    # ---- run --------------------------------------------------------------
    def run(self, start):
        mu = self.mu
        mu.reg_write(UC_X86_REG_RIP, start)
        try:
            mu.emu_start(start, 0, timeout=self.timeout * 1000000, count=self.steps)
        except UcError as e:
            if self.stop_reason is None:
                self.stop_reason = f"UcError {e} at rip {mu.reg_read(UC_X86_REG_RIP):#x} (block {self.block_count})"
        if self.stop_reason is None:
            self.stop_reason = f"instruction budget {self.steps} reached (block {self.block_count})"
        return self.report()

    def overlay(self):
        """Runtime-memory overlay: fake-stack window + every auto-mapped runtime
        buffer page, as {addr_hex: bytes_hex}. Selective: NOT the guest register
        image slots (those stay symbolic in the static pass)."""
        mu = self.mu
        out = {}
        # fake-stack window around the final RBP
        rbp = mu.reg_read(UC_X86_REG_RBP)
        try:
            lo = rbp - 0x40
            raw = bytes(mu.mem_read(lo, 0x240))
            out[hex(lo)] = raw.hex()
        except UcError:
            pass
        # runtime buffer pages
        seen = set()
        for rb in self.runtime_buffers:
            pg = rb["page"]
            if pg in seen:
                continue
            seen.add(pg)
            try:
                out[hex(pg)] = bytes(mu.mem_read(pg, PAGE)).hex()
            except UcError:
                pass
        return out

    def report(self):
        return {
            "pe": self.img.path,
            "start": hex(self.mu.reg_read(UC_X86_REG_RIP)),
            "args_used": [hex(a) for a in self.args_used],
            "arg_mode": self.arg_mode,
            "stop_reason": self.stop_reason,
            "elapsed_s": round(self._elapsed(), 2),
            "block_count": self.block_count,
            "vm_blocks": self.vm_blocks,
            "native_func_count": len(self.native_funcs),
            "guest_call_count": len(self.guest_calls),
            "runtime_buffer_count": len(self.runtime_buffers),
            "auto_maps": self.auto_maps,
            "dispatch_hits": len(self.dispatch_events),
            "exit_state": ({k: (hex(v) if isinstance(v, int) else v)
                            for k, v in self.exit_state.items()}
                           if self.exit_state else None),
        }


def parse_hex(s):
    return int(s, 16) if s.lower().startswith("0x") else int(s, 0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pe")
    ap.add_argument("va")
    ap.add_argument("--args", default="")
    ap.add_argument("--arg-mode", default="fake", choices=["zero", "fake"])
    ap.add_argument("--steps", type=int, default=5000000)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--sites", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--trace", action="store_true")
    a = ap.parse_args()

    img = Image(a.pe)
    va = parse_hex(a.va)
    # follow a trampoline E9 into the VM
    start = va
    code = img.read(va, 5)
    if code and code[0] == 0xE9:
        rel = struct.unpack("<i", code[1:5])[0]
        start = va + 5 + rel
    args = [parse_hex(x) for x in a.args.split(",") if x.strip()] if a.args else []
    sites = [parse_hex(x) for x in a.sites.split(",") if x.strip()] if a.sites else []

    orc = Oracle(img, args, sites, a.steps, a.timeout, a.arg_mode)
    rep = orc.run(start)
    rep["trampoline"] = hex(va)
    rep["vm_entry"] = hex(start)
    rep["dispatch_events"] = [
        {k: (hex(v) if isinstance(v, int) else v) for k, v in ev.items()
         if k != "regs" and k != "window"}
        | {"regs": {r: hex(v) for r, v in ev["regs"].items()}, "window": ev["window"]}
        for ev in orc.dispatch_events
    ]
    rep["guest_calls"] = orc.guest_calls[:200]
    rep["runtime_buffers"] = orc.runtime_buffers[:200]
    rep["native_funcs"] = {hex(k): v for k, v in
                           sorted(orc.native_funcs.items(), key=lambda kv: -kv[1])[:60]}

    summary = {k: v for k, v in rep.items()
               if k not in ("dispatch_events", "guest_calls", "runtime_buffers", "native_funcs")}
    summary["dispatch_targets"] = sorted({hex(ev["target"]) for ev in orc.dispatch_events
                                          if ev.get("target") is not None})
    summary["apis_called"] = sorted({c["api"] for c in orc.guest_calls})
    print(json.dumps(summary, indent=1))
    if a.out:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        stem = f"{Path(a.pe).stem}_{va:#x}"
        (out / (stem + ".trace.json")).write_text(json.dumps(rep, indent=1))
        (out / (stem + ".overlay.json")).write_text(json.dumps(orc.overlay()))
        if a.trace:
            (out / (stem + ".blocks.txt")).write_text(
                "\n".join(hex(x) for x in orc.trace))
        print(f"WROTE {out / (stem + '.trace.json')}", file=sys.stderr)


if __name__ == "__main__":
    main()
