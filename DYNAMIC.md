# Dynamic round + the runtime recovery boundary

This document records two things added on top of the static devirtualizer:

1. `split_flag_product` — a **sound, automatic** dispatch resolver in
   `src/vm/explore.rs` for MBA dispatches that are invariant to undefined flags.
2. `tools/tvm_emu.py` — a **Unicorn concrete oracle** that executes the real VM
   handlers and traces the runtime-dependent remainder the static pass cannot
   recover.

It also states, with evidence, **what is missing from full devirtualization** of
the Tencent ACE modules and why no sound static technique can supply it.

## 1. The flag-product split (sound, automatic)

TVM implements conditional control flow as dispatch arithmetic: a handler mixes
guest flags into a mixed-boolean-arithmetic (MBA) expression that selects the next
virtual program counter and computes the next native handler address. Some of
those flag terms are **don't-cares** — e.g. the auxiliary flag `AF`, which x86
leaves *undefined* after a logical operation. The symbolic folder cannot simplify
them, and the existing `split_two_way` pins only **one** candidate bit at a time,
so a dispatch that mixes several flag bits never folds.

`split_flag_product` closes that gap soundly:

- Collect every subexpression of the dispatch destination whose provable value
  range is exactly `{0,1}` (via known-zero bit analysis). Each such node's domain
  is exhaustive at two values.
- Enumerate the **full product** of those bits (capped at 8 bits = 256 forks).
- For each combination, pin the bits and constant-fold the destination.
- Emit `Terminator::Jump` **only if every combination folds to the same executable
  target**. If any combination fails to fold (another symbolic leaf remains) or
  yields a different target, the attempt is rejected — nothing is guessed.
- The continuation keeps the evaluator **unpinned**, so a later dispatch that
  genuinely depends on those flags still forks.

Soundness: the product is exhaustive over each pinned node's provable domain, and
a combination that does not fold rejects the whole attempt. No reachable value is
missed and no incorrect target is emitted. Two unit tests pin this down
(`flag_product_resolves_multi_bit_invariant_dispatch`,
`flag_product_refuses_argument_dependent_and_conditional`); the full suite is
185 passing.

### Measured effect on ACE: zero additional functions

| Module | VM fns | recovered before | recovered with flag-product |
|--------|--------|------------------|-----------------------------|
| ACE-CORE.sys | 433 | 368 | 368 |
| ACE-BASE.sys | 278 | 265 | 265 |
| ACE-CORE.sys2 | 135 | 104 | 104 |
| ACE-Base64.dll | 1559 | 1220 | 1220 |

The fix is correct and general, but the ACE remainder is **not** flag-gated. The
next section shows what actually gates it.

## 2. What is missing from full devirtualization

The remaining ~448 incomplete functions fail because their VM dispatches depend on
**runtime guest memory values** that static evaluation cannot concretize. This was
proven at the exact symbolic leaf, not inferred.

For the DriverEntry-family dispatch (handler `0x140315d29`, indirect jump at
`0x14028b07a`), pinning all four undefined-flag bits still leaves the destination
dependent on:

```
load32[0x7fffffffd50e]
  -> << 3 -> + 0x140174f09 -> load32 -> ... -> + 0x140000000 -> handler
```

`0x7fffffffd50e` is `0x2892` below the fake-stack base (`0x7ffffffefda0`): it lies
in the **protected function's own stack frame**, i.e. a guest local variable or an
argument-initialized slot. The VM is dispatching on a guest value whose content is
determined at runtime. The flag terms fold away cleanly; this load is the blocker.

Three categories make up the remainder:

1. **Runtime guest-data dispatches (the majority).** The next handler is keyed on a
   guest local/argument loaded from the fake stack (`0x7ffffffefxxx`) or from
   out-of-image runtime buffers (`0x2074b2dcd`, `0x19db3002d`, ...). The value is
   not a bounded flag and not a narrow jump-table index with provable bounds
   (`split_multiway` handles those). It is a full guest value. Enumerating it would
   require knowing every possible runtime value; hardcoding one value emits code
   correct only for that input — **incorrect code**, which is refused.
2. **Exitless traversal loops** (e.g. ACE-BASE `0x14000a1a0`). A linked-list walk
   whose exit edge is runtime-dependent. Excusing the missing exit would emit an
   infinite loop — incorrect.
3. **SSA-scoping defects** (e.g. ACE-BASE `0x140066658`, several sys2 functions).
   `nondominating_params` from the explorer's join-cut; a fix risks emitting
   incorrect code and is deep, not a quick win.

**Conclusion:** full static devirtualization of this remainder is not achievable
soundly. The missing piece is the runtime guest state the dispatches read. Counts
are not inflated and incorrect code is not accepted; the boundary is reported as
it is.

## 3. The dynamic complement: Unicorn concrete oracle

`tools/tvm_emu.py` executes the **real native handlers** directly (TVM handlers are
native x86 in `.tvm0`, so no bytecode interpretation is needed). It maps the PE at
its image base, sets up the fake stack at `0x7ffffffefda0`, binds every IAT slot to
an API stub, auto-maps out-of-image buffers on demand, and runs from a trampoline
with concrete inputs. It records:

- the execution path (VM vs native blocks),
- every indirect dispatch target (cached capstone),
- guest calls into imports (the capability signal),
- runtime buffers touched outside the image,
- a runtime-memory overlay (fake-stack window + buffers).

Dependencies: `unicorn`, `capstone`, `pefile`.

```bash
python tools/tvm_emu.py <pe> <trampoline_va> \
    --sites 0x14028b07a,0x1402bfe4f --steps 10000000 --timeout 120 \
    --out run_dir --trace
```

The batch census driver `tools/batch_emu.py` parses the incomplete-function list
out of `write-devirt` logs and runs the oracle over each function:

```bash
python tools/batch_emu.py --game <ace-folder> --logs <write-devirt-log-folder> --out census
```

### Census of the remainder

Running the oracle over every statically-incomplete function (448 across the four
modules, ~3 min) shows the remainder **does execute concretely**:

- ACE-CORE: 62/65 ran clean, 55 reached a guest return, 1144 distinct dispatch
  targets observed.
- DriverEntry deep run: 9180 blocks, 37 concrete handler targets from the
  bytecode-cursor switch at `0x1402bfe4f` (`jmp rdx`, target = handler base +
  bytecode-derived offset; the cursor `rax` decreases concretely as bytecode is
  consumed).

This is the **dynamic truth** — what the functions actually do under concrete
inputs. It is a trace, not a full static proof: the inputs are synthetic, so it
complements but does not replace static recovery. The per-function census
(dispatch targets, guest calls, runtime buffers) is the deliverable for the
runtime-gated remainder.

### One harness trap worth knowing

The VM's guest-return exit stub restores guest state and ends in an `int3`
placeholder (`... mov rsp,[rsp]; int3`). With synthetic arguments DriverEntry takes
an early error-exit after running its real init; the oracle classifies the exit
stub and records the restored guest `rax`. `RtlPcToFileHeader` must return the image
base **and** write `*BaseAddress`, or the VM's self-PE-parse (`e_lfanew` at
`base+0x3c`) null-derefs and exits early.
