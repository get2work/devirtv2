# int 29h (__fastfail) recovery fix

One change on top of upstream tvm-devirt (base `79e7584`): `src/ir/lift.rs`
now treats `int 29h` as a noreturn trap instead of giving up on the block.

## Why

TVM-virtualized functions include MSVC failure paths (/GS cookie check, CFG
violations, range-check failures) that compile to `int 29h` (`__fastfail`).
Upstream's `is_boxable` excludes `Mnemonic::Int` as "control flow that would
take us somewhere unknown", so the lifter returned `Stop::Unsupported` and the
whole function was marked incomplete.

`int 29h` is a **noreturn trap**, not an unknown transfer. The fix adds a
`M::Int if inst.immediate8() == 0x29` arm that boxes the instruction (so the
recovered code ends with the real `int 29h` bytes) and stops the block through
the existing `Stop::NoReturn` path.

## Measured effect (Silver Palace ACE binaries)

| Binary | upstream retargeted | with fix |
|--------|--------------------|----------|
| ACE-CORE.sys | 342/433 | **368/433 (+26)** |
| ACE-BASE.sys | 265/278 | 265/278 (unchanged) |
| ACE-CORE.sys2 | 104/135 | 104/135 (unchanged) |
| ACE-Base64.dll | 1220/1559 | 1220/1559 (unchanged) |

Sample: CORE `0x140005ab0` went from 1 unresolved block
("unsupported at 0x1401e5139: int 29h") to 0 unresolved. All 183 unit tests pass.

## Scope / honest limits

This recovers only functions whose **sole** unresolved blocks were `int 29h`
traps. It does **not** recover ACE-CORE.sys's DriverEntry (`0x140012bf0`): its 7
unresolved blocks are dispatch-folding failures whose destinations read
runtime-populated memory (VM context tables on the stack, and an out-of-image
buffer at `0x2074b2dcd`). Both the concrete and symbolic recovery passes fail on
them, so they are genuine runtime-data dependencies, not a lifter bug. They need
dynamic analysis, not a static fix.

## Build

```bash
cargo build --release
cargo test   # 183 tests
```
