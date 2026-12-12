# Replayable function fixtures

Win2Win's low-level `--diff-function` runner accepts an instruction entry, CPU
registers, memory initialization, return sentinel, instruction budget, and
deterministic call stubs. `win2win-function-replay` runs the same cases with a
checked and an optimized runner, then compares each against a saved reference.
Every case starts a fresh process so scratch mappings and hooks cannot leak
between cases. The JSON report names the first divergence in each runner and
includes the exact guest address of a mismatched memory byte.

## Reproduce the object-method example

From the Win2Win checkout, with a built host tool and a configured C++ toolchain:

```text
cargo run --manifest-path tools/function-replay/Cargo.toml --example object_pe -- object-method.exe
win2win project object-method.exe checked --seed 0x401020 --seed 0x401040
win2win project object-method.exe optimized --seed 0x401020 --seed 0x401040 --function-lift --fast-codegen
cmake -S checked -B checked/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DWIN2WIN_SOURCE=PATH_TO_WIN2WIN
cmake -S optimized -B optimized/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DWIN2WIN_SOURCE=PATH_TO_WIN2WIN
cmake --build checked/build --target recompiled_program
cmake --build optimized/build --target recompiled_program
cargo run --manifest-path tools/function-replay/Cargo.toml -- --fixture tools/function-replay/fixtures/object-method.spec --reference tools/function-replay/fixtures/object-method.expected.json --image object-method.exe --checked "checked/build/object-method Recompiled.exe" --optimized "optimized/build/object-method Recompiled.exe"
```

The reference was captured with Unicorn running the original synthetic PE32.
The first case passes a receiver in ECX. The caller reads vtable slot 1, and the
method adds the stack argument 7 to the object's field 5 and stores 12. The
callee at `0x401040` returns 32 and removes one 32-bit stack argument. Unicorn
executes the leaf and Win2Win models it with the fixture's `stub` directive.
The caller returns 44 and the reference checks registers, selected arithmetic
flags, the object write, and the stack writes. The second case sends the same
entry an unmapped receiver and checks the fault address, faulting EIP, registers,
and unchanged stack bytes.

## Fixture inputs

Separate cases with `---`. Numeric values use decimal or `0x` hexadecimal.
The guest image and any `--module` images provide their normal PE mappings.
`mem` initializes byte ranges and maps scratch pages with read/write access.

| Directive | Operands |
| --- | --- |
| `entry` | Guest virtual address |
| `sentinel` | Return PC held in the initial stack |
| `budget` | Maximum guest instructions |
| `regs` | EAX ECX EDX EBX ESP EBP ESI EDI EFLAGS MXCSR |
| `xmm0` through `xmm7` | 16 bytes in memory-order hexadecimal |
| `mem` | Guest address and hexadecimal bytes |
| `dump` | Address and byte length |
| `stub` | Guest callee address, EAX return value, number of stack words popped, and optional number of stack words to capture |

Supply a reference document with schema `win2win.function-reference.v1`, the
lowercase `image_sha256`, an ordered `module_sha256` array, and a `cases` array.
Cases require numeric `entry` and `eip`, Boolean `ok`, eight `regs`, and ordered
`dumps` with `address` and hexadecimal `hex`. For a fault, also include
`fault_kind` and `fault_address`. Optional state fields are `xmm`, `st`,
`mxcsr`, and `fsw`. Use `flags` together with `flags_mask` to compare
architecturally defined bits. JSON reports exit with 0 for a match and 1 for a
divergence. Input or runner failures exit with 2.

When the optional stack word count is set, including zero, the runner records
the modeled call target, return address, ESP, ECX, EDX and the selected 32-bit
stack words in call order. The optional `stub_calls` reference array checks
these records using the fields `target`, `return_address`, `esp`, `ecx`, `edx`
and `args`. An empty array asserts that no traced stub call occurred.

Modeled calls use deterministic return and stack effects. The runner
reports guest faults at the instruction boundary. Windows exception handler
dispatch and performance attribution require separate fixtures.

## Run a suite

Pass a local JSON manifest with --suite instead of the single-fixture arguments.
Paths are relative to the manifest. Each entry retains its own image and ordered
module hash checks. The result reports per-fixture divergences and input or runner
errors, and a failed entry does not prevent later fixtures from running.

    {
      "schema": "win2win.function-suite.v1",
      "cases": [
        {
          "name": "object method",
          "fixture": "object-method.spec",
          "reference": "object-method.expected.json",
          "image": "object-method.exe",
          "checked": "checked/object-method Recompiled.exe",
          "optimized": "optimized/object-method Recompiled.exe"
        }
      ]
    }

Use the optional modules array for module inputs. Keep game binaries, game
fixture data, and generated runners outside the repository.

A memory fault reference may include fault_access with value read, write,
or execute. This checks the access attempted at the faulting instruction.
The field is optional for older references.
