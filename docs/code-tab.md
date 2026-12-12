# Code tab

The Code tab is a browser for the target's address space. It answers a narrow question: which
instructions or memory slots mention this address? The disassembly and hex views exist to give
those hits somewhere to land.

It is not a decompiler. It does not know types, structures, or symbols, and it cannot follow a
pointer that only exists in a register.

## Layout

The left sidebar (42 columns) shows one of three lists:

- **Mappings**: every executable mapping, with its name and start address.
- **References**: instructions found by `f`.
- **Pointers**: memory slots found by `P`.

The right pane shows disassembly, the hex view, or the Analyze report.

Tab moves focus between the sidebar and the right pane. Enter opens the selected mapping,
reference, path, or branch. `u` goes back. Esc stops a running scan, closes the report or hex
view, then steps back through the panes.

## Addresses

Most Code tab prompts accept the same address forms:

- A saved label: `health`, or `health+0x10`.
- A module offset: `game.exe+0x1234`, `libc.so.6+0x2a000`, `[heap]+0x20`.
- A hex address: `0x7ffc8dc5328c`.

A module offset is displayed from the module's lowest mapping. When that base does not resolve
inside the module, the executable segment's load base is tried too, so offsets copied from a
debugger usually work.

`f` also accepts a span: `0x1000..0x1100`, or `health-0x100..health`. A span matches any
reference to an address inside it, which is useful when the labelled address is a field inside a
structure and the code references the structure's base.

## Keys

| Key | Action |
| --- | --- |
| `g` | Go to a label, `module+0x...`, or hex address. |
| `f` | Find instructions that encode an address or span. |
| `P` | Find memory slots that hold a pointer to an address. |
| `o` | Open the selected operand, pointer target, or cursor address in the hex view. |
| Enter | Open the selected mapping/reference/path, follow a direct branch, or follow a code pointer. |
| `u` | Close the report or hex view, undo a jump, leave a list, or return to the sidebar. |
| Esc | Stop a running scan or trace, close the report, close the hex view, then step back. |
| `b` | Show or hide instruction bytes; in the hex view, cycle 8/16/32 bytes per row. |
| `r` | Run the trace, reference scan, or pointer scan again. |
| Left / Right | Move one byte in the hex view. |
| Tab | Switch focus between sidebar and pane. |

The sidebar list uses the usual `j`/`k`, Page Up/Page Down, and Home/End movement. `G` jumps to
the end; `g` is Go To on this tab.

## Analyze

`x` on a scan result or saved row is the one-action path:

- An executable address opens the disassembly at that address.
- A data address opens the hex view and starts a bounded pointer trace.
- If the data slot currently holds a pointer into executable memory, Enter follows it.

Analyze routes by the mapping's permissions, not by the value. A writable mapping that happens
to contain code is treated as data; an executable mapping is disassembled even if it also holds
data.

The trace report replaces the hex pane and uses the full width of the right pane. It shows:

- The target address, its label and type when it is on the saved list, and the current value.
- Direct static references to the target.
- Candidate pointer paths, ordered with proven code references first, then paths with a static
  root, exact before offset, and shorter chains first.
- For each path: the static root, the instruction that references it (if found), each slot and
  the value it holds, the offset from the target, and whether the chain was still stable when
  re-read at the end.

`u` closes the report. Opening a path suspends the report instead of discarding it; `u` brings
it back after the jumps are undone.

### What the trace does

The trace is a bounded breadth-first search backwards from the target:

1. Scan executable memory for instructions that encode the target (or the target's structure
   base, within 0x1000 bytes below it).
2. Scan writable memory for slots holding any address in the current frontier.
3. Repeat for a few levels.
4. Scan for instructions that reference the remaining slots, which are the static roots.

The defaults are deliberately small enough to finish on a large game: depth 4, 2000 slots per
level, 20,000 nodes, 64 paths, and 8-byte alignment. Stack mappings are excluded by default.
A path must end in writable module memory to count as a static root.

If a cap drops candidates, the report says `truncated`. If you stop it with Esc, it says
`cancelled`. If a slot changed while the trace ran, its path is marked `unstable`. A slot is a
candidate, not proof: the process may write it later, or the real pointer may be computed at
runtime.

## Reference scan (`f`)

The reference scan decodes every executable mapping and keeps instructions whose operands encode
the requested address or span. It matches:

- RIP-relative memory operands.
- Absolute memory operands with no base register.
- Base-less indexed operands such as `mov eax, [rax*4+0x404040]`. These are marked `idx`,
  because the displacement is the table base and the selected entry is chosen at runtime.
- Immediates.
- Direct call and jump targets.

It does not match `[base+index*scale+disp]`, because the displacement is not an address. It also
cannot see an address that is computed in a register, stored in a heap object, or read from a
structure at runtime.

Only bytes that were actually read count. Unreadable pages are skipped rather than decoded from
garbage. Results are capped at 5000 and the list reports when a cap made it partial.

## Pointer scan (`P`)

The pointer scan reads writable memory and keeps 8-byte slots whose value is the target or
anywhere in the 0x1000 bytes below it. The window catches a pointer to a structure base when the
labelled address is a field inside that structure.

Exact pointers are listed first, then the closest interior ones. Results are capped at 5000.
Read-only mappings are skipped because a live pointer is written by the process. A pointer that
only exists in a register cannot be found this way.

Enter on a pointer slot runs a reference scan for the slot. Esc unwinds the chain of pointer
lists. The sidebar title shows the current hop count.

## Hex view

`o` opens the hex view at the selected operand, pointer target, or cursor. Each row shows the
address, hex bytes, and printable ASCII. Unreadable bytes stay `??` and `?` instead of being
invented.

- Left/Right move one byte.
- `b` cycles 8, 16, and 32 bytes per row.
- Enter follows the 8-byte value at the cursor when it points into executable memory.
- `f` searches for code references to the cursor address.
- `P` searches for pointers to the cursor address.

A hex pane opened by a real jump is owned by that jump: the first `u` undoes the jump. A hex
pane opened directly with `o` only closes. Reloading a pane keeps its jump ownership, so a
refresh does not silently turn a jump destination into a fresh view.

## Maps and process identity

Mappings are re-read periodically while the Code tab is visible, and on the first Code action.
A changed map table invalidates cached scans and displayed results, because their addresses
describe an older image.

The Code read handle is opened between two map reads and the snapshot is accepted only when both
reads agree. This keeps the descriptor and the map table on the same address space across an
`exec`. If the table keeps changing, the snapshot is withdrawn instead of being shown as fact.

Code workers re-check the process start time before opening `/proc/<pid>/mem`, so a recycled PID
is rejected. A changed or unreadable map table also cancels in-flight Code scans, freeing their
job slots. The writable handle used by saved values is deliberately not rebound after an exec:
an old absolute address must not start writing into a new image.

A retained code or hex window is re-read after a map change. If its bytes or readability flags
no longer match memory, the window is dropped. An unchanged map record does not prove that
self-modifying or JIT code left the pages alone.

## Limits

- x86-64 only. 32-bit and WoW64 are out of scope.
- No symbols, types, structures, or decompilation.
- Static scans see encoded operands and stored pointers, not runtime register values.
- Heap and stack addresses usually have no direct instruction references; use `P` or Analyze.
- Caps and cancellation are reported, but they still mean the list is partial.
