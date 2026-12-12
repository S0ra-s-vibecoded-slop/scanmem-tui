# scanmem-tui

A terminal frontend for [scanmem](https://github.com/scanmem/scanmem). It keeps scanmem's value
scanner and puts a TUI around it: results and saved addresses side by side, freeze checkboxes, a
Lua scripting tab, and a code browser for finding what reads or writes an address.

**Linux x86_64 only**. Native processes are the main target; Wine/Proton games work too. 32-bit and
WoW64 processes are not supported.

## Preview

| Memory tab                   | Scripts tab                   |
| ---------------------------- | ----------------------------- |
| ![](docs/img/memory_tab.png) | ![](docs/img/scripts_tab.png) |

| Code tab / Analyze report             | Hex view                        |
| ------------------------------------- | ------------------------------- |
| ![](docs/img/code_analyze_report.png) | ![](docs/img/code_hex_view.png) |

## Features

### Memory

- Pick a process by name or PID (`p`), or pass a PID on the command line.
- Scan for a value, then narrow with `> N`, `< N`, `=`, `!=`, `+`, `-`, or a new value.
  `snapshot` starts a scan without an initial value.
- Results and saved addresses live side by side. Save a result with `a`, or add an address by
  hand with `A` (`label+0x10`, `0xaddr-0x1140 f64`, ...).
- Change types, write values, and freeze them with a checkbox. Frozen values are re-written on a
  timer (`--freeze-ms`, 50 ms by default).
- Labels make addresses reusable in scans, gotos, scripts, and pointer searches.
- `range <label|address> <offset>` limits later scans to a window around an address. Inside a
  range the built-in scanner does the searching, because scanmem's CLI can only search whole
  regions.

### Scripts

- A small Lua tab for reading and writing memory while the game runs.
- Import files or folders, create a script from a template, edit it in `$EDITOR`, and start or
  stop it with Space.
- Scripts get `on_start`, `on_tick(dt_ms)`, and `on_stop`, a per-callback time budget, and
  automatic disable after repeated errors.
- The default sandbox hides `load`, `dofile`, `require`, and the dangerous parts of `os`.
  `--lua-full` gives the full standard library.

### Code

- Browse executable mappings and disassemble them with iced-x86.
- `f` finds instructions that encode an address: RIP-relative operands, absolute operands,
  indexed table bases, immediates, and direct branches.
- `P` finds memory slots that hold a pointer to an address, including pointers to the 0x1000
  bytes before it.
- `o` opens a hex view; `b` switches between 8, 16, and 32 bytes per row; unreadable bytes show
  as `??`.
- `x` on a result or saved row is Analyze: executable addresses disassemble, data addresses open
  the hex view and start a bounded pointer trace.
- The trace report ranks candidate pointer chains, shows the code that references a static root,
  and reports caps, cancellation, and unstable slots.
- `g` jumps to a label, `module+0x...`, or a hex address. `u` walks back.

### Stats

- CPU, GPU, and memory of the attached process in the bottom title bar.
- GPU usage comes from NVML on NVIDIA, or the kernel's DRM `fdinfo` counters on amdgpu, i915,
  and xe. Unknown sources show `n/a`, not 0%.

## Install

You need Rust and a working `scanmem` binary.

```sh
cargo install --git https://github.com/s0ra-s-vibecoded-slop/scanmem-tui
```

Make sure `~/.cargo/bin/` is in your `$PATH`.

scanmem needs ptrace access to the target. Run the TUI as root, or as the same user with
`kernel.yama.ptrace_scope=0`.

## Usage

```text
scanmem-tui [OPTIONS] [PID]
```

| Option                | Description                                                                                              |
| --------------------- | -------------------------------------------------------------------------------------------------------- |
| `-p, --pid <PID>`     | Attach to this process on startup.                                                                       |
| `[PID]`               | Same as `--pid`.                                                                                         |
| `--scanmem <PATH>`    | scanmem binary to run. Defaults to `scanmem`; also reads `$SCANMEM`.                                     |
| `--freeze-ms <MS>`    | Freeze interval, and the Lua `on_tick` interval. Default 50, minimum 10.                                 |
| `--type <TYPE>`       | Initial scan type: `int8`, `int16`, `int32`, `int64`, `float32`, `float64`. Default `int32`.             |
| `--scripts-dir <DIR>` | Load this scripts folder at startup and create new scripts there. Also reads `$SCANMEM_TUI_SCRIPTS_DIR`. |
| `--lua-full`          | Give scripts the full Lua standard library. Also reads `$SCANMEM_TUI_LUA_FULL`.                          |

Press `?` or `F1` for the key list. The same bindings are shown in the hint bar under the panes.

## Documentation

- [Code tab](docs/code-tab.md): mappings, references, pointer scans, the hex view, and how the
  Analyze trace works.
- [Lua API](docs/lua-api.md): script lifecycle, `mem`, handles, types, and the sandbox.

## Limitations

- x86-64 Linux native processes and Wine PE processes only. 32-bit and WoW64 are out of scope.
- The Code tab is a browser, not a decompiler. It decodes instructions and follows stored
  pointers; it does not reconstruct C.
- A reference or pointer hit is a static candidate, not proof. A pointer computed in a register,
  or written after the snapshot, cannot be followed.
- Lists are capped (2000 scan results, 5000 references, 5000 pointers, 1,000,000 stored range
  matches), and the UI says when a cap or a cancellation made a list partial.
- Symbols and a decompiler handoff are not implemented.

## License

GPL-3.0. See [LICENSE](LICENSE).
