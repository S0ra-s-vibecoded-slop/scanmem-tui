# Lua API

The Scripts tab runs small Lua scripts against the attached process. Scripts can read and write
memory, use saved labels, and ask the freezer to hold a value.

This is not a general automation API. A script cannot scan for values, disassemble memory, or
open new processes.

## Script files

- `--scripts-dir <DIR>` loads every top-level `.lua` file in that folder at startup and creates
  new scripts there. Without the flag, the folder is `$XDG_CACHE_HOME/scanmem-tui/scripts`
  (`~/.cache/scanmem-tui/scripts` by default), and it is not auto-loaded.
- `i` imports a `.lua` file, or every `.lua` directly inside a folder. Imported files are used
  in place, so edits outside the TUI show up when the script is reloaded.
- `n` creates a script from a small template. Paths are relative to the scripts folder; `..` and
  absolute paths are rejected.
- `Enter` edits the selected script in `$EDITOR` (`vi` when it is unset).
- `r` re-reads the file and restarts the script if it was running.
- `d` removes the script from the list but leaves the file on disk. `D` deletes the file, but only
  when it is inside the scripts folder.
- Space starts or stops the selected script. Scripts start off.

When the TUI runs under `sudo`, files it creates are given to the invoking user.

## Lifecycle

Each enabled script gets its own Lua state. The states live on one engine thread, so a slow
script can stall other scripts but not the UI.

On enable, the whole file runs once. Then:

- `on_start()` is called, if defined.
- `on_tick(dt_ms)` is called at the same interval as the freezer, every `--freeze-ms`
  milliseconds (50 by default). `dt_ms` is the time since that script's previous tick.
- `on_stop()` is called when the script is stopped, reloaded, or the engine shuts down.

```lua
on_start = function()
    print("script started")
end

on_tick = function(dt_ms)
    -- runs every --freeze-ms milliseconds
end

on_stop = function()
    print("script stopped")
end
```

`print` writes to the script's log pane, not to stdout. It accepts multiple values and separates
them with tabs.

## Errors and budgets

- Every callback has a 20 ms time budget. A script that runs too long is disabled immediately.
- A normal runtime error is logged and counted. Five consecutive errors disable the script; a
  clean tick resets the count.
- API mistakes such as an unknown label, an unknown type, or a raw address without a type are
  hard errors. They disable the script even if `pcall` catches them.
- A script cannot outlive its process. When the target goes away, running scripts are stopped.

## Sandbox

The default profile removes:

- `dofile`, `loadfile`, `load`, and `require`.
- `os.execute`, `os.exit`, `os.getenv`, `os.remove`, `os.rename`, `os.tmpname`, and
  `os.setlocale`.

`--lua-full` (or `$SCANMEM_TUI_LUA_FULL`) keeps the full standard library. Only use it with
scripts you trust.

## The `mem` table

### `mem:get(target [, type])`

Returns a handle to a typed window into memory.

`target` can be:

- A saved label: `"health"`.
- A label plus offsets: `"health+0x10"`, `"health-4"`.
- A raw address: `0x140902b8a`, `"0x140902b8a"`.

A label carries its saved type. A raw address needs a type as the second argument:

```lua
local hp = mem:get("health")
local speed = mem:get("player+0x20", "f32")
local raw = mem:get(0x7ffc8dc5328c, "i32")
```

Labels are matched case-insensitively. Offsets may be hex (`0x10`) or decimal.

### Handles

A handle has two fields:

- `addr`: the absolute address.
- `ty`: the type name, such as `"int32"` or `"float32"`.

And four methods:

- `:read([type])` reads the value. The handle's type is used unless another one is given.
- `:write(value [, type])` writes the value. Integers accept the signed range plus the unsigned
  spelling, the same as the scan prompt. Floats need a number or a numeric string.
- `:offset(n)` returns a new handle at `addr + n`, keeping the type.
- `:type(name)` returns a new handle with a different type.

```lua
local hp = mem:get("health")
print(hp.addr, hp.ty, hp:read())

hp:write(100)

local speed = hp:offset(4):type("f32")
print(speed:read())
```

Writing through a handle whose label is frozen logs a warning: the freezer will write over the
value on its next pass.

### `mem:freeze(label, value)`

Ticks the freeze checkbox for a saved label and sets its value. The label's type is used.

```lua
mem:freeze("ammo", 999)
```

### `mem:unfreeze(label)`

Unticks the freeze checkbox.

```lua
mem:unfreeze("ammo")
```

Both functions require a label that is currently on the saved list. They do not create saved
addresses.

## Types

| Name | Aliases | Size |
| --- | --- | --- |
| `int8` | `i8`, `byte` | 1 byte |
| `int16` | `i16`, `short` | 2 bytes |
| `int32` | `i32`, `int` | 4 bytes |
| `int64` | `i64`, `long` | 8 bytes |
| `float32` | `f32`, `float` | 4 bytes |
| `float64` | `f64`, `double` | 8 bytes |

Type names are case-insensitive. Integers are returned as Lua integers, floats as Lua numbers.

## Example

Hold health above 10 while the script is running, and freeze ammo on start:

```lua
on_start = function()
    mem:freeze("ammo", 999)
end

on_tick = function(dt_ms)
    local hp = mem:get("health")
    if hp:read() < 10 then
        hp:write(100)
    end
end

on_stop = function()
    mem:unfreeze("ammo")
end
```

If `health` is a field inside a structure, save the structure's base as a label and offset from
it:

```lua
local hp = mem:get("player"):offset(0x10):type("i32")
```
