# gtavi-offsets-dumper

Fast, multi-threaded static PE & live-process offset/native dumper for GTA VI (`game_scarlett_master.exe`, PC runtime `victory.exe`).

## Features

- **Ultra-fast parallel static PE analysis (~0.5s)**:
  - Parses PE64 headers (`TimeDateStamp`, `SizeOfImage`, `PreferredBase`, sections, `.pdata`, IAT import slots).
  - Resolves functions, globals, and runtime patch sites across all CPU cores using wildcarded AOB signatures and x86-64 RIP-relative decoding.
  - Auto-extracts all unique **RAGE script command handlers** (~6,800+ natives) directly from `.pdata` + self-identifying `movabs reg, imm64` instructions, and labels known natives by name.
  - Exports structured **`offsets.txt`**, **`offsets.json`**, **`offsets.rs`**, **`offsets.hpp`**, **`natives.txt`**, and **`natives.json`**.
- **Live process inspection (`--live`)**:
  - Attaches read-only to running `victory-opt.exe` / `victory.exe` / `game_scarlett_master.exe` processes.
  - Locates ASLR image base and inspects live entity pools (`PED_POOL`, `VEHICLE_POOL`, `OBJECT_POOL`, `VEHICLE_MODEL_POOL`) and running `GtaThread` script threads.
  - Multi-threaded region scanner with zero per-chunk heap allocation for code-pointer runs (vtables), `(value, handler)` pair tables, native registration blocks, and 32-bit RVA tables.
- **Reverse-engineering utilities**:
  - Live wildcard AOB scan: `gtavi-offsets-dumper aob "48 8B 05 ?? ?? ?? ??"`
  - Value scanner: `find <i32>`, `next <i32>`, `set <0xaddr> <i32>`

## Build

```powershell
cargo build --release
```

## Usage

```powershell
# Static dump from game executable (writes dumps/offsets.{txt,json,rs,hpp} & natives.{txt,json})
.\target\release\gtavi-offsets-dumper.exe --exe "C:\path\to\game_scarlett_master.exe" --out dumps

# Static dump + live process pool/thread/table inspection
.\target\release\gtavi-offsets-dumper.exe --exe "C:\path\to\game_scarlett_master.exe" --live

# Live AOB scan inside running game
.\target\release\gtavi-offsets-dumper.exe aob "48 8B 05 ?? ?? ?? ??"
```

## License

GPL-3.0-or-later
