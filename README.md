# gtavi-offsets-dumper

Fast, multi-threaded static PE & live-process offset/native dumper for GTA VI (`game_scarlett_master.exe`).  
Works across **every compatibility layer, loader, and build** (`Victory`, `ScarlettPort`, `ProjectReCity`/`gta6rt.exe`, `XSEmu`, `xcl`, `kelvaroq`, `swaveport`, `VItoriaBr`, `Xbox2Windows`, custom manual mappers, or native `game_scarlett_master.exe`).

## Features

- **Ultra-fast parallel static PE analysis**:
  - Parses PE64 headers (`TimeDateStamp`, `SizeOfImage`, `PreferredBase`, sections, `.pdata`, IAT import slots).
  - Resolves functions, globals, and runtime patch sites across all CPU cores using **fully wildcarded** AOB signatures (`??`), x86-64 RIP-relative decoding, and indirect call-following (`FollowCallRipRel32`) so signatures stay resilient across builds.
  - Auto-extracts all unique **RAGE script command handlers** (~6,800+ natives) directly from `.pdata` + self-identifying `movabs reg, imm64` instructions, and labels known natives by name.
  - Exports structured **`offsets.txt`**, **`offsets.json`**, **`offsets.rs`**, **`offsets.hpp`**, **`natives.txt`**, and **`natives.json`** (including `runtime_va(image_base, rva)` helpers).
- **Build-agnostic live process inspection (`--live`, `--list-procs`)**:
  - Automatically discovers ANY running process hosting `game_scarlett_master.exe` — no hardcoded launcher name required.
  - Locates `image_base` cleanly whether the runner uses the OS PE loader (`MEM_IMAGE`), section views (`MEM_MAPPED`), or manual `VirtualAlloc` mapping (`MEM_PRIVATE`).
  - Dumps live entity pools (`PED_POOL`, `VEHICLE_POOL`, `OBJECT_POOL`, `BUILDING_POOL`, `VEHICLE_MODEL_POOL`), `GtaThread` script threads, live runtime virtual addresses (`image_base + RVA`), vtables, pair tables, native registration blocks, and 32-bit RVA tables.
- **Reverse-engineering utilities**:
  - Live wildcard AOB scan: `gtavi-offsets-dumper aob "48 8B 05 ?? ?? ?? ??" [--proc <name>] [--pid <pid>]`
  - Value scanner: `find <i32>`, `next <i32>`, `set <0xaddr> <i32> [--proc <name>] [--pid <pid>]`

## Build

```powershell
cargo build --release
```

## Usage

```powershell
# Static dump from game_scarlett_master.exe (or auto-detects from CWD, parents, GTAVI_EXE, or running builds)
.\target\release\gtavi-offsets-dumper.exe --exe "C:\path\to\game_scarlett_master.exe" --out dumps

# List all active builds / processes with game_scarlett_master.exe mapped in memory
.\target\release\gtavi-offsets-dumper.exe --list-procs

# Static dump + live process inspection on ANY active compatibility layer / build
.\target\release\gtavi-offsets-dumper.exe --live

# Target a specific host build or PID explicitly
.\target\release\gtavi-offsets-dumper.exe --live --proc gta6rt
.\target\release\gtavi-offsets-dumper.exe --live --pid 12345

# Live AOB scan inside running game (auto-detects build or accepts --proc / --pid)
.\target\release\gtavi-offsets-dumper.exe aob "48 8B 05 ?? ?? ?? ??"
```

## License

GPL-3.0-or-later
