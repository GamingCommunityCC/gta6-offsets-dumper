use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::thread;
use std::time::Instant;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_GUARD,
    PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

use crate::pattern::CompiledPattern;
use crate::pe::PeImage;

const GHIDRA_BASE: u64 = 0x1_4000_0000;
const CHUNK_SIZE: usize = 16 << 20;

#[derive(Clone, Copy)]
pub struct Process(pub usize);

impl Process {
    pub fn open_by_pid(pid: u32, write: bool) -> Result<Self, String> {
        let access = PROCESS_QUERY_INFORMATION
            | PROCESS_VM_READ
            | if write {
                PROCESS_VM_WRITE | PROCESS_VM_OPERATION
            } else {
                0
            };
        // SAFETY: OS validates PID and returns a process handle or null.
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(format!("could not open pid {pid}"));
        }
        Ok(Self(handle as usize))
    }

    pub fn close(self) {
        // SAFETY: owned handle opened by OpenProcess.
        unsafe { CloseHandle(self.0 as _) };
    }

    pub fn read(self, at: u64, buf: &mut [u8]) -> usize {
        let mut got = 0usize;
        // SAFETY: ReadProcessMemory copies from target process into owned `buf`.
        unsafe {
            ReadProcessMemory(
                self.0 as _,
                at as *const c_void,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut got,
            );
        }
        got
    }

    pub fn read_val<T: Copy + Default>(self, at: u64) -> Option<T> {
        let mut val = T::default();
        let mut got = 0usize;
        // SAFETY: stack buffer of `size_of::<T>()` bytes.
        let ok = unsafe {
            ReadProcessMemory(
                self.0 as _,
                at as *const c_void,
                (&raw mut val).cast(),
                size_of::<T>(),
                &mut got,
            )
        };
        (ok != 0 && got == size_of::<T>()).then_some(val)
    }

    pub fn write_bytes(self, at: u64, data: &[u8]) -> usize {
        let mut written = 0usize;
        // SAFETY: caller explicitly requested a write tool action.
        unsafe {
            WriteProcessMemory(
                self.0 as _,
                at as *const c_void,
                data.as_ptr().cast(),
                data.len(),
                &mut written,
            );
        }
        written
    }

    pub fn regions(self) -> Vec<(u64, u64, bool, u32)> {
        let mut out = Vec::new();
        let mut at = 0u64;
        loop {
            // SAFETY: zeroed MEMORY_BASIC_INFORMATION filled by VirtualQueryEx.
            let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let n = unsafe {
                VirtualQueryEx(
                    self.0 as _,
                    at as *const c_void,
                    &mut m,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if n == 0 {
                break;
            }
            let (base, size) = (m.BaseAddress as u64, m.RegionSize as u64);
            if m.State == MEM_COMMIT && (m.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 && m.Protect != 0 {
                out.push((base, size, m.Type == MEM_IMAGE, m.Protect));
            }
            at = base.saturating_add(size);
            if at == 0 || at >= 0x7FFF_FFFF_FFFF {
                break;
            }
        }
        out
    }
}

pub fn find_pid(names: &[&str]) -> Option<(u32, String)> {
    // SAFETY: Toolhelp process snapshot closed before return.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
            let proc_name = String::from_utf16_lossy(&e.szExeFile[..len]);
            if names.iter().any(|n| proc_name.eq_ignore_ascii_case(n)) {
                CloseHandle(snap);
                return Some((e.th32ProcessID, proc_name));
            }
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
        None
    }
}

pub fn locate_image_base(p: Process, pe: &PeImage<'_>, regions: &[(u64, u64, bool, u32)]) -> Option<u64> {
    let text = pe.section(".text")?;
    let probe_rva = text.virtual_address + 0x10_0000;
    let probe = pe.slice_rva(probe_rva, 32)?;

    let mut buf = [0u8; 32];
    for &(base, size, image, _) in regions {
        if !image || size < (probe_rva as u64) + 32 {
            continue;
        }
        for cand in [base, base.wrapping_sub(0x1000)] {
            if p.read(cand + probe_rva as u64, &mut buf) == 32 && buf == probe {
                return Some(cand);
            }
        }
    }

    let mut chunk = vec![0u8; CHUNK_SIZE];
    for &(base, size, image, _) in regions {
        if !image {
            continue;
        }
        let n = p.read(base, &mut chunk[..size.min(CHUNK_SIZE as u64) as usize]);
        if let Some(i) = chunk[..n].windows(32).position(|w| w == probe) {
            return Some(base + i as u64 - probe_rva as u64);
        }
    }
    None
}

#[derive(Default)]
struct ScanFound {
    runs: Vec<(u64, usize)>,
    pairs: Vec<(u64, usize)>,
    offsets: Vec<(u64, usize)>,
}

fn scan_regions(
    p: Process,
    regions: &[(u64, u64)],
    lo: u64,
    hi: u64,
    rva_range: (u32, u32),
) -> ScanFound {
    let mut found = ScanFound::default();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let in_code = |v: u64| (lo..hi).contains(&v);
    let in_rva = |w: u32| (rva_range.0..rva_range.1).contains(&w);

    for &(base, size) in regions {
        let mut off = 0u64;
        while off < size {
            let want = (size - off).min(CHUNK_SIZE as u64) as usize;
            let n = p.read(base + off, &mut buf[..want]);
            let aligned = n / 8 * 8;
            if aligned < 8 {
                break;
            }
            let slice = &buf[..aligned];

            // Consecutive 64-bit code pointer runs (vtables, native tables, 7-handler registration blocks).
            let qwords = aligned / 8;
            let mut run = 0usize;
            for i in 0..qwords {
                let v = u64::from_le_bytes(slice[i * 8..i * 8 + 8].try_into().unwrap());
                if in_code(v) {
                    run += 1;
                } else {
                    if run >= 7 {
                        found.runs.push((base + off + ((i - run) * 8) as u64, run));
                    }
                    run = 0;
                }
            }
            if run >= 7 {
                found.runs.push((base + off + ((qwords - run) * 8) as u64, run));
            }

            // Pair tables: (value, code_ptr), stride 16.
            for parity in 0..2 {
                let mut pairs = 0usize;
                let mut i = 1 + parity;
                while i < qwords {
                    let v1 = u64::from_le_bytes(slice[i * 8..i * 8 + 8].try_into().unwrap());
                    let v0 = u64::from_le_bytes(slice[(i - 1) * 8..i * 8].try_into().unwrap());
                    if in_code(v1) && !in_code(v0) && v0 != 0 {
                        pairs += 1;
                    } else {
                        if pairs >= 64 {
                            found.pairs.push((base + off + ((i - pairs * 2) * 8) as u64, pairs));
                        }
                        pairs = 0;
                    }
                    i += 2;
                }
                if pairs >= 64 {
                    found.pairs.push((base + off + ((qwords - pairs * 2) * 8) as u64, pairs));
                }
            }

            // 16-byte aligned runs of 32-bit .text RVAs.
            let dwords = aligned / 4;
            for stride in [1usize, 2, 4] {
                let mut count = 0usize;
                let mut i = 0usize;
                while i < dwords {
                    let w = u32::from_le_bytes(slice[i * 4..i * 4 + 4].try_into().unwrap());
                    if in_rva(w) {
                        count += 1;
                    } else {
                        if count >= 256 {
                            let idx = i - count * stride;
                            found.offsets.push((base + off + (idx * 4) as u64, count * 10 + stride));
                        }
                        count = 0;
                    }
                    i += stride;
                }
            }

            off += n as u64;
        }
    }
    found
}

pub fn run_live_dump(
    pe: &PeImage<'_>,
    resolved: &HashMap<&str, u32>,
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
) -> Result<String, String> {
    let (pid, proc_name) = match explicit_pid {
        Some(pid) => (pid, format!("pid {pid}")),
        None => {
            let candidates: Vec<&str> = match proc_filter {
                Some(n) => vec![n],
                None => vec!["victory-opt.exe", "victory.exe", "game_scarlett_master.exe"],
            };
            find_pid(&candidates)
                .ok_or_else(|| format!("none of {:?} is currently running", candidates))?
        }
    };

    let p = Process::open_by_pid(pid, false)?;
    let regions = p.regions();
    let image_base = locate_image_base(p, pe, &regions).ok_or_else(|| {
        p.close();
        "could not locate game .text image in process".to_owned()
    })?;

    let text = pe.section(".text").ok_or("missing .text")?;
    let (lo, hi) = (
        image_base + text.virtual_address as u64,
        image_base + text.virtual_address as u64 + text.virtual_size as u64,
    );
    let ghidra = |v: u64| v.wrapping_sub(image_base).wrapping_add(GHIDRA_BASE);

    let mut report = String::new();
    macro_rules! line {
        ($($t:tt)*) => {{
            let s = format!($($t)*);
            report.push_str(&s);
            report.push('\n');
        }};
    }

    line!("=== LIVE PROCESS DUMP ({proc_name}, pid={pid}) ===");
    line!("image_base = {image_base:#018x} (Ghidra base {GHIDRA_BASE:#x}), .text = {lo:#x}..{hi:#x}");

    // Live Pool & Thread inspection from statically resolved globals.
    line!("\n[Live Pools]");
    for name in ["PED_POOL", "VEHICLE_POOL", "OBJECT_POOL", "BUILDING_POOL", "VEHICLE_MODEL_POOL"] {
        if let Some(&rva) = resolved.get(name) {
            if let Some(pool_ptr) = p.read_val::<u64>(image_base + rva as u64).filter(|&x| x > 0x10000) {
                let stride = p.read_val::<i32>(pool_ptr + 8).unwrap_or(0);
                let cap = p.read_val::<u32>(pool_ptr + 12).unwrap_or(0);
                let mask = p.read_val::<u32>(pool_ptr + 0x30).unwrap_or(0);
                line!("  {name:20} @ {pool_ptr:#018x}  cap={cap:<6} stride={stride:#x} live_mask={mask:#x}");
            }
        }
    }

    if let (Some(&cnt_rva), Some(&tbl_rva)) = (resolved.get("SCRIPT_THREAD_COUNT"), resolved.get("SCRIPT_THREADS")) {
        let count = p.read_val::<u16>(image_base + cnt_rva as u64).unwrap_or(0).min(1024);
        let tbl = p.read_val::<u64>(image_base + tbl_rva as u64).unwrap_or(0);
        if tbl > 0x10000 && count > 0 {
            line!("\n[Live Script Threads ({count})]");
            for i in 0..count as u64 {
                let thr = p.read_val::<u64>(tbl + i * 8).unwrap_or(0);
                if thr < 0x10000 {
                    continue;
                }
                let id = p.read_val::<u32>(thr + 840).unwrap_or(0);
                let state = p.read_val::<u8>(thr + 836).unwrap_or(0);
                let name_hash = p.read_val::<u32>(thr + 0x2B8).unwrap_or(0);
                let prog = p.read_val::<u64>(thr + 624).unwrap_or(0);
                let statics_sz = if prog > 0x10000 {
                    p.read_val::<u32>(prog + 280).unwrap_or(0)
                } else {
                    0
                };
                if id != 0 {
                    line!("  slot={i:<3} id={id:<4} state={state} hash={name_hash:#010x} statics_bytes={statics_sz}");
                }
            }
        }
    }

    // Parallel memory scan for tables & native registration blocks.
    let heap: Vec<(u64, u64)> = regions
        .iter()
        .filter(|&&(base, size, is_img, _)| {
            !is_img || (base >= image_base && base < image_base + pe.size_of_image as u64 && !(base < hi && base + size > lo))
        })
        .map(|&(b, s, _, _)| (b, s))
        .collect();
    let total_bytes: u64 = heap.iter().map(|r| r.1).sum();
    let started = Instant::now();
    let threads = thread::available_parallelism().map_or(8, |n| n.get()).max(1);
    let mut parts = vec![Vec::new(); threads];
    for (i, r) in heap.iter().enumerate() {
        parts[i % threads].push(*r);
    }
    let rva_range = (text.virtual_address + 0x10_0000, text.virtual_address + text.virtual_size);
    let results: Vec<ScanFound> = thread::scope(|s| {
        let hs: Vec<_> = parts
            .iter()
            .map(|part| s.spawn(move || scan_regions(p, part, lo, hi, rva_range)))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut runs: Vec<(u64, usize)> = results.iter().flat_map(|r| r.runs.iter().copied()).collect();
    let mut pairs: Vec<(u64, usize)> = results.iter().flat_map(|r| r.pairs.iter().copied()).collect();
    let mut offsets: Vec<(u64, usize)> = results.iter().flat_map(|r| r.offsets.iter().copied()).collect();
    runs.sort_by(|a, b| b.1.cmp(&a.1));
    pairs.sort_by(|a, b| b.1.cmp(&a.1));
    offsets.sort_by(|a, b| b.1.cmp(&a.1));

    line!(
        "\n[Live Memory Scan: {} regions, {:.2} GB in {:.2}s]",
        heap.len(),
        total_bytes as f64 / 1e9,
        started.elapsed().as_secs_f64()
    );
    line!("  code_ptr_runs (>=7): {}", runs.len());
    line!("  pair_tables (>=64):  {}", pairs.len());
    line!("  rva_tables (>=256):  {}", offsets.len());

    let sevens: Vec<u64> = runs.iter().filter(|r| r.1 == 7).map(|r| r.0).collect();
    line!("  native_reg_blocks (len==7): {}", sevens.len());

    let mut by_len: BTreeMap<usize, usize> = BTreeMap::new();
    for &(_, n) in &runs {
        *by_len.entry(n.min(64)).or_default() += 1;
    }
    line!("  runs_by_len: {by_len:?}");

    line!("\n[Top Code-Pointer Runs (vtables/tables)]");
    for &(at, n) in runs.iter().take(20) {
        let mut first = [0u8; 24];
        p.read(at, &mut first);
        let ptrs: Vec<String> = first
            .chunks_exact(8)
            .map(|c| format!("{:#x}", ghidra(u64::from_le_bytes(c.try_into().unwrap()))))
            .collect();
        line!("  {at:#018x} len={n:<4} first=[{}]", ptrs.join(", "));
    }

    let mut targets: HashMap<u64, u32> = HashMap::new();
    for &(at, n) in runs.iter().filter(|r| r.1 >= 7).take(2000) {
        let mut d = vec![0u8; n.min(4096) * 8];
        p.read(at, &mut d);
        for c in d.chunks_exact(8) {
            *targets.entry(ghidra(u64::from_le_bytes(c.try_into().unwrap()))).or_default() += 1;
        }
    }
    let mut common: Vec<(u64, u32)> = targets.into_iter().collect();
    common.sort_by(|a, b| b.1.cmp(&a.1));
    let top: Vec<String> = common.iter().take(10).map(|(a, n)| format!("{a:#x}x{n}")).collect();
    line!("  most_shared_targets: {}", top.join(" "));

    p.close();
    Ok(report)
}

pub fn run_live_aob(pattern: &str, proc_filter: Option<&str>) -> Result<(), String> {
    let pat = CompiledPattern::parse(pattern)?;
    let candidates: Vec<&str> = match proc_filter {
        Some(n) => vec![n],
        None => vec!["victory-opt.exe", "victory.exe", "game_scarlett_master.exe"],
    };
    let (pid, proc_name) = find_pid(&candidates)
        .ok_or_else(|| format!("none of {:?} is running", candidates))?;
    let p = Process::open_by_pid(pid, false)?;
    let regions = p.regions();
    println!("Scanning {proc_name} (pid {pid}) across {} committed regions...", regions.len());
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut hits = Vec::new();
    for (base, size, _, _) in regions {
        let mut off = 0u64;
        while off < size {
            let want = (size - off).min(CHUNK_SIZE as u64) as usize;
            let n = p.read(base + off, &mut buf[..want]);
            if n < pat.bytes.len() {
                break;
            }
            for i in 0..=(n - pat.bytes.len()) {
                if pat.matches_at(&buf[..n], i) {
                    hits.push(base + off + i as u64);
                    if hits.len() >= 128 {
                        break;
                    }
                }
            }
            if hits.len() >= 128 {
                break;
            }
            off += n as u64;
        }
    }
    p.close();
    println!("Found {} hit(s):", hits.len());
    for h in hits {
        println!("  {h:#018x}");
    }
    Ok(())
}

pub fn run_value_hunt(args: &[String]) -> Result<(), String> {
    let (pid, _) = find_pid(&["victory-opt.exe", "victory.exe", "game_scarlett_master.exe"])
        .ok_or("no game process running")?;
    let is_set = args.get(1).map(String::as_str) == Some("set");
    let p = Process::open_by_pid(pid, is_set)?;
    let rw: Vec<(u64, u64)> = p
        .regions()
        .into_iter()
        .filter(|&(_, _, img, prot)| {
            !img && (prot & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE)) != 0
        })
        .map(|(b, s, _, _)| (b, s))
        .collect();
    let list_path = std::env::temp_dir().join("gtavi-dumper-hits.txt");

    match args.get(1).map(String::as_str) {
        Some("find") => {
            let v: i32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: find <i32>")?;
            let needle = v.to_le_bytes();
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut hits = Vec::new();
            for &(base, size) in &rw {
                let mut off = 0u64;
                while off < size {
                    let want = (size - off).min(CHUNK_SIZE as u64) as usize;
                    let n = p.read(base + off, &mut buf[..want]);
                    for i in (0..n / 4 * 4).step_by(4) {
                        if buf[i..i + 4] == needle {
                            hits.push(base + off + i as u64);
                        }
                    }
                    off += n as u64;
                }
            }
            let text: String = hits.iter().map(|a| format!("{a:#x}\n")).collect();
            let _ = std::fs::write(&list_path, text);
            println!("{} match(es) saved to {}", hits.len(), list_path.display());
            for a in hits.iter().take(20) {
                println!("  {a:#x}");
            }
        }
        Some("next") => {
            let v: i32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: next <i32>")?;
            let prev = std::fs::read_to_string(&list_path).unwrap_or_default();
            let mut hits = Vec::new();
            for line in prev.lines() {
                if let Ok(a) = u64::from_str_radix(line.trim().trim_start_matches("0x"), 16) {
                    if p.read_val::<i32>(a) == Some(v) {
                        hits.push(a);
                    }
                }
            }
            let text: String = hits.iter().map(|a| format!("{a:#x}\n")).collect();
            let _ = std::fs::write(&list_path, text);
            println!("{} match(es):", hits.len());
            for a in hits.iter().take(40) {
                println!("  {a:#x}");
            }
        }
        Some("set") => {
            let a = args
                .get(2)
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .ok_or("usage: set <0xaddr> <i32>")?;
            let v: i32 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: set <0xaddr> <i32>")?;
            let n = p.write_bytes(a, &v.to_le_bytes());
            println!("wrote {n} byte(s) at {a:#x} -> {v}");
        }
        _ => {}
    }
    p.close();
    Ok(())
}
