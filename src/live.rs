use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Instant;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION,
    PAGE_EXECUTE_READWRITE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY,
    VirtualQueryEx,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, QueryFullProcessImageNameW,
};

use crate::pattern::{CompiledPattern, scan_all_parallel};
use crate::pe::PeImage;
use crate::signatures::ResolvedOffset;

const GHIDRA_BASE: u64 = 0x1_4000_0000;
const CHUNK_SIZE: usize = 16 << 20;

/// Known host/emulator/title executable name stems that run `game_scarlett_master.exe`.
/// Unknown process names are still auto-detected by scanning large accessible user processes
/// for GTA VI's mapped `.text` bytes.
const KNOWN_HOST_KEYWORDS: &[&str] = &[
    "game_scarlett_master",
    "gta6rt",
    "scarlettport",
    "scarlett",
    "gta6",
    "gta_vi",
    "victory",
    "xsemu",
    "xbox2windows",
    "recity",
    "projectrecity",
    "kelvaroq",
    "swave",
    "vitoria",
    "vi-br",
    "xcl",
];

const IGNORE_PROCS: &[&str] = &[
    "gtavi-offsets-dumper.exe",
    "conhost.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "explorer.exe",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "dwm.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "devenv.exe",
    "code.exe",
    "rust-analyzer.exe",
    "cargo.exe",
    "rustc.exe",
];

#[derive(Clone, Copy)]
pub struct Process(pub usize);

#[derive(Clone, Debug)]
pub struct RegionInfo {
    pub base: u64,
    pub size: u64,
    pub mem_type: u32,
    pub protect: u32,
}

impl RegionInfo {
    pub fn mapping_label(&self) -> &'static str {
        match self.mem_type {
            MEM_IMAGE => "MEM_IMAGE (OS PE loader)",
            MEM_MAPPED => "MEM_MAPPED (section view)",
            MEM_PRIVATE => "MEM_PRIVATE (VirtualAlloc / manual map)",
            _ => "MEM_UNKNOWN",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<PathBuf>,
}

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

    pub fn open_query_only(pid: u32) -> Option<Self> {
        // SAFETY: OS validates PID; query-only access works for most user processes.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            None
        } else {
            Some(Self(handle as usize))
        }
    }

    pub fn close(self) {
        // SAFETY: owned handle opened by OpenProcess.
        unsafe { CloseHandle(self.0 as _) };
    }

    pub fn image_path(self) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: valid handle + stack/heap buffer with `len` elements.
        let ok = unsafe { QueryFullProcessImageNameW(self.0 as _, 0, buf.as_mut_ptr(), &mut len) };
        (ok != 0 && len > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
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

    pub fn regions(self) -> Vec<RegionInfo> {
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
            if m.State == MEM_COMMIT
                && (m.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
                && m.Protect != 0
            {
                out.push(RegionInfo {
                    base,
                    size,
                    mem_type: m.Type,
                    protect: m.Protect,
                });
            }
            at = base.saturating_add(size);
            if at == 0 || at >= 0x7FFF_FFFF_FFFF {
                break;
            }
        }
        out
    }
}

pub fn enumerate_processes() -> Vec<ProcInfo> {
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut out = Vec::new();
    // SAFETY: Toolhelp process snapshot closed before return.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            if e.th32ProcessID > 4 && e.th32ProcessID != self_pid {
                let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(0);
                let name = String::from_utf16_lossy(&e.szExeFile[..len]);
                let path = Process::open_query_only(e.th32ProcessID).and_then(|qp| {
                    let p = qp.image_path();
                    qp.close();
                    p
                });
                out.push(ProcInfo {
                    pid: e.th32ProcessID,
                    name,
                    path,
                });
            }
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

fn known_host_score(name: &str) -> Option<usize> {
    let lower = name.to_ascii_lowercase();
    KNOWN_HOST_KEYWORDS
        .iter()
        .position(|kw| lower.contains(kw))
}

fn matches_proc_filter(proc_name: &str, filter: &str) -> bool {
    let pname = proc_name.to_ascii_lowercase();
    let needle = filter.trim().to_ascii_lowercase();
    let needle_stem = needle.strip_suffix(".exe").unwrap_or(&needle);
    let pname_stem = pname.strip_suffix(".exe").unwrap_or(&pname);
    pname == needle || pname_stem == needle_stem || pname.contains(needle_stem)
}

/// Finds `game_scarlett_master.exe` next to any currently running host/emulator build.
pub fn find_running_game_exes() -> Vec<PathBuf> {
    let mut procs = enumerate_processes();
    procs.sort_by_key(|p| known_host_score(&p.name).unwrap_or(usize::MAX));
    let mut found = Vec::new();
    for proc in procs {
        if known_host_score(&proc.name).is_none() {
            continue;
        }
        let Some(exe_path) = proc.path else {
            continue;
        };
        if proc.name.eq_ignore_ascii_case("game_scarlett_master.exe") && exe_path.is_file() {
            found.push(exe_path);
            continue;
        }
        if let Some(dir) = exe_path.parent() {
            for rel in [
                Path::new("game_scarlett_master.exe"),
                Path::new("title/game_scarlett_master.exe"),
                Path::new("../game_scarlett_master.exe"),
            ] {
                let cand = dir.join(rel);
                if cand.is_file() && !found.contains(&cand) {
                    found.push(cand);
                }
            }
        }
    }
    found
}

/// Locates the mapped `game_scarlett_master.exe` base in `p` across `MEM_IMAGE`, `MEM_MAPPED`,
/// and `MEM_PRIVATE` (covering OS PE loaders, prepared-DLL loaders, and `VirtualAlloc` manual mappers).
pub fn locate_image_base(
    p: Process,
    pe: &PeImage<'_>,
    regions: &[RegionInfo],
    allow_content_scan: bool,
) -> Option<(u64, &'static str)> {
    let text = pe.section(".text")?;
    let probe_offsets = [0x10_0000u32, 0x45_0000u32, 0x120_0000u32];
    let mut probes: Vec<(u32, &[u8])> = Vec::new();
    for off in probe_offsets {
        if off + 32 <= text.virtual_size {
            let rva = text.virtual_address + off;
            if let Some(bytes) = pe.slice_rva(rva, 32) {
                probes.push((rva, bytes));
            }
        }
    }
    if probes.is_empty() {
        let rva = text.virtual_address + (text.virtual_size / 2).min(0x1000);
        probes.push((rva, pe.slice_rva(rva, 32)?));
    }

    let check_candidate = |cand_base: u64| -> Option<&'static str> {
        let mut buf = [0u8; 32];
        let mut matched = 0usize;
        for &(rva, expected) in &probes {
            if p.read(cand_base.wrapping_add(rva as u64), &mut buf) == 32 && buf == expected {
                matched += 1;
            }
        }
        if matched == 0 || (probes.len() >= 2 && matched < 2) {
            return None;
        }
        let target = cand_base.wrapping_add(probes[0].0 as u64);
        regions
            .iter()
            .find(|r| target >= r.base && target < r.base + r.size)
            .map(RegionInfo::mapping_label)
            .or(Some("MEM_UNKNOWN"))
    };

    // Fast Pass 1: Preferred Console/Xbox base (0x140000000) & region-aligned bases across all types.
    if let Some(kind) = check_candidate(pe.preferred_base) {
        return Some((pe.preferred_base, kind));
    }
    for r in regions {
        if r.size < 0x8_0000 {
            continue;
        }
        for cand in [
            r.base,
            r.base.wrapping_sub(0x1000),
            r.base.wrapping_sub(text.virtual_address as u64),
        ] {
            if let Some(kind) = check_candidate(cand) {
                return Some((cand, kind));
            }
        }
    }

    if !allow_content_scan {
        return None;
    }

    // Slow Pass 2: Content scan only across sizable (>= 16 MiB) regions when explicitly
    // scanning a known host or requested target process.
    let (primary_rva, primary_probe) = probes[0];
    let mut chunk = vec![0u8; CHUNK_SIZE];
    for r in regions {
        if r.size < 0x100_0000 {
            continue;
        }
        let mut off = 0u64;
        while off < r.size {
            let want = (r.size - off).min(CHUNK_SIZE as u64) as usize;
            let n = p.read(r.base + off, &mut chunk[..want]);
            if n < 32 {
                break;
            }
            if let Some(pos) = chunk[..n].windows(32).position(|w| w == primary_probe) {
                let cand = (r.base + off + pos as u64).wrapping_sub(primary_rva as u64);
                if let Some(kind) = check_candidate(cand) {
                    return Some((cand, kind));
                }
            }
            off += n as u64;
        }
    }
    None
}

/// Checks if an open process appears to have `game_scarlett_master.exe` `.text` mapped in memory,
/// without requiring the PE file on disk (used by standalone `aob`, `find`, `next`, `set`).
fn process_looks_like_gtavi(p: Process, regions: &[RegionInfo]) -> bool {
    let total_mb: u64 = regions.iter().map(|r| r.size).sum::<u64>() / (1024 * 1024);
    if total_mb < 96 {
        return false;
    }
    let pat = CompiledPattern::parse("84 C9 75 08 48 8B 05 ?? ?? ?? ?? C3")
        .expect("valid built-in probe");
    let pats = [pat];
    let mut buf = vec![0u8; CHUNK_SIZE];
    for r in regions {
        if r.size < 16 * 1024 * 1024 {
            continue;
        }
        let mut off = 0u64;
        while off < r.size {
            let want = (r.size - off).min(CHUNK_SIZE as u64) as usize;
            let n = p.read(r.base + off, &mut buf[..want]);
            if n < 64 {
                break;
            }
            let hits = scan_all_parallel(&buf[..n], 0, &pats);
            if !hits[0].is_empty() {
                return true;
            }
            off += n as u64;
        }
    }
    false
}

pub struct AttachedProcess {
    pub pid: u32,
    pub proc_info: ProcInfo,
    pub process: Process,
    pub regions: Vec<RegionInfo>,
    pub image_base: Option<(u64, &'static str)>,
}

fn select_candidates(
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
) -> Result<Vec<ProcInfo>, String> {
    let all = enumerate_processes();
    if let Some(pid) = explicit_pid {
        if let Some(info) = all.into_iter().find(|p| p.pid == pid) {
            return Ok(vec![info]);
        }
        return Ok(vec![ProcInfo {
            pid,
            name: format!("pid {pid}"),
            path: None,
        }]);
    }
    if let Some(filter) = proc_filter {
        let matched: Vec<ProcInfo> = all
            .into_iter()
            .filter(|p| matches_proc_filter(&p.name, filter))
            .collect();
        if matched.is_empty() {
            return Err(format!("no running process matches '--proc {filter}'"));
        }
        return Ok(matched);
    }

    let mut tier1 = Vec::new();
    let mut tier2 = Vec::new();
    for p in all {
        let lower = p.name.to_ascii_lowercase();
        if IGNORE_PROCS.iter().any(|ig| lower == *ig) {
            continue;
        }
        if let Some(rank) = known_host_score(&p.name) {
            tier1.push((rank, p));
        } else {
            tier2.push(p);
        }
    }
    tier1.sort_by_key(|(rank, _)| *rank);
    let mut ordered: Vec<ProcInfo> = tier1.into_iter().map(|(_, p)| p).collect();
    ordered.extend(tier2);
    Ok(ordered)
}

pub fn attach_game_process(
    pe: Option<&PeImage<'_>>,
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
    write: bool,
) -> Result<AttachedProcess, String> {
    let candidates = select_candidates(proc_filter, explicit_pid)?;
    for info in candidates {
        let is_known_or_explicit =
            explicit_pid.is_some() || proc_filter.is_some() || known_host_score(&info.name).is_some();
        let Ok(p) = Process::open_by_pid(info.pid, write) else {
            continue;
        };
        let regions = p.regions();
        if let Some(pe_img) = pe {
            if let Some(found_base) = locate_image_base(p, pe_img, &regions, is_known_or_explicit) {
                return Ok(AttachedProcess {
                    pid: info.pid,
                    proc_info: info,
                    process: p,
                    regions,
                    image_base: Some(found_base),
                });
            }
        } else if explicit_pid.is_some()
            || proc_filter.is_some()
            || process_looks_like_gtavi(p, &regions)
        {
            return Ok(AttachedProcess {
                pid: info.pid,
                proc_info: info,
                process: p,
                regions,
                image_base: None,
            });
        }
        p.close();
    }

    Err(match (explicit_pid, proc_filter) {
        (Some(pid), _) => format!("process pid {pid} does not map game_scarlett_master.exe"),
        (_, Some(f)) => format!("no running '{f}' process maps game_scarlett_master.exe"),
        _ => "no running process found with game_scarlett_master.exe mapped in memory".into(),
    })
}

pub fn print_live_processes(pe: Option<&PeImage<'_>>) {
    let procs = enumerate_processes();
    println!("Scanning running processes for GTA VI / Scarlett host builds...");
    let mut any = false;
    for info in procs {
        let lower = info.name.to_ascii_lowercase();
        if IGNORE_PROCS.iter().any(|ig| lower == *ig) {
            continue;
        }
        let is_known = known_host_score(&info.name).is_some();
        let Ok(p) = Process::open_by_pid(info.pid, false) else {
            continue;
        };
        let regions = p.regions();
        let total_mb = regions.iter().map(|r| r.size).sum::<u64>() / (1024 * 1024);
        if !is_known && total_mb < 96 {
            p.close();
            continue;
        }
        let mapped = if let Some(pe_img) = pe {
            locate_image_base(p, pe_img, &regions, is_known)
                .map(|(b, kind)| format!("MAPPED @ {b:#018x} [{kind}]"))
        } else if is_known && process_looks_like_gtavi(p, &regions) {
            Some("DETECTED GTA VI .text in RAM".to_owned())
        } else {
            None
        };
        p.close();
        if let Some(status) = mapped {
            any = true;
            println!(
                "  pid={:<6} {:<30} {status}  path={}",
                info.pid,
                info.name,
                info.path
                    .as_deref()
                    .map_or_else(|| "<unknown>".into(), |x| x.display().to_string())
            );
        } else if is_known {
            any = true;
            println!(
                "  pid={:<6} {:<30} (host name match, {total_mb} MB committed)  path={}",
                info.pid,
                info.name,
                info.path
                    .as_deref()
                    .map_or_else(|| "<unknown>".into(), |x| x.display().to_string())
            );
        }
    }
    if !any {
        println!("  (no active game_scarlett_master.exe or host emulator builds found)");
    }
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
                found
                    .runs
                    .push((base + off + ((qwords - run) * 8) as u64, run));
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
                            found
                                .pairs
                                .push((base + off + ((i - pairs * 2) * 8) as u64, pairs));
                        }
                        pairs = 0;
                    }
                    i += 2;
                }
                if pairs >= 64 {
                    found
                        .pairs
                        .push((base + off + ((qwords - pairs * 2) * 8) as u64, pairs));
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
                            found
                                .offsets
                                .push((base + off + (idx * 4) as u64, count * 10 + stride));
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

/// Excludes the game `.text` range `[lo, hi)` cleanly regardless of whether `.text` was
/// mapped via `MEM_IMAGE` or `VirtualAlloc` (`MEM_PRIVATE`).
fn non_code_regions(regions: &[RegionInfo], lo: u64, hi: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for r in regions {
        let end = r.base.saturating_add(r.size);
        if end <= lo || r.base >= hi {
            out.push((r.base, r.size));
        } else {
            if r.base < lo {
                out.push((r.base, lo - r.base));
            }
            if end > hi {
                out.push((hi, end - hi));
            }
        }
    }
    out
}

pub fn run_live_dump(
    pe: &PeImage<'_>,
    resolved: &[ResolvedOffset],
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
) -> Result<(String, String, u64), String> {
    let attached = attach_game_process(Some(pe), proc_filter, explicit_pid, false)?;
    let p = attached.process;
    let (image_base, mapping_kind) = attached
        .image_base
        .ok_or_else(|| "could not locate game .text image in process".to_owned())?;

    let text = pe.section(".text").ok_or("missing .text")?;
    let (lo, hi) = (
        image_base + text.virtual_address as u64,
        image_base + text.virtual_address as u64 + text.virtual_size as u64,
    );
    let ghidra = |v: u64| v.wrapping_sub(image_base).wrapping_add(GHIDRA_BASE);
    let aslr_slide = image_base.wrapping_sub(pe.preferred_base);

    let resolved_map: HashMap<&str, u32> = resolved
        .iter()
        .filter_map(|r| r.rva.map(|v| (r.name, v)))
        .collect();

    let mut report = String::new();
    macro_rules! line {
        ($($t:tt)*) => {{
            let s = format!($($t)*);
            report.push_str(&s);
            report.push('\n');
        }};
    }

    line!(
        "=== LIVE PROCESS DUMP ({}, pid={}) ===",
        attached.proc_info.name, attached.pid
    );
    if let Some(ref path) = attached.proc_info.path {
        line!("host_path    = {}", path.display());
    }
    line!("mapping_mode = {mapping_kind}");
    line!(
        "image_base   = {image_base:#018x} (preferred {:#018x}, slide={aslr_slide:+#x}, Ghidra base {GHIDRA_BASE:#x})",
        pe.preferred_base
    );
    line!(".text range  = {lo:#018x}..{hi:#018x}");

    // Live Pool & Thread inspection from statically resolved globals.
    line!("\n[Live Pools]");
    for name in [
        "PED_POOL",
        "VEHICLE_POOL",
        "OBJECT_POOL",
        "BUILDING_POOL",
        "VEHICLE_MODEL_POOL",
    ] {
        if let Some(&rva) = resolved_map.get(name) {
            let slot_va = image_base + rva as u64;
            if let Some(pool_ptr) = p.read_val::<u64>(slot_va).filter(|&x| x > 0x10000) {
                let stride = p.read_val::<i32>(pool_ptr + 8).unwrap_or(0);
                let cap = p.read_val::<u32>(pool_ptr + 12).unwrap_or(0);
                let mask = p.read_val::<u32>(pool_ptr + 0x30).unwrap_or(0);
                line!(
                    "  {name:20} slot={slot_va:#018x} -> {pool_ptr:#018x}  cap={cap:<6} stride={stride:#x} live_mask={mask:#x}"
                );
            } else {
                line!("  {name:20} slot={slot_va:#018x} -> <uninitialized/null>");
            }
        }
    }

    if let (Some(&cnt_rva), Some(&tbl_rva)) = (
        resolved_map.get("SCRIPT_THREAD_COUNT"),
        resolved_map.get("SCRIPT_THREADS"),
    ) {
        let count = p
            .read_val::<u16>(image_base + cnt_rva as u64)
            .unwrap_or(0)
            .min(1024);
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
                    line!(
                        "  slot={i:<3} id={id:<4} state={state} hash={name_hash:#010x} statics_bytes={statics_sz}"
                    );
                }
            }
        }
    }

    line!("\n[Live Runtime Virtual Addresses (image_base + RVA)]");
    for o in resolved {
        if let Some(rva) = o.rva {
            let runtime_va = image_base + rva as u64;
            line!(
                "  {:<28} RVA={rva:#010x}  LIVE={runtime_va:#018x}",
                o.name
            );
        }
    }

    // Parallel memory scan for tables & native registration blocks.
    let heap = non_code_regions(&attached.regions, lo, hi);
    let total_bytes: u64 = heap.iter().map(|r| r.1).sum();
    let started = Instant::now();
    let threads = thread::available_parallelism().map_or(8, |n| n.get()).max(1);
    let mut parts = vec![Vec::new(); threads];
    for (i, r) in heap.iter().enumerate() {
        parts[i % threads].push(*r);
    }
    let rva_range = (
        text.virtual_address + 0x10_0000,
        text.virtual_address + text.virtual_size,
    );
    let results: Vec<ScanFound> = thread::scope(|s| {
        let hs: Vec<_> = parts
            .iter()
            .map(|part| s.spawn(move || scan_regions(p, part, lo, hi, rva_range)))
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut runs: Vec<(u64, usize)> = results.iter().flat_map(|r| r.runs.iter().copied()).collect();
    let mut pairs: Vec<(u64, usize)> = results.iter().flat_map(|r| r.pairs.iter().copied()).collect();
    let mut offsets: Vec<(u64, usize)> =
        results.iter().flat_map(|r| r.offsets.iter().copied()).collect();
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
            *targets
                .entry(ghidra(u64::from_le_bytes(c.try_into().unwrap())))
                .or_default() += 1;
        }
    }
    let mut common: Vec<(u64, u32)> = targets.into_iter().collect();
    common.sort_by(|a, b| b.1.cmp(&a.1));
    let top: Vec<String> = common
        .iter()
        .take(10)
        .map(|(a, n)| format!("{a:#x}x{n}"))
        .collect();
    line!("  most_shared_targets: {}", top.join(" "));

    let summary_proc = format!("{} (pid={}, {mapping_kind})", attached.proc_info.name, attached.pid);
    p.close();
    Ok((report, summary_proc, image_base))
}

pub fn run_live_aob(
    pattern: &str,
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
) -> Result<(), String> {
    let pat = CompiledPattern::parse(pattern)?;
    let attached = attach_game_process(None, proc_filter, explicit_pid, false)?;
    println!(
        "Scanning {} (pid {}) across {} committed regions...",
        attached.proc_info.name,
        attached.pid,
        attached.regions.len()
    );
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut hits = Vec::new();
    for r in &attached.regions {
        let mut off = 0u64;
        while off < r.size {
            let want = (r.size - off).min(CHUNK_SIZE as u64) as usize;
            let n = attached.process.read(r.base + off, &mut buf[..want]);
            if n < pat.bytes.len() {
                break;
            }
            for i in 0..=(n - pat.bytes.len()) {
                if pat.matches_at(&buf[..n], i) {
                    hits.push(r.base + off + i as u64);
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
        if hits.len() >= 128 {
            break;
        }
    }
    attached.process.close();
    println!("Found {} hit(s):", hits.len());
    for h in hits {
        println!("  {h:#018x}");
    }
    Ok(())
}

pub fn run_value_hunt(
    args: &[String],
    proc_filter: Option<&str>,
    explicit_pid: Option<u32>,
) -> Result<(), String> {
    let cmd = args.get(1).map(String::as_str);
    let is_set = cmd == Some("set");
    let attached = attach_game_process(None, proc_filter, explicit_pid, is_set)?;
    let p = attached.process;
    let rw: Vec<(u64, u64)> = attached
        .regions
        .iter()
        .filter(|r| {
            r.mem_type != MEM_IMAGE
                && (r.protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE)) != 0
        })
        .map(|r| (r.base, r.size))
        .collect();
    let list_path = std::env::temp_dir().join("gtavi-dumper-hits.txt");

    match cmd {
        Some("find") => {
            let v: i32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: find <i32> [--proc <name>] [--pid <pid>]")?;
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
            println!(
                "{} match(es) in {} (pid {}) saved to {}",
                hits.len(),
                attached.proc_info.name,
                attached.pid,
                list_path.display()
            );
            for a in hits.iter().take(20) {
                println!("  {a:#x}");
            }
        }
        Some("next") => {
            let v: i32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: next <i32> [--proc <name>] [--pid <pid>]")?;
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
            println!(
                "{} match(es) in {} (pid {}):",
                hits.len(),
                attached.proc_info.name,
                attached.pid
            );
            for a in hits.iter().take(40) {
                println!("  {a:#x}");
            }
        }
        Some("set") => {
            let a = args
                .get(2)
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .ok_or("usage: set <0xaddr> <i32> [--proc <name>] [--pid <pid>]")?;
            let v: i32 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .ok_or("usage: set <0xaddr> <i32> [--proc <name>] [--pid <pid>]")?;
            let n = p.write_bytes(a, &v.to_le_bytes());
            println!(
                "wrote {n} byte(s) at {a:#x} -> {v} in {} (pid {})",
                attached.proc_info.name, attached.pid
            );
        }
        _ => {}
    }
    p.close();
    Ok(())
}
