mod export;
mod live;
mod natives;
mod pattern;
mod pe;
mod signatures;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use pe::PeImage;

fn print_help() {
    println!(
        "gtavi-offsets-dumper v{}\n\
         Build-agnostic static PE & live-process offset/native dumper for GTA VI (game_scarlett_master.exe).\n\
         Works across any compatibility layer / loader / build (MEM_IMAGE, MEM_MAPPED, or MEM_PRIVATE VirtualAlloc).\n\
         \n\
         USAGE:\n\
           gtavi-offsets-dumper [OPTIONS]\n\
           gtavi-offsets-dumper find <i32> | next <i32> | set <0xaddr> <i32> [--proc <name>] [--pid <pid>]\n\
           gtavi-offsets-dumper aob \"48 8B 05 ?? ?? ?? ??\" [--proc <name>] [--pid <pid>]\n\
         \n\
         OPTIONS:\n\
           --exe <path>      Path to game_scarlett_master.exe (auto-detected from CWD, parents, GTAVI_EXE, or running builds)\n\
           --out <dir>       Output directory (default: ./dumps)\n\
           --live            Auto-detect any running build hosting game_scarlett_master.exe and dump live state/VAs\n\
           --pid <pid>       Attach live scan to a specific PID (implies --live)\n\
           --proc <name>     Filter live process by exact name or substring (default: auto-detect any running build)\n\
           --list-procs      List running host/game processes with GTA VI mapped in memory\n\
           --no-natives      Skip writing full natives.txt / natives.json\n\
           -h, --help        Show this help message",
        env!("CARGO_PKG_VERSION")
    );
}

fn auto_find_exe() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("GTAVI_EXE") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let mut search_roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd.as_path());
        for _ in 0..4 {
            if let Some(dir) = cur {
                search_roots.push(dir.to_path_buf());
                cur = dir.parent();
            }
        }
    }
    if let Ok(self_exe) = std::env::current_exe() {
        let mut cur = self_exe.parent();
        for _ in 0..3 {
            if let Some(dir) = cur {
                let p = dir.to_path_buf();
                if !search_roots.contains(&p) {
                    search_roots.push(p);
                }
                cur = dir.parent();
            }
        }
    }

    for root in search_roots {
        for rel in ["game_scarlett_master.exe", "title/game_scarlett_master.exe"] {
            let cand = root.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    live::find_running_game_exes().into_iter().next()
}

fn parse_proc_and_pid(args: &[String]) -> (Option<&str>, Option<u32>) {
    let proc_filter = args
        .windows(2)
        .find(|w| w[0] == "--proc")
        .map(|w| w[1].as_str());
    let explicit_pid = args
        .windows(2)
        .find(|w| w[0] == "--pid")
        .and_then(|w| w[1].parse().ok());
    (proc_filter, explicit_pid)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if matches!(
        args.get(1).map(String::as_str),
        Some("find" | "next" | "set")
    ) {
        let (proc_filter, explicit_pid) = parse_proc_and_pid(&args);
        if let Err(e) = live::run_value_hunt(&args, proc_filter, explicit_pid) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("aob") {
        let Some(pat) = args.get(2) else {
            eprintln!("usage: gtavi-offsets-dumper aob \"<bytes>\" [--proc <name>] [--pid <pid>]");
            std::process::exit(1);
        };
        let (proc_filter, explicit_pid) = parse_proc_and_pid(&args);
        if let Err(e) = live::run_live_aob(pat, proc_filter, explicit_pid) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut exe_path: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from("dumps");
    let mut do_live = false;
    let mut list_procs = false;
    let mut explicit_pid: Option<u32> = None;
    let mut proc_filter: Option<String> = None;
    let mut write_natives = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--exe" => {
                i += 1;
                exe_path = args.get(i).map(PathBuf::from);
            }
            "--out" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    out_dir = PathBuf::from(d);
                }
            }
            "--live" => do_live = true,
            "--list-procs" => list_procs = true,
            "--pid" => {
                i += 1;
                explicit_pid = args.get(i).and_then(|v| v.parse().ok());
                do_live = true;
            }
            "--proc" => {
                i += 1;
                proc_filter = args.get(i).cloned();
            }
            "--no-natives" => write_natives = false,
            other if !other.starts_with('-') && exe_path.is_none() => {
                exe_path = Some(PathBuf::from(other));
            }
            unknown => {
                eprintln!("unknown option: {unknown}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    if list_procs {
        let resolved_exe = exe_path.or_else(auto_find_exe);
        if let Some(ref p) = resolved_exe {
            if let Ok(bytes) = fs::read(p) {
                if let Ok(pe) = PeImage::parse(&bytes) {
                    live::print_live_processes(Some(&pe));
                    return;
                }
            }
        }
        live::print_live_processes(None);
        return;
    }

    let exe_path = exe_path.or_else(auto_find_exe).unwrap_or_else(|| {
        eprintln!("could not find game_scarlett_master.exe (pass --exe <path> or set GTAVI_EXE)");
        std::process::exit(1);
    });

    let started = Instant::now();
    let bytes = fs::read(&exe_path).unwrap_or_else(|e| {
        eprintln!("failed to read {}: {e}", exe_path.display());
        std::process::exit(1);
    });
    let pe = PeImage::parse(&bytes).unwrap_or_else(|e| {
        eprintln!("invalid PE {}: {e}", exe_path.display());
        std::process::exit(1);
    });
    let text_sec = pe.section(".text").unwrap_or_else(|| {
        eprintln!("missing .text section");
        std::process::exit(1);
    });
    let text_buf = pe.section_bytes(text_sec).unwrap_or_else(|| {
        eprintln!("truncated .text section");
        std::process::exit(1);
    });

    let scan_start = Instant::now();
    let resolved = signatures::resolve_all(text_buf, text_sec.virtual_address);
    let pdata = pe.exception_entries();
    let code_end = text_sec.virtual_address + text_sec.virtual_size;
    let natives = natives::extract_all(&pe, &pdata, code_end);
    let imports = pe.imports();
    let elapsed_ms = scan_start.elapsed().as_secs_f64() * 1000.0;

    let live_info = if do_live {
        match live::run_live_dump(&pe, &resolved, proc_filter.as_deref(), explicit_pid) {
            Ok(info) => Some(info),
            Err(e) => {
                eprintln!("live dump warning: {e}");
                None
            }
        }
    } else {
        None
    };

    let exe_name = exe_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("game_scarlett_master.exe");

    let bundle = export::DumpBundle {
        exe_name,
        pe: &pe,
        offsets: &resolved,
        natives: &natives,
        imports: &imports,
        elapsed_ms,
        live_report: live_info.as_ref().map(|(rep, _, _)| rep.as_str()),
    };

    if let Err(e) = export::write_outputs(Path::new(&out_dir), &bundle, write_natives) {
        eprintln!("export error: {e}");
        std::process::exit(1);
    }

    let ok_cnt = resolved.iter().filter(|o| o.rva.is_some()).count();
    let named_cnt = natives.iter().filter(|n| n.name.is_some()).count();
    let multi_cnt = resolved.iter().filter(|o| o.hits > 1).count();
    println!(
        "Dumped {} ({:#010x}) in {:.1} ms (total {:.1} ms):",
        exe_name,
        pe.timestamp,
        elapsed_ms,
        started.elapsed().as_secs_f64() * 1000.0
    );
    println!(
        "  Signatures:  {ok_cnt}/{} resolved ({multi_cnt} non-unique)",
        resolved.len()
    );
    println!(
        "  Natives:     {} unique script handlers ({named_cnt} named)",
        natives.len()
    );
    println!("  IAT Imports: {} slots", imports.len());
    if let Some((_, ref proc_summary, image_base)) = live_info {
        println!("  Live Target: {proc_summary} @ image_base={image_base:#018x}");
    }
    println!("  Written to:  {}", out_dir.display());
    if ok_cnt < resolved.len() {
        println!("  Missing signatures:");
        for o in resolved.iter().filter(|o| o.rva.is_none()) {
            println!("    - {}", o.name);
        }
    }
    if multi_cnt > 0 {
        println!("  Multi-hit signatures (refine if needed):");
        for o in resolved.iter().filter(|o| o.hits > 1) {
            println!("    - {} ({} hits)", o.name, o.hits);
        }
    }
}
