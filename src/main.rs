mod export;
mod live;
mod natives;
mod pattern;
mod pe;
mod signatures;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use pe::PeImage;

fn print_help() {
    println!(
        "gtavi-offsets-dumper v{}\n\
         \n\
         USAGE:\n\
           gtavi-offsets-dumper [OPTIONS]\n\
           gtavi-offsets-dumper find <i32> | next <i32> | set <0xaddr> <i32>\n\
           gtavi-offsets-dumper aob \"48 8B 05 ?? ?? ?? ??\" [--proc <name>]\n\
         \n\
         OPTIONS:\n\
           --exe <path>      Path to game_scarlett_master.exe (auto-detected if omitted)\n\
           --out <dir>       Output directory (default: ./dumps)\n\
           --live            Also attach to running victory.exe/game and dump live pools/threads/tables\n\
           --pid <pid>       Attach live scan to a specific PID (implies --live)\n\
           --proc <name>     Process name for --live / aob (default: victory-opt.exe / victory.exe)\n\
           --no-natives      Skip writing full ~6,800+ natives.txt / natives.json\n\
           -h, --help        Show this help message"
        , env!("CARGO_PKG_VERSION")
    );
}

fn auto_find_exe() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("game_scarlett_master.exe"),
        PathBuf::from(r"C:\Users\ysssw\Downloads\file\game_scarlett_master.exe"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }
    if matches!(args.get(1).map(String::as_str), Some("find" | "next" | "set")) {
        if let Err(e) = live::run_value_hunt(&args) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if args.get(1).map(String::as_str) == Some("aob") {
        let Some(pat) = args.get(2) else {
            eprintln!("usage: gtavi-offsets-dumper aob \"<bytes>\"");
            std::process::exit(1);
        };
        let proc_filter = args.windows(2).find(|w| w[0] == "--proc").map(|w| w[1].as_str());
        if let Err(e) = live::run_live_aob(pat, proc_filter) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut exe_path: Option<PathBuf> = None;
    let mut out_dir = PathBuf::from("dumps");
    let mut do_live = false;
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

    let exe_path = exe_path.or_else(auto_find_exe).unwrap_or_else(|| {
        eprintln!("could not find game_scarlett_master.exe (pass --exe <path>)");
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

    let resolved_map: HashMap<&str, u32> = resolved
        .iter()
        .filter_map(|r| r.rva.map(|v| (r.name, v)))
        .collect();

    let live_report = if do_live {
        match live::run_live_dump(&pe, &resolved_map, proc_filter.as_deref(), explicit_pid) {
            Ok(rep) => Some(rep),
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
        live_report: live_report.as_deref(),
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
