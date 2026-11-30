use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::natives::NativeHandler;
use crate::pe::{ImportEntry, PeImage};
use crate::signatures::{Category, ResolvedOffset, STRUCT_OFFSETS};

pub struct DumpBundle<'a> {
    pub exe_name: &'a str,
    pub pe: &'a PeImage<'a>,
    pub offsets: &'a [ResolvedOffset],
    pub natives: &'a [NativeHandler],
    pub imports: &'a [ImportEntry],
    pub elapsed_ms: f64,
    pub live_report: Option<&'a str>,
}

pub fn write_outputs(out_dir: &Path, bundle: &DumpBundle<'_>, write_natives: bool) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create out dir failed: {e}"))?;

    fs::write(out_dir.join("offsets.txt"), render_txt(bundle))
        .map_err(|e| format!("write offsets.txt failed: {e}"))?;
    fs::write(out_dir.join("offsets.json"), render_json(bundle))
        .map_err(|e| format!("write offsets.json failed: {e}"))?;
    fs::write(out_dir.join("offsets.rs"), render_rust(bundle))
        .map_err(|e| format!("write offsets.rs failed: {e}"))?;
    fs::write(out_dir.join("offsets.hpp"), render_cpp(bundle))
        .map_err(|e| format!("write offsets.hpp failed: {e}"))?;

    if write_natives {
        fs::write(out_dir.join("natives.txt"), render_natives_txt(bundle))
            .map_err(|e| format!("write natives.txt failed: {e}"))?;
        fs::write(out_dir.join("natives.json"), render_natives_json(bundle))
            .map_err(|e| format!("write natives.json failed: {e}"))?;
    }

    if let Some(live) = bundle.live_report {
        fs::write(out_dir.join("live-dump.txt"), live)
            .map_err(|e| format!("write live-dump.txt failed: {e}"))?;
    }
    Ok(())
}

pub fn render_txt(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(16 * 1024);
    let found_cnt = b.offsets.iter().filter(|o| o.rva.is_some()).count();
    let named_natives = b.natives.iter().filter(|n| n.name.is_some()).count();

    let _ = writeln!(s, "GTA VI Offsets Dump ({})", b.exe_name);
    let _ = writeln!(s, "==================================================================");
    let _ = writeln!(
        s,
        "PE Timestamp:   {:#010x}\nSizeOfImage:    {:#010x}\nPreferredBase:  {:#018x}\nEntryPoint:     {:#010x}",
        b.pe.timestamp, b.pe.size_of_image, b.pe.preferred_base, b.pe.entry_point
    );
    for sec in &b.pe.sections {
        let _ = writeln!(
            s,
            "Section {:<8} VA={:#010x} VSize={:#010x} RawOff={:#010x} RawSize={:#010x}",
            sec.name, sec.virtual_address, sec.virtual_size, sec.raw_offset, sec.raw_size
        );
    }
    let _ = writeln!(
        s,
        "Resolved Sites: {found_cnt}/{}  |  Script Natives: {} ({named_natives} named)  |  Imports: {}  |  Time: {:.1} ms",
        b.offsets.len(),
        b.natives.len(),
        b.imports.len(),
        b.elapsed_ms
    );

    for cat in Category::ALL {
        let _ = writeln!(s, "\n[{}]", cat.title());
        for o in b.offsets.iter().filter(|o| o.category as u8 == cat as u8) {
            match o.rva {
                Some(rva) => {
                    let va = b.pe.preferred_base + rva as u64;
                    let _ = writeln!(
                        s,
                        "  {:<28} RVA={rva:#010x}  VA={va:#011x}  [{:<6}, hits={}]  // {}",
                        o.name,
                        o.kind.label(),
                        o.hits,
                        o.description
                    );
                }
                None => {
                    let _ = writeln!(
                        s,
                        "  {:<28} MISSING          [{:<6}]         // {}",
                        o.name,
                        o.kind.label(),
                        o.description
                    );
                }
            }
        }
    }

    let _ = writeln!(s, "\n[Struct & Field Offsets]");
    for c in STRUCT_OFFSETS {
        let _ = writeln!(
            s,
            "  {:<15} {:<22} = {:#06x}  // {}",
            c.group, c.name, c.value, c.comment
        );
    }

    let _ = writeln!(s, "\n[Key IAT Import Slots]");
    for imp in b.imports.iter().filter(|i| is_interesting_import(&i.name)) {
        let _ = writeln!(s, "  {:<24} {:<40} IAT_RVA={:#010x}", imp.name, imp.dll, imp.iat_rva);
    }

    let _ = writeln!(s, "\n[Named Script Natives ({named_natives})]");
    let mut named: Vec<&NativeHandler> = b.natives.iter().filter(|n| n.name.is_some()).collect();
    named.sort_by_key(|n| n.name.unwrap());
    for n in named {
        let va = b.pe.preferred_base + n.handler_rva as u64;
        let _ = writeln!(
            s,
            "  {:<36} hash={:#018x}  RVA={:#010x}  VA={va:#011x}",
            n.name.unwrap(),
            n.hash,
            n.handler_rva
        );
    }
    s
}

pub fn render_rust(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(16 * 1024);
    let _ = writeln!(s, "//! Auto-generated GTA VI offsets for {} (do not edit manually).", b.exe_name);
    let _ = writeln!(s, "//! Timestamp: {:#010x}, SizeOfImage: {:#010x}\n", b.pe.timestamp, b.pe.size_of_image);
    let _ = writeln!(s, "#![allow(dead_code, clippy::all)]\n");
    let _ = writeln!(s, "pub const PE_TIMESTAMP: u32 = {:#010x};", b.pe.timestamp);
    let _ = writeln!(s, "pub const SIZE_OF_IMAGE: u32 = {:#010x};", b.pe.size_of_image);
    let _ = writeln!(s, "pub const PREFERRED_BASE: u64 = {:#018x};\n", b.pe.preferred_base);
    let _ = writeln!(
        s,
        "#[inline]\npub const fn runtime_va(image_base: u64, rva: u32) -> u64 {{\n    image_base + rva as u64\n}}\n"
    );

    for cat in Category::ALL {
        let _ = writeln!(s, "// --- {} ---", cat.title());
        for o in b.offsets.iter().filter(|o| o.category as u8 == cat as u8) {
            if let Some(rva) = o.rva {
                let _ = writeln!(s, "/// {}", o.description);
                let _ = writeln!(s, "pub const {}: u32 = {rva:#010x};", o.name);
            }
        }
        s.push('\n');
    }

    let mut cur_group = "";
    for c in STRUCT_OFFSETS {
        if c.group != cur_group {
            if !cur_group.is_empty() {
                s.push_str("}\n\n");
            }
            let _ = writeln!(s, "pub mod {} {{", c.group);
            cur_group = c.group;
        }
        let _ = writeln!(s, "    /// {}", c.comment);
        let _ = writeln!(s, "    pub const {}: usize = {:#x};", c.name, c.value);
    }
    if !cur_group.is_empty() {
        s.push_str("}\n\n");
    }

    let _ = writeln!(s, "pub mod natives {{");
    let mut named: Vec<&NativeHandler> = b.natives.iter().filter(|n| n.name.is_some()).collect();
    named.sort_by_key(|n| n.name.unwrap());
    for n in named {
        let _ = writeln!(
            s,
            "    pub const {}: (u64, u32) = ({:#018x}, {:#010x});",
            n.name.unwrap(),
            n.hash,
            n.handler_rva
        );
    }
    s.push_str("}\n");
    s
}

pub fn render_cpp(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(16 * 1024);
    let _ = writeln!(s, "#pragma once");
    let _ = writeln!(s, "#include <cstdint>");
    let _ = writeln!(s, "#include <cstddef>\n");
    let _ = writeln!(s, "// Auto-generated GTA VI offsets for {}", b.exe_name);
    let _ = writeln!(s, "namespace gtavi {{");
    let _ = writeln!(s, "    inline constexpr uint32_t PE_TIMESTAMP = {:#010x}u;", b.pe.timestamp);
    let _ = writeln!(s, "    inline constexpr uint32_t SIZE_OF_IMAGE = {:#010x}u;", b.pe.size_of_image);
    let _ = writeln!(s, "    inline constexpr uint64_t PREFERRED_BASE = {:#018x}ull;", b.pe.preferred_base);
    let _ = writeln!(
        s,
        "    [[nodiscard]] inline constexpr uintptr_t runtime_va(uintptr_t image_base, uint32_t rva) noexcept {{ return image_base + rva; }}\n"
    );

    for cat in Category::ALL {
        let _ = writeln!(s, "    namespace {} {{", cat.slug());
        for o in b.offsets.iter().filter(|o| o.category as u8 == cat as u8) {
            if let Some(rva) = o.rva {
                let _ = writeln!(s, "        inline constexpr uint32_t {} = {rva:#010x}u; // {}", o.name, o.description);
            }
        }
        s.push_str("    }\n\n");
    }

    let mut cur_group = "";
    for c in STRUCT_OFFSETS {
        if c.group != cur_group {
            if !cur_group.is_empty() {
                s.push_str("    }\n\n");
            }
            let _ = writeln!(s, "    namespace {} {{", c.group);
            cur_group = c.group;
        }
        let _ = writeln!(s, "        inline constexpr size_t {} = {:#x}; // {}", c.name, c.value, c.comment);
    }
    if !cur_group.is_empty() {
        s.push_str("    }\n\n");
    }

    s.push_str("    namespace natives {\n");
    let mut named: Vec<&NativeHandler> = b.natives.iter().filter(|n| n.name.is_some()).collect();
    named.sort_by_key(|n| n.name.unwrap());
    for n in named {
        let _ = writeln!(
            s,
            "        inline constexpr uint32_t {}_RVA = {:#010x}u; // hash {:#018x}",
            n.name.unwrap(),
            n.handler_rva,
            n.hash
        );
    }
    s.push_str("    }\n}\n");
    s
}

pub fn render_json(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(32 * 1024);
    let _ = writeln!(s, "{{");
    let _ = writeln!(s, "  \"build\": {{");
    let _ = writeln!(s, "    \"executable\": \"{}\",", json_esc(b.exe_name));
    let _ = writeln!(s, "    \"timestamp\": \"{:#010x}\",", b.pe.timestamp);
    let _ = writeln!(s, "    \"size_of_image\": \"{:#010x}\",", b.pe.size_of_image);
    let _ = writeln!(s, "    \"preferred_base\": \"{:#018x}\",", b.pe.preferred_base);
    let _ = writeln!(s, "    \"entry_point\": \"{:#010x}\",", b.pe.entry_point);
    let _ = writeln!(s, "    \"native_count\": {},", b.natives.len());
    let _ = writeln!(s, "    \"scan_ms\": {:.2}", b.elapsed_ms);
    let _ = writeln!(s, "  }},");

    let _ = writeln!(s, "  \"offsets\": [");
    for (idx, o) in b.offsets.iter().enumerate() {
        let comma = if idx + 1 == b.offsets.len() { "" } else { "," };
        let rva_json = o.rva.map_or_else(|| "null".into(), |r| format!("\"{r:#010x}\""));
        let va_json = o
            .rva
            .map_or_else(|| "null".into(), |r| format!("\"{:#011x}\"", b.pe.preferred_base + r as u64));
        let _ = writeln!(
            s,
            "    {{\"name\": \"{}\", \"category\": \"{}\", \"kind\": \"{}\", \"rva\": {rva_json}, \"va\": {va_json}, \"hits\": {}, \"description\": \"{}\"}}{comma}",
            o.name,
            o.category.slug(),
            o.kind.label(),
            o.hits,
            json_esc(o.description)
        );
    }
    let _ = writeln!(s, "  ],");

    let _ = writeln!(s, "  \"struct_offsets\": [");
    for (idx, c) in STRUCT_OFFSETS.iter().enumerate() {
        let comma = if idx + 1 == STRUCT_OFFSETS.len() { "" } else { "," };
        let _ = writeln!(
            s,
            "    {{\"group\": \"{}\", \"name\": \"{}\", \"value\": \"{:#x}\", \"comment\": \"{}\"}}{comma}",
            c.group,
            c.name,
            c.value,
            json_esc(c.comment)
        );
    }
    let _ = writeln!(s, "  ],");

    let _ = writeln!(s, "  \"named_natives\": [");
    let mut named: Vec<&NativeHandler> = b.natives.iter().filter(|n| n.name.is_some()).collect();
    named.sort_by_key(|n| n.name.unwrap());
    for (idx, n) in named.iter().enumerate() {
        let comma = if idx + 1 == named.len() { "" } else { "," };
        let _ = writeln!(
            s,
            "    {{\"name\": \"{}\", \"hash\": \"{:#018x}\", \"rva\": \"{:#010x}\", \"va\": \"{:#011x}\"}}{comma}",
            n.name.unwrap(),
            n.hash,
            n.handler_rva,
            b.pe.preferred_base + n.handler_rva as u64
        );
    }
    let _ = writeln!(s, "  ]");
    let _ = writeln!(s, "}}");
    s
}

pub fn render_natives_txt(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(b.natives.len() * 64);
    let _ = writeln!(
        s,
        "// Auto-extracted {} unique script command handlers (hash -> RVA -> VA)",
        b.natives.len()
    );
    for n in b.natives {
        let va = b.pe.preferred_base + n.handler_rva as u64;
        let label = n.name.unwrap_or("-");
        let _ = writeln!(
            s,
            "{:#018x}  RVA={:#010x}  VA={va:#011x}  ID_MOV={:#010x}  {label}",
            n.hash, n.handler_rva, n.id_mov_rva
        );
    }
    s
}

pub fn render_natives_json(b: &DumpBundle<'_>) -> String {
    let mut s = String::with_capacity(b.natives.len() * 84);
    s.push_str("[\n");
    for (i, n) in b.natives.iter().enumerate() {
        let comma = if i + 1 == b.natives.len() { "" } else { "," };
        let name_json = n
            .name
            .map_or_else(|| "null".into(), |nm| format!("\"{nm}\""));
        let _ = writeln!(
            s,
            "  {{\"hash\": \"{:#018x}\", \"rva\": \"{:#010x}\", \"id_mov_rva\": \"{:#010x}\", \"name\": {name_json}}}{comma}",
            n.hash, n.handler_rva, n.id_mov_rva
        );
    }
    s.push_str("]\n");
    s
}

fn is_interesting_import(name: &str) -> bool {
    matches!(
        name,
        "malloc"
            | "free"
            | "realloc"
            | "abort"
            | "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "CreateThread"
            | "GetCurrentThreadId"
            | "GetCurrentProcess"
            | "VirtualAlloc"
            | "VirtualQueryEx"
            | "LoadLibraryExW"
            | "LoadLibraryExA"
            | "GetFileAttributesW"
            | "CreateDirectoryW"
            | "DeleteFileW"
            | "MoveFileExW"
            | "FindFirstFileW"
            | "FindNextFileW"
            | "FindClose"
    )
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}
