use std::thread;

#[derive(Clone, Debug)]
pub struct CompiledPattern {
    pub bytes: Vec<u8>,
    pub mask: Vec<bool>, // true = must match, false = wildcard
    anchor_off: usize,
    anchor_len: usize,
}

impl CompiledPattern {
    /// Parses space-separated hex bytes with `??` or `?` as wildcards, e.g. `"48 8B 05 ?? ?? ?? ?? C3"`.
    pub fn parse(pat: &str) -> Result<Self, String> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();
        for tok in pat.split_whitespace() {
            if tok == "?" || tok == "??" {
                bytes.push(0);
                mask.push(false);
            } else {
                let b = u8::from_str_radix(tok, 16)
                    .map_err(|_| format!("invalid byte token '{tok}' in pattern"))?;
                bytes.push(b);
                mask.push(true);
            }
        }
        if bytes.is_empty() {
            return Err("empty pattern".into());
        }
        // Pick the longest contiguous exact-byte run as our fast anchor (with first-byte / 4-byte filter).
        let (mut best_off, mut best_len) = (0usize, 0usize);
        let mut cur_off = 0usize;
        let mut cur_len = 0usize;
        for (i, &m) in mask.iter().enumerate() {
            if m {
                if cur_len == 0 {
                    cur_off = i;
                }
                cur_len += 1;
                if cur_len > best_len {
                    best_off = cur_off;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
        }
        if best_len == 0 {
            return Err("pattern cannot be all wildcards".into());
        }
        Ok(Self {
            bytes,
            mask,
            anchor_off: best_off,
            anchor_len: best_len,
        })
    }

    #[inline]
    pub fn matches_at(&self, hay: &[u8], pos: usize) -> bool {
        let Some(win) = hay.get(pos..pos + self.bytes.len()) else {
            return false;
        };
        for i in 0..self.bytes.len() {
            if self.mask[i] && win[i] != self.bytes[i] {
                return false;
            }
        }
        true
    }
}

/// Scans `buf` (whose start corresponds to `base_rva`) in parallel across all CPU cores for all patterns at once.
/// Returns `Vec<Vec<u32>>` of matched RVAs per pattern index (sorted ascending).
pub fn scan_all_parallel(buf: &[u8], base_rva: u32, patterns: &[CompiledPattern]) -> Vec<Vec<u32>> {
    if buf.is_empty() || patterns.is_empty() {
        return vec![Vec::new(); patterns.len()];
    }
    let max_pat = patterns.iter().map(|p| p.bytes.len()).max().unwrap_or(0);
    if buf.len() < max_pat {
        return patterns
            .iter()
            .map(|p| scan_single(buf, base_rva, p, 0, buf.len()))
            .collect();
    }

    let threads = thread::available_parallelism().map_or(8, |n| n.get()).max(1);
    let chunk_size = (buf.len() / threads).max(256 * 1024);

    // Pre-build quick metadata per pattern for tight inner loop.
    let per_thread: Vec<Vec<Vec<u32>>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut start = 0usize;
        while start < buf.len() {
            let end = (start + chunk_size).min(buf.len());
            handles.push(scope.spawn(move || {
                let mut local = vec![Vec::new(); patterns.len()];
                for (pi, pat) in patterns.iter().enumerate() {
                    local[pi] = scan_single(buf, base_rva, pat, start, end);
                }
                local
            }));
            start = end;
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut merged = vec![Vec::new(); patterns.len()];
    for part in per_thread {
        for (pi, mut hits) in part.into_iter().enumerate() {
            merged[pi].append(&mut hits);
        }
    }
    for hits in &mut merged {
        hits.sort_unstable();
        hits.dedup();
    }
    merged
}

fn scan_single(buf: &[u8], base_rva: u32, pat: &CompiledPattern, start: usize, end: usize) -> Vec<u32> {
    let mut hits = Vec::new();
    let plen = pat.bytes.len();
    if buf.len() < plen || start >= end {
        return hits;
    }
    let max_pos = (buf.len() - plen).min(end.saturating_sub(1));
    let anchor = &pat.bytes[pat.anchor_off..pat.anchor_off + pat.anchor_len];

    // Fast path: 4-byte u32 compare on the anchor start (when anchor_len >= 4).
    if anchor.len() >= 4 {
        let needle = u32::from_ne_bytes([anchor[0], anchor[1], anchor[2], anchor[3]]);
        let mut pos = start;
        let a_off = pat.anchor_off;
        while pos <= max_pos {
            let a_idx = pos + a_off;
            // SAFETY: a_idx + 4 <= buf.len() because pos + plen <= buf.len() and a_off + 4 <= a_off + anchor_len <= plen.
            let word = unsafe { (buf.as_ptr().add(a_idx) as *const u32).read_unaligned() };
            if word == needle
                && buf[a_idx..a_idx + anchor.len()] == *anchor
                && pat.matches_at(buf, pos)
            {
                hits.push(base_rva + pos as u32);
            }
            pos += 1;
        }
    } else {
        let first = anchor[0];
        let a_off = pat.anchor_off;
        let mut pos = start;
        while pos <= max_pos {
            if buf[pos + a_off] == first && pat.matches_at(buf, pos) {
                hits.push(base_rva + pos as u32);
            }
            pos += 1;
        }
    }
    hits
}

#[derive(Clone, Copy, Debug)]
pub enum Extract {
    /// RVA = match_rva + offset.
    Site(i32),
    /// Follows an `E8`/`E9` rel32 call/jump at `match_rva + call_offset` -> callee RVA.
    CallTarget(usize),
    /// Decodes a 32-bit signed RIP-relative displacement inside an instruction starting at `match_rva + insn_offset`.
    /// Target RVA = match_rva + insn_offset + insn_len + disp32 + addend.
    RipRel32 {
        insn_offset: usize,
        disp_offset: usize,
        insn_len: usize,
        addend: i32,
    },
    /// Follows an `E8`/`E9` rel32 call/jump at `match_rva + call_offset`, then decodes a
    /// RIP-relative displacement inside the callee at `callee_rva + insn_offset`.
    FollowCallRipRel32 {
        call_offset: usize,
        insn_offset: usize,
        disp_offset: usize,
        insn_len: usize,
        addend: i32,
    },
}

impl Extract {
    pub fn resolve(&self, buf: &[u8], base_rva: u32, match_rva: u32) -> Option<u32> {
        let m_off = (match_rva - base_rva) as usize;
        match *self {
            Extract::Site(offset) => Some((match_rva as i64 + offset as i64) as u32),
            Extract::CallTarget(call_offset) => {
                let c_off = m_off + call_offset;
                let call_disp = i32::from_le_bytes(buf.get(c_off + 1..c_off + 5)?.try_into().ok()?);
                u32::try_from(match_rva as i64 + call_offset as i64 + 5 + call_disp as i64).ok()
            }
            Extract::RipRel32 {
                insn_offset,
                disp_offset,
                insn_len,
                addend,
            } => {
                let d_off = m_off + insn_offset + disp_offset;
                let disp = i32::from_le_bytes(buf.get(d_off..d_off + 4)?.try_into().ok()?);
                let next_ip = match_rva as i64 + insn_offset as i64 + insn_len as i64;
                u32::try_from(next_ip + disp as i64 + addend as i64).ok()
            }
            Extract::FollowCallRipRel32 {
                call_offset,
                insn_offset,
                disp_offset,
                insn_len,
                addend,
            } => {
                let c_off = m_off + call_offset;
                let call_disp = i32::from_le_bytes(buf.get(c_off + 1..c_off + 5)?.try_into().ok()?);
                let callee_rva = u32::try_from(
                    match_rva as i64 + call_offset as i64 + 5 + call_disp as i64,
                )
                .ok()?;
                let callee_off = usize::try_from(callee_rva.checked_sub(base_rva)?).ok()?;
                let d_off = callee_off + insn_offset + disp_offset;
                let disp = i32::from_le_bytes(buf.get(d_off..d_off + 4)?.try_into().ok()?);
                let next_ip = callee_rva as i64 + insn_offset as i64 + insn_len as i64;
                u32::try_from(next_ip + disp as i64 + addend as i64).ok()
            }
        }
    }
}
