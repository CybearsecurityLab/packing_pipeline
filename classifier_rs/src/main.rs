mod json;
mod paged;

use json::{Event, Fields, V};
use paged::{Paged, Rec, Tiny};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{BufRead, BufReader, Write};

#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

impl Hasher for Fx {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, x: u8) {
        self.write_u64(x as u64);
    }
    #[inline]
    fn write_u32(&mut self, x: u32) {
        self.write_u64(x as u64);
    }
    #[inline]
    fn write_i64(&mut self, x: i64) {
        self.write_u64(x as u64);
    }
    #[inline]
    fn write_usize(&mut self, x: usize) {
        self.write_u64(x as u64);
    }
    #[inline]
    fn write_u64(&mut self, x: u64) {
        self.0 = (self.0.rotate_left(26) ^ x).wrapping_mul(0xf135_7aea_2e62_a9c5);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }
}

pub type B = BuildHasherDefault<Fx>;
pub type Map<K, T> = HashMap<K, T, B>;
pub type Set<K> = HashSet<K, B>;


const U: u8 = b'U';
const R: u8 = b'R';
const W: u8 = b'W';
const X: u8 = b'X';
const O: u8 = b'O';

pub enum Stop {
    Fallback(&'static str),
    Unknown,
    NonMonotonic,
    Value(&'static str),
    Key(&'static str),
}

type Res<T> = Result<T, Stop>;

#[inline]
fn opt<'b, 'a, E: Fields<'a>>(e: &'b E, k: &str) -> Option<&'b V<'a>> {
    e.field(k)
}

#[inline]
fn req<'b, 'a, E: Fields<'a>>(e: &'b E, k: &'static str) -> Res<&'b V<'a>> {
    e.field(k).ok_or(Stop::Key(k))
}

#[inline]
fn int(v: &V) -> Res<i128> {
    match v {
        V::Int(i) => Ok(*i),
        _ => Err(Stop::Fallback("non-integer value in an int() field")),
    }
}

fn base0(s: &str) -> Option<i128> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    let (radix, digits) = if b.len() >= 2 && b[0] == b'0' && matches!(b[1], b'x' | b'X') {
        (16, &b[2..])
    } else if b.len() >= 2 && b[0] == b'0' && matches!(b[1], b'o' | b'O') {
        (8, &b[2..])
    } else if b.len() >= 2 && b[0] == b'0' && matches!(b[1], b'b' | b'B') {
        (2, &b[2..])
    } else if b[0] == b'0' {
        if b.iter().all(|&c| c == b'0') {
            return Some(0);
        }
        return None;
    } else {
        (10, b)
    };
    if digits.is_empty() || digits.len() > 30 {
        return None;
    }
    let mut v: i128 = 0;
    for &c in digits {
        let d = (c as char).to_digit(radix)? as i128;
        v = v * radix as i128 + d;
    }
    Some(v)
}

#[inline]
fn number(v: &V) -> Res<i128> {
    match v {
        V::Int(i) => Ok(*i),
        V::Str(s) => base0(s).ok_or(Stop::Fallback("unsupported string in number() field")),
        _ => Err(Stop::Fallback("unsupported value in number() field")),
    }
}

#[inline]
fn small(x: i128) -> Res<i64> {
    if (-(1i128 << 62)..=(1i128 << 62)).contains(&x) {
        Ok(x as i64)
    } else {
        Err(Stop::Fallback("integer outside the supported range"))
    }
}

#[inline]
fn span_u64(base: i128, len: i128) -> Res<u64> {
    if base < 0 || base > u64::MAX as i128 || (len > 0 && base + len - 1 > u64::MAX as i128) {
        Err(Stop::Fallback("address outside the u64 range"))
    } else {
        Ok(base as u64)
    }
}

#[inline]
fn event_size(e: &Event) -> Res<i128> {
    let size = match opt(e, "size") {
        None => 1,
        Some(v) => int(v)?,
    };
    if !(0..=(1i128 << 32)).contains(&size) {
        return Err(Stop::Fallback("event size outside the supported range"));
    }
    Ok(size)
}

const NONE: i32 = i32::MIN;
const LAYER_LIMIT: i32 = 1 << 30;
const F_EXEC: u8 = 1;
const F_RS: u8 = 2;
const F_LISTED: u8 = 4;
const F_NF: u8 = 8;

type SKey = (u32, i32, u64);

#[derive(Clone, Copy, PartialEq)]
struct Ent {
    layer: i32,
    state: u8,
    flags: u8,
}

#[derive(Default, Clone)]
enum Layers {
    #[default]
    Zero,
    One(Ent),
    Many(Box<Vec<Ent>>),
}

impl Layers {
    #[inline]
    fn as_slice(&self) -> &[Ent] {
        match self {
            Layers::Zero => &[],
            Layers::One(e) => std::slice::from_ref(e),
            Layers::Many(v) => v,
        }
    }

    #[inline]
    fn find(&self, layer: i32) -> Option<&Ent> {
        self.as_slice().iter().find(|e| e.layer == layer)
    }

    #[inline]
    fn find_mut(&mut self, layer: i32) -> Option<&mut Ent> {
        match self {
            Layers::Zero => None,
            Layers::One(e) => {
                if e.layer == layer {
                    Some(e)
                } else {
                    None
                }
            }
            Layers::Many(v) => v.iter_mut().find(|e| e.layer == layer),
        }
    }

    #[inline]
    fn upsert(&mut self, layer: i32) -> (&mut Ent, bool) {
        let existed = self.find(layer).is_some();
        if !existed {
            let fresh = Ent { layer, state: 0, flags: 0 };
            match self {
                Layers::Zero => *self = Layers::One(fresh),
                Layers::One(e) => {
                    let first = *e;
                    *self = Layers::Many(Box::new(vec![first, fresh]));
                }
                Layers::Many(v) => v.push(fresh),
            }
        }
        (self.find_mut(layer).unwrap(), existed)
    }
}

#[derive(Clone)]
struct MemRec {
    wl: i32,
    writers: Tiny<u32>,
    layers: Layers,
}

impl Default for MemRec {
    fn default() -> Self {
        MemRec { wl: NONE, writers: Tiny::Zero, layers: Layers::Zero }
    }
}

impl Rec for MemRec {
    #[inline]
    fn same(&self, other: &Self) -> bool {
        self.wl == other.wl
            && self.layers.as_slice() == other.layers.as_slice()
            && self.writers.same(&other.writers)
    }
}

#[derive(Clone)]
struct PhysRec {
    wl: i32,
    writers: Tiny<u32>,
    locations: Tiny<SKey>,
}

impl Default for PhysRec {
    fn default() -> Self {
        PhysRec { wl: NONE, writers: Tiny::Zero, locations: Tiny::Zero }
    }
}

impl Rec for PhysRec {
    #[inline]
    fn same(&self, other: &Self) -> bool {
        self.wl == other.wl
            && self.writers.same(&other.writers)
            && self.locations.same(&other.locations)
    }
}

#[derive(Clone)]
struct FileRec {
    layer: i32,
    writers: Tiny<u32>,
    version: u64,
}

impl Default for FileRec {
    fn default() -> Self {
        FileRec { layer: -1, writers: Tiny::Zero, version: 0 }
    }
}

impl Rec for FileRec {
    #[inline]
    fn same(&self, other: &Self) -> bool {
        self.layer == other.layer
            && self.version == other.version
            && self.writers.same(&other.writers)
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
struct Applied {
    file: Option<(u32, u64)>,
    version: u64,
}

impl Rec for Applied {
    #[inline]
    fn same(&self, other: &Self) -> bool {
        self == other
    }
}

type Range = (u64, u64);

#[derive(Default)]
struct Ctx {
    frame: i64,
    new_frame: Vec<Range>,
    resettable: Vec<Range>,
}

#[derive(Clone, Copy)]
struct Span {
    offset: u64,
    size: u64,
    address: Option<u64>,
}

#[inline]
fn or_minus_one(v: i32) -> i32 {
    if v == NONE {
        -1
    } else {
        v
    }
}

#[inline]
fn layer_of(v: i128) -> Res<i32> {
    if (-(LAYER_LIMIT as i128)..=(LAYER_LIMIT as i128)).contains(&v) {
        Ok(v as i32)
    } else {
        Err(Stop::Fallback("layer outside the supported range"))
    }
}

#[inline]
fn push_range(ranges: &mut Vec<Range>, start: u64, size: u64) {
    let end = start + (size - 1);
    if let Some(last) = ranges.last_mut() {
        if last.1.checked_add(1) == Some(start) {
            last.1 = end;
            return;
        }
        if end.checked_add(1) == Some(last.0) {
            last.0 = start;
            return;
        }
    }
    ranges.push((start, end));
}

fn normalize(ranges: &mut Vec<Range>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        if next.0 <= last.1 || last.1 + 1 == next.0 {
            last.1 = last.1.max(next.1);
            true
        } else {
            false
        }
    });
}

fn covers(ranges: &[Range], address: u64) -> bool {
    let at = ranges.partition_point(|r| r.1 < address);
    at < ranges.len() && ranges[at].0 <= address
}

fn insert_span(spans: &mut Vec<Span>, span: Span) -> bool {
    let at = match spans.last() {
        Some(last) if last.offset > span.offset => {
            spans.partition_point(|s| s.offset <= span.offset)
        }
        _ => spans.len(),
    };
    if at > 0 && spans[at - 1].offset + spans[at - 1].size > span.offset {
        return false;
    }
    if at < spans.len() && span.offset + span.size > spans[at].offset {
        return false;
    }
    spans.insert(at, span);
    true
}

#[inline]
fn marked(ent: &Ent) -> bool {
    ent.flags & F_NF != 0 && (ent.state == R || (ent.state == W && ent.flags & F_RS == 0))
}

fn mark(
    rec: &mut MemRec,
    key: (u32, i32),
    start: u64,
    size: u64,
    ctx: &mut Map<(u32, i32), Ctx>,
    repacked: &mut Set<SKey>,
) -> bool {
    let (ent, existed) = rec.layers.upsert(key.1);
    let current = if existed { ent.state } else { O };
    if current == U {
        ent.state = R;
        for a in start..=start + (size - 1) {
            repacked.insert((key.0, key.1, a));
        }
    } else if current != R {
        ent.state = W;
        ent.flags &= !F_RS;
    }
    if ent.flags & F_NF == 0 {
        ent.flags |= F_NF;
        push_range(&mut ctx.entry(key).or_default().new_frame, start, size);
    }
    existed
}

#[derive(Default)]
struct St {
    pid_ids: Map<i64, u32>,
    pid_values: Vec<i64>,
    mem: Paged<MemRec>,
    phys: Paged<PhysRec>,
    files: Paged<FileRec>,
    ctx: Map<(u32, i32), Ctx>,
    block_ids: Map<SKey, u32>,
    blocks: Vec<SKey>,
    packer: Vec<bool>,
    sizes: Vec<u64>,
    other_sizes: Set<(u32, u64)>,
    last_frame: Vec<i64>,
    block_frames: Vec<(u32, u32)>,
    sequence: Vec<u32>,
    frame_written: Map<(u32, i32, i64), Vec<(u64, u64)>>,
    frame_blocks: Map<(u32, i32, i64), u64>,
    repacked: Set<SKey>,
    last_block: Map<(u32, i64), u32>,
    threads: Set<(u32, i64)>,
    interactions: Set<(u32, u32)>,
    root_pid: Option<i64>,
    last_sequence: i128,
    cross_process_activity: bool,
    mapped_applied: Paged<Applied>,
    file_ids: HashMap<String, u32>,
    file_int_ids: Map<i128, u32>,
    spans: Vec<Span>,
    layer_scratch: Vec<i32>,
    internal_error: bool,
}

impl St {
    fn pid(&mut self, value: i64) -> u32 {
        if let Some(&id) = self.pid_ids.get(&value) {
            return id;
        }
        let id = self.pid_values.len() as u32;
        self.pid_values.push(value);
        self.pid_ids.insert(value, id);
        id
    }

    fn block(&mut self, key: SKey) -> u32 {
        if let Some(&id) = self.block_ids.get(&key) {
            return id;
        }
        let id = self.blocks.len() as u32;
        self.blocks.push(key);
        self.packer.push(false);
        self.sizes.push(u64::MAX);
        self.last_frame.push(-1);
        self.block_ids.insert(key, id);
        id
    }

    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.file_ids.get(s) {
            return id;
        }
        let id = self.file_ids.len() as u32;
        self.file_ids.insert(s.to_string(), id);
        id
    }

    fn file_key(&mut self, v: &V) -> Res<u32> {
        match v {
            V::Str(s) => Ok(self.intern(s)),
            V::Int(i) => {
                if let Some(&id) = self.file_int_ids.get(i) {
                    return Ok(id);
                }
                let id = self.intern(&i.to_string());
                self.file_int_ids.insert(*i, id);
                Ok(id)
            }
            V::Bool(true) => Ok(self.intern("True")),
            V::Bool(false) => Ok(self.intern("False")),
            V::Null => Ok(self.intern("None")),
            _ => Err(Stop::Fallback("unsupported file_id value")),
        }
    }

    fn physical_keys(&mut self, e: &Event, size: u64) -> Res<()> {
        self.spans.clear();
        let items = match opt(e, "physical_spans") {
            None | Some(V::Null) => {
                let address = match opt(e, "physical_address") {
                    None | Some(V::Null) => None,
                    Some(base) => Some(span_u64(number(base)?, size as i128)?),
                };
                if size > 0 {
                    self.spans.push(Span { offset: 0, size, address });
                }
                return Ok(());
            }
            Some(V::Arr(items)) => items,
            Some(_) => return Err(Stop::Fallback("unsupported physical_spans value")),
        };
        let mut covered = 0;
        for item in items {
            if !matches!(item, V::Obj(_)) {
                return Err(Stop::Fallback("unsupported physical span value"));
            }
            let offset = int(req(item, "offset")?)?;
            let span_size = int(req(item, "size")?)?;
            let address = number(req(item, "address")?)?;
            if offset < 0 || span_size <= 0 || offset + span_size > size as i128 {
                return Err(Stop::Value("physical span lies outside its event"));
            }
            let address = Some(span_u64(address, span_size)?);
            let span = Span { offset: offset as u64, size: span_size as u64, address };
            if !insert_span(&mut self.spans, span) {
                return Err(Stop::Value("physical spans overlap"));
            }
            covered += span.size;
        }
        if covered != size {
            return Err(Stop::Value("physical spans do not cover the complete event"));
        }
        Ok(())
    }

    fn invalidated_physical_keys(&mut self, e: &Event, size: u64) -> Res<()> {
        self.spans.clear();
        let items: &[V] = match opt(e, "invalidated_physical_spans") {
            None => &[],
            Some(V::Arr(items)) => items,
            Some(_) => return Err(Stop::Fallback("unsupported invalidated_physical_spans value")),
        };
        for item in items {
            if !matches!(item, V::Obj(_)) {
                return Err(Stop::Fallback("unsupported invalidated physical span value"));
            }
            let offset = int(req(item, "offset")?)?;
            let span_size = int(req(item, "size")?)?;
            let address = number(req(item, "address")?)?;
            if offset < 0 || span_size <= 0 || offset + span_size > size as i128 {
                return Err(Stop::Value("invalidated physical span lies outside its event"));
            }
            let address = Some(span_u64(address, span_size)?);
            let span = Span { offset: offset as u64, size: span_size as u64, address };
            if !insert_span(&mut self.spans, span) {
                return Err(Stop::Value("invalidated physical spans overlap"));
            }
        }
        let mut full = Vec::with_capacity(2 * self.spans.len() + 1);
        let mut next = 0;
        for &span in &self.spans {
            if span.offset > next {
                full.push(Span { offset: next, size: span.offset - next, address: None });
            }
            full.push(span);
            next = span.offset + span.size;
        }
        if next < size {
            full.push(Span { offset: next, size: size - next, address: None });
        }
        self.spans = full;
        Ok(())
    }

    fn mark_locations(&mut self, locations: &Tiny<SKey>, physical: u64, size: u64, invalidation: bool) {
        let St { mem, ctx, repacked, internal_error, .. } = self;
        locations.for_each(|(pid, layer, delta)| {
            let mut address = physical.wrapping_add(delta);
            let mut left = size;
            while left > 0 {
                let (run, rec) = mem.at(pid, address);
                let run = run.min(left);
                if !rec.and_then(|r| r.layers.find(layer)).map_or(false, marked) {
                    mem.update(pid, address, run, true, |start, len, rec| {
                        if !mark(rec, (pid, layer), start, len, ctx, repacked) && invalidation {
                            *internal_error = true;
                        }
                    });
                }
                address = address.wrapping_add(run);
                left -= run;
            }
        });
    }

    fn record_written(
        &mut self,
        target_pid: u32,
        base: u64,
        offset: u64,
        size: u64,
        source_layer: i32,
        sources: &Tiny<u32>,
    ) {
        if size == 0 {
            return;
        }
        let (blocks, interactions) = (&self.blocks, &mut self.interactions);
        sources.for_each(|s| {
            let source_pid = blocks[s as usize].0;
            if source_pid != target_pid {
                interactions.insert((source_pid, target_pid));
            }
        });
        let mut at = self.spans.partition_point(|s| s.offset + s.size <= offset);
        let end = offset + size;
        let mut position = offset;
        while position < end {
            let span = self.spans[at];
            at += 1;
            let stop = end.min(span.offset + span.size);
            while position < stop {
                let physical = span.address.map(|p| p + (position - span.offset));
                let done =
                    self.record_run(target_pid, base + position, physical, stop - position, source_layer, sources);
                position += done;
            }
        }
    }

    fn record_run(
        &mut self,
        pid: u32,
        address: u64,
        physical: Option<u64>,
        limit: u64,
        source_layer: i32,
        sources: &Tiny<u32>,
    ) -> u64 {
        let (mut run, rec) = self.mem.at(pid, address);
        run = run.min(limit);
        let mut highest = source_layer.max(rec.map_or(-1, |r| or_minus_one(r.wl)));
        let mut locations = Tiny::Zero;
        if let Some(pk) = physical {
            let (physical_run, p) = self.phys.at(0, pk);
            run = run.min(physical_run);
            if let Some(p) = p {
                highest = highest.max(or_minus_one(p.wl));
                locations = p.locations.clone();
            }
            let settled = p.map_or(false, |p| p.wl == highest && p.writers.contains_all(sources));
            if !settled {
                self.phys.update(0, pk, run, true, |_, _, p| {
                    p.wl = highest;
                    p.writers.union(sources);
                });
            }
        }
        let settled = rec.map_or(false, |r| {
            r.wl == highest
                && r.layers.find(highest + 1).is_some()
                && r.layers.as_slice().iter().all(marked)
                && r.writers.contains_all(sources)
        });
        if !settled {
            let St { mem, ctx, repacked, layer_scratch, .. } = self;
            mem.update(pid, address, run, true, |start, len, rec| {
                rec.wl = highest;
                rec.writers.union(sources);
                layer_scratch.clear();
                layer_scratch.extend(rec.layers.as_slice().iter().map(|e| e.layer));
                layer_scratch.push(highest + 1);
                for &layer in layer_scratch.iter() {
                    mark(rec, (pid, layer), start, len, ctx, repacked);
                }
            });
        }
        if let Some(pk) = physical {
            self.mark_locations(&locations, pk, run, false);
        }
        run
    }

    fn invalidate_run(
        &mut self,
        pid: u32,
        address: u64,
        physical: Option<u64>,
        limit: u64,
        source: Option<(u32, i32)>,
    ) -> u64 {
        let (mut run, rec) = self.mem.at(pid, address);
        run = run.min(limit);
        let mut packs = false;
        let known = rec.is_some();
        if let (Some(rec), Some((_, source_layer))) = (rec, source) {
            packs = rec.layers.as_slice().iter().any(|e| e.flags & F_EXEC != 0 && e.layer != source_layer);
        }
        if let Some(pk) = physical {
            let (physical_run, p) = self.phys.at(0, pk);
            run = run.min(physical_run);
            if let Some(p) = p {
                let locations = p.locations.clone();
                self.mark_locations(&locations, pk, run, true);
                if let Some((_, source_layer)) = source {
                    let mem = &mut self.mem;
                    locations.for_each(|(other, layer, delta)| {
                        if layer == source_layer || packs {
                            return;
                        }
                        let mut a = pk.wrapping_add(delta);
                        let mut left = run;
                        while left > 0 {
                            let (n, rec) = mem.at(other, a);
                            if rec.and_then(|r| r.layers.find(layer)).map_or(false, |e| e.flags & F_EXEC != 0) {
                                packs = true;
                                return;
                            }
                            let n = n.min(left);
                            a = a.wrapping_add(n);
                            left -= n;
                        }
                    });
                }
                self.phys.update(0, pk, run, false, |_, _, p| *p = PhysRec::default());
            }
        }
        if known {
            let St { mem, ctx, repacked, layer_scratch, .. } = self;
            mem.update(pid, address, run, false, |start, len, rec| {
                layer_scratch.clear();
                layer_scratch.extend(rec.layers.as_slice().iter().map(|e| e.layer));
                for &layer in layer_scratch.iter() {
                    mark(rec, (pid, layer), start, len, ctx, repacked);
                }
                rec.wl = NONE;
                rec.writers = Tiny::Zero;
            });
        }
        if packs {
            if let Some((s, _)) = source {
                self.packer[s as usize] = true;
            }
        }
        run
    }

    fn event(&mut self, e: &Event) -> Res<()> {
        if let Some(seq) = opt(e, "seq") {
            let sequence = int(seq)?;
            if sequence <= self.last_sequence {
                return Err(Stop::NonMonotonic);
            }
            self.last_sequence = sequence;
        }
        let kind: &str = match opt(e, "event") {
            Some(V::Str(s)) => s,
            Some(V::Arr(_)) | Some(V::Obj(_)) => return Err(Stop::Fallback("unhashable event kind")),
            _ => return Err(Stop::Unknown),
        };
        if kind == "marker" {
            let action = match opt(e, "action") {
                None => 0,
                Some(v) => int(v)?,
            };
            if action == 1 {
                self.root_pid = Some(small(int(req(e, "pid")?)?)?);
            }
        } else if kind == "root_image" {
            self.root_pid = Some(small(int(req(e, "pid")?)?)?);
        }
        if kind == "process" {
            let is_root_marker = matches!(opt(e, "reason"), Some(V::Str(s)) if s == "root_marker");
            if !is_root_marker {
                self.cross_process_activity = true;
            }
        } else if kind == "descendant_debug" && matches!(opt(e, "after_cutoff"), Some(V::Bool(true))) {
            let job = matches!(opt(e, "job_matches"), Some(V::Bool(true)));
            let parent = if job {
                false
            } else if let Some(root) = self.root_pid {
                match opt(e, "parent_pid") {
                    Some(V::Int(i)) => *i == root as i128,
                    Some(V::Bool(b)) => (*b as i128) == root as i128,
                    Some(V::Float) => return Err(Stop::Fallback("float parent_pid")),
                    _ => false,
                }
            } else {
                false
            };
            if job || parent {
                self.cross_process_activity = true;
            }
        }
        match kind {
            "process" | "prestart_exec" | "root_image" | "sample_start" | "trace_start" | "marker"
            | "register_handles" | "exception_dispatch" | "exception_recovered" | "descendant_debug"
            | "root_debug" | "summary" | "evasion_check" => return Ok(()),
            "exec" | "write" | "invalidate" | "unmap" | "free" | "file_write" | "file_read" => {}
            _ => return Err(Stop::Unknown),
        }
        if matches!(opt(e, "role"), Some(V::Str(s)) if s == "system") {
            return Ok(());
        }
        let pid_value = small(int(req(e, "pid")?)?)?;
        let tid = small(int(req(e, "tid")?)?)?;
        let pid = self.pid(pid_value);
        if kind == "file_write" {
            let source = match self.last_block.get(&(pid, tid)) {
                None => return Ok(()),
                Some(&s) => s,
            };
            let source_layer = self.blocks[source as usize].1;
            let file_id = self.file_key(req(e, "file_id")?)?;
            let file_offset = number(req(e, "file_offset")?)?;
            let size = event_size(e)?;
            let file_offset = span_u64(file_offset, size)?;
            self.files.update(file_id, file_offset, size as u64, true, |_, _, rec| {
                rec.layer = rec.layer.max(source_layer);
                rec.writers.insert(source);
                rec.version += 1;
            });
            return Ok(());
        }
        let address = number(req(e, "address")?)?;
        let size = event_size(e)?;
        self.threads.insert((pid, tid));
        let address = span_u64(address, size)?;
        let n = size as u64;

        if kind == "invalidate" || kind == "unmap" || kind == "free" {
            let target_pid = match opt(e, "target_pid") {
                None => pid,
                Some(v) => {
                    let value = small(int(v)?)?;
                    self.pid(value)
                }
            };
            let source = self.last_block.get(&(pid, tid)).copied();
            self.invalidated_physical_keys(e, n)?;
            let source = source.map(|s| (s, self.blocks[s as usize].1));
            let spans = std::mem::take(&mut self.spans);
            for span in &spans {
                let mut done = 0;
                while done < span.size {
                    done += self.invalidate_run(
                        target_pid,
                        address + (span.offset + done),
                        span.address.map(|p| p + done),
                        span.size - done,
                        source,
                    );
                }
            }
            self.spans = spans;
            return Ok(());
        }

        self.physical_keys(e, n)?;

        if kind == "file_read" {
            let target_pid = match opt(e, "target_pid") {
                None => pid,
                Some(v) => {
                    let value = small(int(v)?)?;
                    self.pid(value)
                }
            };
            let file_id = self.file_key(req(e, "file_id")?)?;
            let file_offset = number(req(e, "file_offset")?)?;
            let file_offset = span_u64(file_offset, size)?;
            let mut offset = 0;
            while offset < n {
                let (run, rec) = self.files.at(file_id, file_offset + offset);
                let run = run.min(n - offset);
                if let Some(rec) = rec.filter(|r| !r.writers.is_empty()) {
                    let (layer, sources) = (rec.layer, rec.writers.clone());
                    self.record_written(target_pid, address, offset, run, layer, &sources);
                }
                offset += run;
            }
            return Ok(());
        }

        if kind == "write" {
            let target_pid = match opt(e, "target_pid") {
                None => pid,
                Some(v) => {
                    let value = small(int(v)?)?;
                    self.pid(value)
                }
            };
            let source = self.last_block.get(&(pid, tid)).copied();
            let source_layer = match opt(e, "source_layer") {
                None => source.map_or(0, |s| self.blocks[s as usize].1),
                Some(v) => layer_of(int(v)?)?,
            };
            let sources = source.map_or(Tiny::Zero, Tiny::One);
            self.record_written(target_pid, address, 0, n, source_layer, &sources);
            return Ok(());
        }

        self.exec(e, pid, tid, address, size)
    }

    fn exec(&mut self, e: &Event, pid: u32, tid: i64, address: u64, size: i128) -> Res<()> {
        let n = size as u64;
        match opt(e, "file_id") {
            None | Some(V::Null) => {}
            Some(fid) => {
                let file_id = self.file_key(fid)?;
                let file_offset = number(req(e, "file_offset")?)?;
                let file_offset = span_u64(file_offset, size)?;
                let mut offset = 0;
                while offset < n {
                    let (run, rec) = self.files.at(file_id, file_offset + offset);
                    let mut run = run.min(n - offset);
                    if let Some(rec) = rec.filter(|r| !r.writers.is_empty()) {
                        let start = address + offset;
                        let applied = Applied {
                            file: Some((file_id, (file_offset + offset).wrapping_sub(start))),
                            version: rec.version,
                        };
                        let (known_run, known) = self.mapped_applied.at(pid, start);
                        run = run.min(known_run);
                        if known != Some(&applied) {
                            let (layer, sources) = (rec.layer, rec.writers.clone());
                            self.mapped_applied.update(pid, start, run, true, |_, _, r| *r = applied);
                            self.record_written(pid, address, offset, run, layer, &sources);
                        }
                    }
                    offset += run;
                }
            }
        }
        let mut layer: i32 = 0;
        {
            let St { mem, phys, blocks, spans, .. } = self;
            let mut offset = 0;
            while offset < n {
                let (run, rec) = mem.at(pid, address + offset);
                layer = layer.max(rec.map_or(-1, |r| or_minus_one(r.wl)) + 1);
                offset += run.min(n - offset);
            }
            for span in spans.iter() {
                let Some(base) = span.address else { continue };
                let mut done = 0;
                while done < span.size {
                    let (run, rec) = phys.at(0, base + done);
                    if let Some(p) = rec {
                        let byte_layer = or_minus_one(p.wl) + 1;
                        if byte_layer > layer && p.writers.any(|s| blocks[s as usize].0 != pid) {
                            layer = byte_layer;
                        }
                    }
                    done += run.min(span.size - done);
                }
            }
        }
        if layer >= LAYER_LIMIT {
            return Err(Stop::Fallback("layer outside the supported range"));
        }
        let layer_key = (pid, layer);
        let mut starts_frame = false;
        let mut offset = 0;
        while offset < n && !starts_frame {
            let (run, rec) = self.mem.at(pid, address + offset);
            if let Some(ent) = rec.and_then(|r| r.layers.find(layer)) {
                starts_frame = (ent.state == W || ent.state == R) && ent.flags & F_NF != 0;
            }
            offset += run.min(n - offset);
        }
        if starts_frame {
            let ctx = self.ctx.entry(layer_key).or_default();
            ctx.frame += 1;
            let number = ctx.frame;
            let mut written = std::mem::take(&mut ctx.new_frame);
            let mut resettable = std::mem::take(&mut ctx.resettable);
            normalize(&mut written);
            written.shrink_to_fit();
            for &(start, last) in &written {
                self.mem.update(pid, start, last - start + 1, false, |_, _, rec| {
                    if let Some(ent) = rec.layers.find_mut(layer) {
                        ent.flags &= !F_NF;
                    }
                });
            }
            for &(start, last) in &resettable {
                self.mem.update(pid, start, last - start + 1, false, |_, _, rec| {
                    if let Some(ent) = rec.layers.find_mut(layer) {
                        ent.flags &= !F_LISTED;
                        if ent.flags & F_RS != 0 {
                            ent.flags &= !F_RS;
                            if ent.state == U || ent.state == R {
                                ent.state = W;
                            } else if ent.state == X {
                                ent.state = O;
                            }
                        }
                    }
                });
            }
            resettable.clear();
            self.ctx.get_mut(&layer_key).unwrap().resettable = resettable;
            self.frame_written.insert((pid, layer, number), written);
        }
        let frame = self.ctx.get(&layer_key).map_or(0, |c| c.frame);
        let small_frame =
            u32::try_from(frame).map_err(|_| Stop::Fallback("frame number outside the supported range"))?;
        let block = self.block((pid, layer, address));
        let known = &mut self.sizes[block as usize];
        if *known == u64::MAX {
            *known = n;
        } else if *known != n {
            self.other_sizes.insert((block, n));
        }
        if self.last_frame[block as usize] != frame {
            self.last_frame[block as usize] = frame;
            self.block_frames.push((block, small_frame));
        }
        if self.sequence.last() != Some(&block) {
            self.sequence.push(block);
        }
        self.last_block.insert((pid, tid), block);
        *self.frame_blocks.entry((pid, layer, frame)).or_insert(0) += 1;
        let St { mem, phys, ctx, blocks, packer, interactions, spans, .. } = self;
        let ctx = ctx.entry(layer_key).or_default();
        for span in spans.iter() {
            let mut done = 0;
            while done < span.size {
                let a = address + (span.offset + done);
                let physical = span.address.map(|p| p + done);
                let (run, rec) = mem.at(pid, a);
                let mut run = run.min(span.size - done);
                let mut cross = false;
                if let Some(pk) = physical {
                    let location = (pid, layer, a.wrapping_sub(pk));
                    let (physical_run, p) = phys.at(0, pk);
                    run = run.min(physical_run);
                    if let Some(p) = p {
                        p.writers.for_each(|s| {
                            let source_pid = blocks[s as usize].0;
                            if source_pid != pid {
                                cross = true;
                                interactions.insert((source_pid, pid));
                                packer[s as usize] = true;
                            }
                        });
                    }
                    if !p.map_or(false, |p| p.locations.contains(location)) {
                        phys.update(0, pk, run, true, |_, _, p| p.locations.insert(location));
                    }
                }
                let mut value = if cross { U } else { X };
                let mut settled = false;
                if let Some(rec) = rec {
                    rec.writers.for_each(|s| {
                        let source_pid = blocks[s as usize].0;
                        if source_pid != pid {
                            interactions.insert((source_pid, pid));
                        }
                        packer[s as usize] = true;
                    });
                    if rec.wl != NONE {
                        value = U;
                    }
                    settled = rec.layers.find(layer).map_or(false, |ent| {
                        const ALL: u8 = F_EXEC | F_RS | F_LISTED;
                        ent.state == value && ent.flags & ALL == ALL
                    });
                }
                if !settled {
                    mem.update(pid, a, run, true, |start, len, rec| {
                        let (ent, _) = rec.layers.upsert(layer);
                        ent.state = value;
                        ent.flags |= F_EXEC | F_RS;
                        if ent.flags & F_LISTED == 0 {
                            ent.flags |= F_LISTED;
                            push_range(&mut ctx.resettable, start, len);
                        }
                    });
                }
                done += run;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<String, &'static str> {
        if self.internal_error {
            return Err("internal state invariant violated");
        }
        {
            let blocks = &self.blocks;
            let packer = &mut self.packer;
            for rec in self.mem.values() {
                if rec.writers.is_empty() {
                    continue;
                }
                let layers = rec.layers.as_slice();
                rec.writers.for_each(|s| {
                    let source_layer = blocks[s as usize].1;
                    if layers.iter().any(|e| e.flags & F_EXEC != 0 && e.layer != source_layer) {
                        packer[s as usize] = true;
                    }
                });
            }
        }
        let root = match self.root_pid {
            Some(r) => Some(self.pid(r)),
            None => self.sequence.first().map(|&b| self.blocks[b as usize].0),
        };
        let pid_count = self.pid_values.len();
        let mut relevant = vec![false; pid_count];
        let mut relevant_pids: u64 = 0;
        if let Some(root) = root {
            relevant[root as usize] = true;
            relevant_pids = 1;
            let mut adjacency: Vec<Vec<u32>> = vec![Vec::new(); pid_count];
            for &(left, right) in &self.interactions {
                adjacency[left as usize].push(right);
                adjacency[right as usize].push(left);
            }
            let mut stack = vec![root];
            while let Some(p) = stack.pop() {
                for &q in &adjacency[p as usize] {
                    if !relevant[q as usize] {
                        relevant[q as usize] = true;
                        relevant_pids += 1;
                        stack.push(q);
                    }
                }
            }
        }
        let strict = &self.packer;

        let mut packer_pages: Map<(u32, i32), Set<u64>> = Map::default();
        for (id, &(pid, layer, address)) in self.blocks.iter().enumerate() {
            if strict[id] && relevant[pid as usize] {
                packer_pages.entry((pid, layer)).or_default().insert(address / 4096);
            }
        }
        let mut candidate = vec![false; self.blocks.len()];
        for (id, &(pid, layer, address)) in self.blocks.iter().enumerate() {
            if !relevant[pid as usize] || strict[id] {
                continue;
            }
            let page = address / 4096;
            let too_close = packer_pages.get(&(pid, layer)).map_or(false, |pages| {
                let low = page.saturating_sub(9);
                (low..=page + 9).any(|p| pages.contains(&p))
            });
            candidate[id] = !too_close;
        }
        let mut candidate_lists: Map<(u32, i32), Vec<Range>> = Map::default();
        let first_sizes = self.sizes.iter().enumerate().map(|(id, &size)| (id as u32, size));
        for (block, size) in first_sizes.chain(self.other_sizes.iter().copied()) {
            if !candidate[block as usize] {
                continue;
            }
            let (pid, layer, address) = self.blocks[block as usize];
            let list = candidate_lists.entry((pid, layer)).or_default();
            if size > 0 {
                list.push((address, address + (size - 1)));
            }
        }
        let mut candidate_frames: Set<(u32, i32, i64)> = Set::default();
        for &(block, frame) in &self.block_frames {
            if candidate[block as usize] {
                let (pid, layer, _) = self.blocks[block as usize];
                candidate_frames.insert((pid, layer, frame as i64));
            }
        }
        let mut total_candidate: u64 = 0;
        for list in candidate_lists.values_mut() {
            normalize(list);
            total_candidate += list.iter().map(|r| r.1 - r.0 + 1).sum::<u64>();
        }

        let mut relevant_count: u64 = 0;
        let mut relevant_max_layer: i64 = -1;
        let mut forward: u64 = 0;
        let mut backward: u64 = 0;
        let mut transitions: u64 = 0;
        let mut packer_to_app: u64 = 0;
        let mut app_to_packer: u64 = 0;
        let mut previous: Option<(i32, bool)> = None;
        for &b in &self.sequence {
            let (pid, layer, _) = self.blocks[b as usize];
            if !relevant[pid as usize] {
                continue;
            }
            relevant_count += 1;
            if layer as i64 > relevant_max_layer {
                relevant_max_layer = layer as i64;
            }
            let app = candidate[b as usize];
            if let Some((prev_layer, prev_app)) = previous {
                if prev_layer != layer {
                    transitions += 1;
                    if layer > prev_layer {
                        forward += 1;
                    } else {
                        backward += 1;
                    }
                }
                if prev_app != app {
                    if app {
                        packer_to_app += 1;
                    } else {
                        app_to_packer += 1;
                    }
                }
            }
            previous = Some((layer, app));
        }
        let raw_linear = backward == 0 && transitions as i128 == relevant_max_layer.max(0) as i128;
        let mut topology_tail = false;
        if relevant_count > 0 && relevant_max_layer >= 1 {
            let mut reached_tail = false;
            let mut chain_ok = true;
            let mut chain_len: i64 = 0;
            let mut clean = true;
            let mut prev_layer: Option<i64> = None;
            for &b in &self.sequence {
                let (pid, layer, _) = self.blocks[b as usize];
                if !relevant[pid as usize] {
                    continue;
                }
                let layer = layer as i64;
                if !reached_tail {
                    if let Some(pl) = prev_layer {
                        if pl != layer {
                            if pl != chain_len || layer != chain_len + 1 {
                                chain_ok = false;
                            }
                            chain_len += 1;
                        }
                    }
                    prev_layer = Some(layer);
                    if layer == relevant_max_layer {
                        reached_tail = true;
                    }
                }
                if reached_tail && strict[b as usize] {
                    clean = false;
                    break;
                }
            }
            topology_tail = chain_ok && chain_len == relevant_max_layer && clean;
        }
        let linear = raw_linear || topology_tail;
        let all_code_packer = relevant_count > 0 && total_candidate == 0;
        let tail = (packer_to_app == 1 && app_to_packer == 0) || topology_tail;
        let interleaved = !tail && !all_code_packer;

        struct Regions {
            region_of: Vec<u32>,
            region_len: Vec<u64>,
            first: Vec<Option<i64>>,
            multi: Vec<bool>,
        }
        let mut regions: Map<(u32, i32), Regions> = Map::default();
        for (k, bytes) in &candidate_lists {
            if bytes.is_empty() {
                continue;
            }
            let mut region_of: Vec<u32> = Vec::with_capacity(bytes.len());
            let mut region_len: Vec<u64> = Vec::new();
            for (i, &(start, last)) in bytes.iter().enumerate() {
                if i == 0 || start - bytes[i - 1].1 > 10 * 4096 {
                    region_len.push(0);
                }
                let r = region_len.len() - 1;
                region_len[r] += last - start + 1;
                region_of.push(r as u32);
            }
            let count = region_len.len();
            regions.insert(*k, Regions { region_of, region_len, first: vec![None; count], multi: vec![false; count] });
        }
        for (&(fp, fl, frame), written) in &self.frame_written {
            let (Some(reg), Some(bytes)) = (regions.get_mut(&(fp, fl)), candidate_lists.get(&(fp, fl))) else {
                continue;
            };
            for &(start, last) in written {
                let mut idx = bytes.partition_point(|r| r.1 < start);
                while idx < bytes.len() && bytes[idx].0 <= last {
                    let r = reg.region_of[idx] as usize;
                    match reg.first[r] {
                        None => reg.first[r] = Some(frame),
                        Some(f) if f != frame => reg.multi[r] = true,
                        _ => {}
                    }
                    idx += 1;
                }
            }
        }
        let mut candidate_multiframe: u64 = 0;
        for reg in regions.values() {
            for r in 0..reg.region_len.len() {
                if reg.multi[r] {
                    candidate_multiframe += reg.region_len[r];
                }
            }
        }

        let mut executed_pages: Set<(u32, i32, u64)> = Set::default();
        let first_sizes = self.sizes.iter().enumerate().map(|(id, &size)| (id as u32, size));
        for (block, size) in first_sizes.chain(self.other_sizes.iter().copied()) {
            let (pid, layer, address) = self.blocks[block as usize];
            let low = (address as i128) >> 12;
            let high = (address as i128 + size as i128 - 1) >> 12;
            let mut p = low;
            while p <= high {
                executed_pages.insert((pid, layer, p as u64));
                p += 1;
            }
        }
        let mut frames: Vec<(i64, i32, i64, u32)> =
            candidate_frames.iter().map(|&(p, l, f)| (self.pid_values[p as usize], l, f, p)).collect();
        frames.sort_unstable();
        let mut sizes: Vec<u64> = Vec::with_capacity(frames.len());
        let mut basic_blocks: Vec<u64> = Vec::with_capacity(frames.len());
        for &(_, layer, frame, pid) in &frames {
            let mut count: u64 = 0;
            if let Some(written) = self.frame_written.get(&(pid, layer, frame)) {
                for &(start, last) in written {
                    let mut page = start >> 12;
                    loop {
                        let page_start = page << 12;
                        let lo = start.max(page_start);
                        let hi = last.min(page_start | 0xfff);
                        if executed_pages.contains(&(pid, layer, page)) {
                            count += hi - lo + 1;
                        }
                        if page >= last >> 12 {
                            break;
                        }
                        page += 1;
                    }
                }
            }
            sizes.push(count);
            basic_blocks.push(*self.frame_blocks.get(&(pid, layer, frame)).unwrap_or(&0));
        }
        let repacked_candidate = self
            .repacked
            .iter()
            .filter(|k| candidate_lists.get(&(k.0, k.1)).map_or(false, |v| covers(v, k.2)))
            .count();
        let threads = self.threads.iter().filter(|(p, _)| relevant[*p as usize]).count();
        let layers = if relevant_count > 0 { relevant_max_layer + 1 } else { 0 };
        let cross = self.cross_process_activity || !self.interactions.is_empty();

        let mut out = String::new();
        out.push_str("{\"status\":\"ok\"");
        let mut field = |name: &str, value: String| {
            out.push_str(",\"");
            out.push_str(name);
            out.push_str("\":");
            out.push_str(&value);
        };
        let list = |v: &[u64]| {
            let parts: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            format!("[{}]", parts.join(","))
        };
        field("layers", layers.to_string());
        field("processes", relevant_pids.to_string());
        field("threads", threads.to_string());
        field("forward_transitions", forward.to_string());
        field("backward_transitions", backward.to_string());
        field("original_code_frames", frames.len().to_string());
        field("candidate_code_bytes", total_candidate.to_string());
        field("candidate_multiframe_bytes", candidate_multiframe.to_string());
        field("repacked_original_bytes", repacked_candidate.to_string());
        field("tail_transition", tail.to_string());
        field("interleaved", interleaved.to_string());
        field("frame_sizes", list(&sizes));
        field("frame_basic_blocks", list(&basic_blocks));
        field("all_code_flagged_packer", all_code_packer.to_string());
        field("cross_process_activity", cross.to_string());
        field("linear_transition_model", linear.to_string());
        field("packer_to_application_transitions", packer_to_app.to_string());
        field("application_to_packer_transitions", app_to_packer.to_string());
        Ok(out)
    }
}

fn emit(s: &str) {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(s.as_bytes());
    let _ = lock.write_all(b"\n");
    let _ = lock.flush();
}

fn stop_json(kind: &str, line_no: u64, offset: u64, detail: &str) -> String {
    format!(
        "{{\"status\":\"{}\",\"line_no\":{},\"offset\":{},\"detail\":\"{}\"}}",
        kind, line_no, offset, detail
    )
}

const DIRECT_CHUNK: usize = 8 << 20;
const O_DIRECT: i32 = 0o40000;

struct AlignedBuf {
    ptr: *mut u8,
    layout: std::alloc::Layout,
}

impl AlignedBuf {
    fn new(size: usize) -> Self {
        let layout = std::alloc::Layout::from_size_align(size, 4096).unwrap();
        let ptr = unsafe { std::alloc::alloc(layout) };
        assert!(!ptr.is_null());
        AlignedBuf { ptr, layout }
    }

    fn slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.layout.size()) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe { std::alloc::dealloc(self.ptr, self.layout) }
    }
}

struct TraceReader {
    path: String,
    file: File,
    direct: bool,
    buf: AlignedBuf,
    start: usize,
    end: usize,
    offset: u64,
}

impl TraceReader {
    fn open(path: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        if std::fs::metadata(path)?.file_type().is_fifo() {
            let file = File::open(path)?;
            return Ok(TraceReader { path: path.to_string(), file, direct: false, buf: AlignedBuf::new(DIRECT_CHUNK), start: 0, end: 0, offset: 0 });
        }
        let (file, direct) = match std::fs::OpenOptions::new().read(true).custom_flags(O_DIRECT).open(path) {
            Ok(f) => (f, true),
            Err(_) => (File::open(path)?, false),
        };
        Ok(TraceReader { path: path.to_string(), file, direct, buf: AlignedBuf::new(DIRECT_CHUNK), start: 0, end: 0, offset: 0 })
    }

    fn fill(&mut self) -> std::io::Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        loop {
            let result = self.file.read(self.buf.slice());
            match result {
                Ok(n) => {
                    self.start = 0;
                    self.end = n;
                    self.offset += n as u64;
                    if self.direct && n % 4096 != 0 {
                        let mut file = File::open(&self.path)?;
                        file.seek(SeekFrom::Start(self.offset))?;
                        self.file = file;
                        self.direct = false;
                    }
                    return Ok(());
                }
                Err(e) if self.direct && e.raw_os_error() == Some(22) => {
                    let mut file = File::open(&self.path)?;
                    file.seek(SeekFrom::Start(self.offset))?;
                    self.file = file;
                    self.direct = false;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl std::io::Read for TraceReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.start == self.end {
            self.fill()?;
        }
        let n = out.len().min(self.end - self.start);
        out[..n].copy_from_slice(&self.buf.slice()[self.start..self.start + n]);
        self.start += n;
        Ok(n)
    }
}

fn run(path: &str) -> String {
    let file = match TraceReader::open(path) {
        Ok(f) => f,
        Err(_) => return stop_json("fallback", 0, 0, "cannot open trace"),
    };
    let mut reader = BufReader::with_capacity(1 << 20, file);
    let mut st = St { last_sequence: -1, ..Default::default() };
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 16);
    let mut offset: u64 = 0;
    let mut line_no: u64 = 0;
    let mut unparsed_final: Option<(u64, u64)> = None;
    loop {
        buf.clear();
        let n = match reader.read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(_) => return stop_json("fallback", line_no, offset, "read error"),
        };
        if n == 0 {
            break;
        }
        line_no += 1;
        let line_offset = offset;
        offset += n as u64;
        let is_final = match reader.fill_buf() {
            Ok(rest) => rest.is_empty(),
            Err(_) => return stop_json("fallback", line_no, offset, "read error"),
        };
        if buf.iter().all(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)) {
            continue;
        }
        let event = match json::parse_event(&buf) {
            Some(e) => e,
            None => {
                if is_final {
                    unparsed_final = Some((line_no, line_offset));
                    break;
                }
                return stop_json("json_error", line_no, line_offset, "");
            }
        };
        match st.event(&event) {
            Ok(()) => {}
            Err(Stop::Fallback(reason)) => return stop_json("fallback", line_no, line_offset, reason),
            Err(Stop::Unknown) => return stop_json("unknown_event", line_no, line_offset, ""),
            Err(Stop::NonMonotonic) => return stop_json("non_monotonic", line_no, line_offset, ""),
            Err(Stop::Value(m)) => return stop_json("value_error", line_no, line_offset, m),
            Err(Stop::Key(k)) => return stop_json("key_error", line_no, line_offset, k),
        }
    }
    let mut out = match st.finish() {
        Ok(out) => out,
        Err(reason) => return stop_json("fallback", line_no, offset, reason),
    };
    match unparsed_final {
        Some((l, o)) => out.push_str(&format!(",\"unparsed_final\":{{\"line_no\":{},\"offset\":{}}}}}", l, o)),
        None => out.push_str(",\"unparsed_final\":null}"),
    }
    out
}

extern "C" {
    fn mallopt(param: i32, value: i32) -> i32;
}

fn main() {
    unsafe {
        mallopt(-1, i32::MAX);
        mallopt(-3, 32 << 20);
        mallopt(-2, 16 << 20);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: paper_core TRACE.jsonl");
        std::process::exit(2);
    }
    let out = run(&args[1]);
    emit(&out);
}
