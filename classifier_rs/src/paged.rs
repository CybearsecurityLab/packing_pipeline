use std::collections::HashMap;

use crate::{Map, Set};
use std::hash::Hash;
use std::rc::Rc;

const PAGE: usize = 4096;
const FEW: usize = 16;

pub enum Tiny<T> {
    Zero,
    One(T),
    Few(Rc<Vec<T>>),
    Lots(Rc<Set<T>>),
}

impl<T> Default for Tiny<T> {
    fn default() -> Self {
        Tiny::Zero
    }
}

impl<T: Copy> Clone for Tiny<T> {
    fn clone(&self) -> Self {
        match self {
            Tiny::Zero => Tiny::Zero,
            Tiny::One(x) => Tiny::One(*x),
            Tiny::Few(items) => Tiny::Few(Rc::clone(items)),
            Tiny::Lots(set) => Tiny::Lots(Rc::clone(set)),
        }
    }
}

impl<T: Copy + Ord + Hash> Tiny<T> {
    #[inline]
    pub fn contains(&self, v: T) -> bool {
        match self {
            Tiny::Zero => false,
            Tiny::One(x) => *x == v,
            Tiny::Few(items) => items.contains(&v),
            Tiny::Lots(set) => set.contains(&v),
        }
    }

    #[inline]
    pub fn insert(&mut self, v: T) {
        if self.contains(v) {
            return;
        }
        match self {
            Tiny::Zero => *self = Tiny::One(v),
            Tiny::One(x) => {
                let pair = if *x < v { vec![*x, v] } else { vec![v, *x] };
                *self = Tiny::Few(Rc::new(pair));
            }
            Tiny::Few(items) => {
                if items.len() < FEW {
                    let at = items.partition_point(|x| *x < v);
                    Rc::make_mut(items).insert(at, v);
                } else {
                    let mut set: Set<T> = items.iter().copied().collect();
                    set.insert(v);
                    *self = Tiny::Lots(Rc::new(set));
                }
            }
            Tiny::Lots(set) => {
                Rc::make_mut(set).insert(v);
            }
        }
    }

    pub fn contains_all(&self, other: &Tiny<T>) -> bool {
        self.shares(other) || !other.any(|v| !self.contains(v))
    }

    pub fn union(&mut self, other: &Tiny<T>) {
        if self.is_empty() {
            *self = other.clone();
        } else if !self.shares(other) {
            other.for_each(|v| self.insert(v));
        }
    }

    fn shares(&self, other: &Tiny<T>) -> bool {
        match (self, other) {
            (Tiny::Few(a), Tiny::Few(b)) => Rc::ptr_eq(a, b),
            (Tiny::Lots(a), Tiny::Lots(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }

    #[inline]
    pub fn same(&self, other: &Tiny<T>) -> bool {
        match (self, other) {
            (Tiny::Zero, Tiny::Zero) => true,
            (Tiny::One(a), Tiny::One(b)) => a == b,
            (Tiny::Few(a), Tiny::Few(b)) => Rc::ptr_eq(a, b) || a == b,
            (Tiny::Lots(a), Tiny::Lots(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        matches!(self, Tiny::Zero)
    }

    #[inline]
    pub fn for_each(&self, mut f: impl FnMut(T)) {
        match self {
            Tiny::Zero => {}
            Tiny::One(x) => f(*x),
            Tiny::Few(items) => items.iter().for_each(|&x| f(x)),
            Tiny::Lots(set) => set.iter().for_each(|&x| f(x)),
        }
    }

    #[inline]
    pub fn any(&self, mut f: impl FnMut(T) -> bool) -> bool {
        match self {
            Tiny::Zero => false,
            Tiny::One(x) => f(*x),
            Tiny::Few(items) => items.iter().any(|&x| f(x)),
            Tiny::Lots(set) => set.iter().any(|&x| f(x)),
        }
    }
}

pub trait Rec: Default + Clone {
    fn same(&self, other: &Self) -> bool;
}

struct Page<R> {
    starts: Vec<u16>,
    recs: Vec<R>,
}

impl<R: Rec> Page<R> {
    fn new() -> Self {
        Page { starts: vec![0], recs: vec![R::default()] }
    }

    #[inline]
    fn locate(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s as usize <= offset) - 1
    }

    #[inline]
    fn end(&self, run: usize) -> usize {
        self.starts.get(run + 1).map_or(PAGE, |&s| s as usize)
    }

    #[inline]
    fn split(&mut self, offset: usize) -> usize {
        let run = self.locate(offset);
        if self.starts[run] as usize == offset {
            return run;
        }
        let copy = self.recs[run].clone();
        self.starts.insert(run + 1, offset as u16);
        self.recs.insert(run + 1, copy);
        run + 1
    }

    fn join(&mut self, first: usize, last: usize) {
        let last = last.min(self.recs.len() - 1);
        let first = first.max(1);
        if first > last {
            return;
        }
        if last - first < 4 {
            for run in (first..=last).rev() {
                if self.recs[run].same(&self.recs[run - 1]) {
                    self.starts.remove(run);
                    self.recs.remove(run);
                }
            }
            return;
        }
        let mut kept = first;
        for run in first..=last {
            if self.recs[run].same(&self.recs[kept - 1]) {
                continue;
            }
            self.recs.swap(kept, run);
            self.starts[kept] = self.starts[run];
            kept += 1;
        }
        self.recs.drain(kept..=last);
        self.starts.drain(kept..=last);
    }
}

pub struct Paged<R> {
    index: Map<(u32, u64), u32>,
    pages: Vec<Page<R>>,
    recent: Option<((u32, u64), u32)>,
}

impl<R> Default for Paged<R> {
    fn default() -> Self {
        Paged { index: HashMap::default(), pages: Vec::new(), recent: None }
    }
}

impl<R: Rec> Paged<R> {
    #[inline]
    fn find(&mut self, key: (u32, u64)) -> Option<usize> {
        if let Some((recent, id)) = self.recent {
            if recent == key {
                return Some(id as usize);
            }
        }
        let id = *self.index.get(&key)?;
        self.recent = Some((key, id));
        Some(id as usize)
    }

    fn create(&mut self, key: (u32, u64)) -> usize {
        let id = self.pages.len() as u32;
        self.pages.push(Page::new());
        self.index.insert(key, id);
        self.recent = Some((key, id));
        id as usize
    }

    #[inline]
    pub fn at(&mut self, space: u32, address: u64) -> (u64, Option<&R>) {
        let offset = (address % PAGE as u64) as usize;
        match self.find((space, address / PAGE as u64)) {
            None => ((PAGE - offset) as u64, None),
            Some(id) => {
                let page = &self.pages[id];
                let run = page.locate(offset);
                ((page.end(run) - offset) as u64, Some(&page.recs[run]))
            }
        }
    }

    #[inline]
    pub fn update(
        &mut self,
        space: u32,
        start: u64,
        len: u64,
        create: bool,
        mut f: impl FnMut(u64, u64, &mut R),
    ) {
        let mut address = start;
        let mut left = len;
        while left > 0 {
            let low = (address % PAGE as u64) as usize;
            let take = left.min((PAGE - low) as u64);
            let high = low + take as usize;
            let key = (space, address / PAGE as u64);
            let id = match self.find(key) {
                Some(id) => Some(id),
                None if create => Some(self.create(key)),
                None => None,
            };
            if let Some(id) = id {
                let page = &mut self.pages[id];
                let first = page.split(low);
                let stop = if high < PAGE { page.split(high) } else { page.recs.len() };
                for run in first..stop {
                    let begin = page.starts[run] as usize;
                    let size = (page.end(run) - begin) as u64;
                    f(address + (begin - low) as u64, size, &mut page.recs[run]);
                }
                page.join(first, stop);
            }
            address = address.wrapping_add(take);
            left -= take;
        }
    }

    pub fn values(&self) -> impl Iterator<Item = &R> {
        self.pages.iter().flat_map(|page| page.recs.iter())
    }
}
