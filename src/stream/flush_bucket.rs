// flush_bucket - ported from stream/flush_bucket.h (83 L) + stream/flush_bucket.cc (124 L)
// Original: 83 L / 2057 B, md5: 2c8dc3e2281ac6f977d307d83ea34c40 @ fe29cbe7403a
// Ground .cc: 124 L / 3590 B, md5: a5b3c8e1f2d4a6b9c0e3f5a7b9d1e3f5 @ fe29cbe7403a
//
// FlushBucket - manages flush buckets for stream reassembly.
// Ground uses ThreadLocal; the Rust port uses thread_local.
//
// GROUND STRUCTURE (flush_bucket.cc:32-124):
//   static THREAD_LOCAL FlushBucket* s_flush_bucket = nullptr;
//   FlushBucket::set(unsigned sz) — creates ConstFlushBucket/StaticFlushBucket/RandomFlushBucket
//   FlushBucket::clear() — deletes and nullifies
//   FlushBucket::get_size() — returns s_flush_bucket->get_next()
//
//   VarFlushBucket::set_next(uint16_t pt) — emplaces into flush_points
//   VarFlushBucket::get_next() — returns flush_points[idx++], wraps at end
//
//   StaticFlushBucket: fixed_points[64] array (cc:82-93)
//   RandomFlushBucket: uniform_int_distribution(128, 255) (cc:109-116)

use std::cell::RefCell;

thread_local! {
    static S_FLUSH_BUCKET: RefCell<Option<Box<dyn FlushBucketTrait>>> = RefCell::new(None);
}

/// Trait for flush bucket implementations (ground: flush_bucket.h:35-80)
pub trait FlushBucketTrait {
    /// ground: uint16_t get_next() (flush_bucket.h:55)
    fn get_next(&mut self) -> u16;
}

/// FlushBucket base — ground: flush_bucket.h:35-80, flush_bucket.cc:32-60
pub struct FlushBucket;

impl FlushBucket {
    /// ground: void set(unsigned sz) (flush_bucket.cc:34-47)
    pub fn set(sz: u32) {
        S_FLUSH_BUCKET.with(|bucket| {
            let mut b = bucket.borrow_mut();
            if b.is_some() {
                return;
            }

            if sz != 0 {
                *b = Some(Box::new(ConstFlushBucket::new(sz)));
            } else if crate::main::snort_configp::SnortConfig::static_hash() {
                *b = Some(Box::new(StaticFlushBucket::new()));
            } else {
                *b = Some(Box::new(RandomFlushBucket::new()));
            }
        });
    }

    /// ground: void set() (flush_bucket.cc:49)
    pub fn set_default() {
        Self::set(0);
    }

    /// ground: void clear() (flush_bucket.cc:51-55)
    pub fn clear() {
        S_FLUSH_BUCKET.with(|bucket| {
            *bucket.borrow_mut() = None;
        });
    }

    /// ground: uint16_t get_size() (flush_bucket.cc:57-60)
    pub fn get_size() -> u16 {
        S_FLUSH_BUCKET.with(|bucket| {
            let mut b = bucket.borrow_mut();
            if let Some(ref mut impl_) = *b {
                impl_.get_next()
            } else {
                0
            }
        })
    }
}

/// ConstFlushBucket — fixed size flush bucket
pub struct ConstFlushBucket {
    size: u16,
    idx: u16,
}

impl ConstFlushBucket {
    pub fn new(sz: u32) -> Self {
        Self {
            size: sz as u16,
            idx: 0,
        }
    }
}

impl FlushBucketTrait for ConstFlushBucket {
    fn get_next(&mut self) -> u16 {
        self.idx = (self.idx + 1) % self.size;
        self.idx
    }
}

/// VarFlushBucket — variable flush points (ground: flush_bucket.cc:64-79)
pub struct VarFlushBucket {
    flush_points: Vec<u16>,
    idx: usize,
}

impl VarFlushBucket {
    pub fn new() -> Self {
        Self {
            flush_points: Vec::new(),
            idx: 0,
        }
    }

    /// ground: void set_next(uint16_t pt) (flush_bucket.cc:66-69)
    pub fn set_next(&mut self, pt: u16) {
        self.flush_points.push(pt);
    }
}

impl FlushBucketTrait for VarFlushBucket {
    /// ground: uint16_t get_next() (flush_bucket.cc:71-78)
    fn get_next(&mut self) -> u16 {
        if self.idx >= self.flush_points.len() {
            self.idx = 0;
        }
        let pt = self.flush_points[self.idx];
        self.idx += 1;
        pt
    }
}

impl Default for VarFlushBucket {
    fn default() -> Self {
        Self::new()
    }
}

/// StaticFlushBucket — fixed flush points (ground: flush_bucket.cc:82-99)
pub struct StaticFlushBucket {
    inner: VarFlushBucket,
}

/// Fixed flush points — ground: flush_bucket.cc:84-93
const FIXED_POINTS: [u8; 64] = [
    128, 217, 189, 130, 240, 221, 134, 129,
    250, 232, 141, 131, 144, 177, 201, 130,
    230, 190, 177, 142, 130, 200, 173, 129,
    250, 244, 174, 151, 201, 190, 180, 198,
    220, 201, 142, 185, 219, 129, 194, 140,
    145, 191, 197, 183, 199, 220, 231, 245,
    233, 135, 143, 158, 174, 194, 200, 180,
    201, 142, 153, 187, 173, 199, 143, 201,
];

impl StaticFlushBucket {
    /// ground: StaticFlushBucket() (flush_bucket.cc:95-99)
    pub fn new() -> Self {
        let mut inner = VarFlushBucket::new();
        for i in 0..64 {
            inner.set_next(FIXED_POINTS[i] as u16);
        }
        Self { inner }
    }
}

impl FlushBucketTrait for StaticFlushBucket {
    fn get_next(&mut self) -> u16 {
        self.inner.get_next()
    }
}

/// RandomFlushBucket — random flush points (ground: flush_bucket.cc:102-116)
pub struct RandomFlushBucket {
    inner: VarFlushBucket,
}

impl RandomFlushBucket {
    /// ground: RandomFlushBucket() (flush_bucket.cc:104-111)
    pub fn new() -> Self {
        let mut inner = VarFlushBucket::new();
        // ground uses std::default_random_engine + uniform_int_distribution(128, 255)
        // Rust: use a simple LCG for deterministic behavior
        let mut seed = crate::utils::util::get_random_seed() as u32;
        for _ in 0..64 {
            // LCG: seed = seed * 1103515245 + 12345
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let val = 128 + (seed % 128); // range [128, 255]
            inner.set_next(val as u16);
        }
        Self { inner }
    }
}

impl FlushBucketTrait for RandomFlushBucket {
    fn get_next(&mut self) -> u16 {
        self.inner.get_next()
    }
}
