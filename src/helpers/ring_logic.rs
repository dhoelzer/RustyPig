// ring_logic.rs — Phase 1, Step 11 (row 1037).
// Ground: helpers/ring_logic.h 105 L / 2329 B / md5 1cc5c0dc8b49ad3780fb596fb3647dfa.

#![allow(dead_code)]

use std::sync::atomic::{AtomicI32, Ordering};

/// Ring logic for simple ring implementation (ground: RingLogic).
pub struct RingLogic {
    sz: i32,
    rx: AtomicI32,
    wx: AtomicI32,
}

impl RingLogic {
    pub fn new(size: i32) -> Self {
        Self {
            sz: size,
            rx: AtomicI32::new(0),
            wx: AtomicI32::new(1),
        }
    }

    fn next(&self, ix: i32) -> i32 {
        let nx = ix + 1;
        if nx < self.sz {
            nx
        } else {
            0
        }
    }

    /// Return next available position or -1.
    pub fn read(&self) -> i32 {
        let nx = self.next(self.rx.load(Ordering::SeqCst));
        if nx == self.wx.load(Ordering::SeqCst) {
            -1
        } else {
            nx
        }
    }

    /// Return next available position or -1.
    pub fn write(&self) -> i32 {
        let nx = self.next(self.wx.load(Ordering::SeqCst));
        if nx == self.rx.load(Ordering::SeqCst) {
            -1
        } else {
            self.wx.load(Ordering::SeqCst)
        }
    }

    /// Return true if index advanced.
    pub fn push(&self) -> bool {
        let nx = self.next(self.wx.load(Ordering::SeqCst));
        if nx == self.rx.load(Ordering::SeqCst) {
            false
        } else {
            self.wx.store(nx, Ordering::SeqCst);
            true
        }
    }

    /// Return true if index advanced.
    pub fn pop(&self) -> bool {
        let nx = self.next(self.rx.load(Ordering::SeqCst));
        if nx == self.wx.load(Ordering::SeqCst) {
            false
        } else {
            self.rx.store(nx, Ordering::SeqCst);
            true
        }
    }

    pub fn count(&self) -> i32 {
        let c = self.wx.load(Ordering::SeqCst) - self.rx.load(Ordering::SeqCst) - 1;
        if c < 0 {
            c + self.sz
        } else {
            c
        }
    }

    pub fn full(&self) -> bool {
        self.count() == self.sz
    }

    pub fn empty(&self) -> bool {
        self.count() == 0
    }
}
