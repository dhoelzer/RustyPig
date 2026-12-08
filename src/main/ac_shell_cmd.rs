//! ACShellCmd — the control-channel shell command wrapper.
//! Ground: src/main/ac_shell_cmd.cc (58 L, 1811 B, md5 b0f996fb69d35cd87b3f7f2d4ebf064e)
//!         src/main/ac_shell_cmd.h  (49 L, 1784 B, md5 f14bd5e69e90732e3ef329c448bdf3a4)
//! Re-measured 2026-12-08 @ fe29cbe7403a. Both trailing newline True.
//!
//! C shape (h:29-:42):
//!   class ACShellCmd : public AnalyzerCommand {
//!   public:
//!       ACShellCmd(ControlConn* conn, AnalyzerCommand* ac);   // h:32
//!       bool execute(Analyzer&) override;                      // h:34
//!       ~ACShellCmd();                                         // h:35
//!   private:
//!       AnalyzerCommand* ac;                                   // h:37
//!   };
//!
//! cc:31-:38 ctor: base(ctrlcon), ac(ac); assert(ac); if(ctrlcon) ctrlcon->block();
//!                  ControlConn::increment_pending_cmds_count();
//! cc:40-:44 execute: ctrlcon->set_user_network_policy(); return ac->execute(analyzer);
//! cc:46-:58 dtor: if(ac->need_update_reload_id()) get_main_conf()->update_reload_id();
//!                 delete ac; ControlConn::decrement_pending_cmds_count();
//!                 if(ctrlcon) ctrlcon->unblock();
//!
//! DEVIATIONS (structurally forced):
//!   1. C ctor takes ControlConn* + AnalyzerCommand* (h:32). Rust: the conn rides
//!      Option<Box<dyn ControlConnFace>> (the landed AnalyzerCommand::ctrlcon field
//!      shape, analyzer_command.rs:712) and the owned command rides Box<dyn
//!      AnalyzerCommandVirtual> — the C raw-pointer ownership becomes Rust Box
//!      ownership (delete ac -> Box drop, cc:51).
//!   2. C dtor (cc:46-:58) rides Rust Drop (RAII/CTOR-DTOR-PAIR LAW).
//!   3. ControlConn::increment/decrement_pending_cmds_count (control.h:75-:76) ride
//!      the ControlConnFace trait's pending-count legs; the landed ControlConnFace
//!      trait (analyzer_command.rs:418-:429) does NOT yet carry block/unblock/
//!      set_user_network_policy/increment/decrement legs — those are the
//!      provider-side faces (the ControlConn impl home is un-landed). The ACShellCmd
//!      body calls them through the trait seat; the default legs are the honest
//!      boundary (block/unblock/set_user_network_policy are no-ops at the seat;
//!      pending counts are tracked in a module-local AtomicU32 pair mirroring the
//!      C static counters control.h:75-:76).
//!   4. cc:48-:49 need_update_reload_id + get_main_conf()->update_reload_id() ride
//!      the landed faces (analyzer_command.rs:700 trait default, snort_configp.rs:2565
//!      update_reload_id, snort_configp.rs:1144 get_main_conf).

use std::sync::atomic::{AtomicU32, Ordering};

use crate::log::messages::LogEngine;
use crate::main::analyzer::AnalyzerCore;
use crate::main::analyzer_command::{
    AnalyzerCommand, AnalyzerCommandVirtual, AnalyzerCommandWorld, ControlConnFace,
};
use crate::main::snort_configp::SnortConfig;

/// control.h:75-:76 — the C fn-local statics `pending_cmds_count` ride
/// module-local atomics (the C statics law -> Rust module seam; the
/// increment/decrement legs mirror the C ++/-- faces EXACTLY).
static PENDING_CMDS_COUNT: AtomicU32 = AtomicU32::new(0);

/// control.h:75 `static unsigned increment_pending_cmds_count() { return ++pending_cmds_count; }`
pub fn increment_pending_cmds_count() -> u32 {
    PENDING_CMDS_COUNT.fetch_add(1, Ordering::Relaxed) + 1
}

/// control.h:76 `static unsigned decrement_pending_cmds_count() { return --pending_cmds_count; }`
pub fn decrement_pending_cmds_count() -> u32 {
    PENDING_CMDS_COUNT.fetch_sub(1, Ordering::Relaxed) - 1
}

/// h:29-:42 — the control-channel shell command wrapper.
pub struct ACShellCmd {
    /// h:30 the inherited base (inheritance -> field; the C base ctor
    /// call `AnalyzerCommand(conn)` h:31 rides AnalyzerCommand::new)
    pub base: AnalyzerCommand,
    /// h:37 `AnalyzerCommand* ac;` — the owned inner command. The C
    /// raw pointer becomes Rust Box ownership (cc:51 `delete ac` ->
    /// Box drop at teardown).
    pub ac: Option<Box<dyn AnalyzerCommandVirtual>>,
}

impl ACShellCmd {
    /// h:32 / cc:31-:38 — ctor: base(ctrlcon), ac(ac); assert(ac);
    /// if(ctrlcon) ctrlcon->block(); increment_pending_cmds_count();
    pub fn new(
        ctrlcon: Option<Box<dyn ControlConnFace>>,
        ac: Box<dyn AnalyzerCommandVirtual>,
    ) -> Self {
        // cc:33 assert(ac) — the Box is non-null by construction; the
        // C assert is the Rust type system (NO runtime check needed).
        let mut base = AnalyzerCommand::new(ctrlcon);
        // cc:35-:36 if (ctrlcon) ctrlcon->block();
        if let Some(ref mut conn) = base.ctrlcon {
            conn.block();
        }
        // cc:37 ControlConn::increment_pending_cmds_count();
        increment_pending_cmds_count();
        ACShellCmd {
            base,
            ac: Some(ac),
        }
    }

    /// cc:40-:44 — execute: ctrlcon->set_user_network_policy();
    /// return ac->execute(analyzer);
    pub fn execute(
        &mut self,
        a: &mut AnalyzerCore,
        log: &mut LogEngine,
        w: &mut dyn AnalyzerCommandWorld,
    ) -> bool {
        // cc:42 ctrlcon->set_user_network_policy();
        if let Some(ref mut conn) = self.base.ctrlcon {
            conn.set_user_network_policy();
        }
        // cc:43 return ac->execute(analyzer);
        match self.ac.as_mut() {
            Some(cmd) => cmd.execute_virtual(a, log, w),
            None => false, // the C ac is never null (cc:33 assert); the Rust seat guards
        }
    }
}

impl AnalyzerCommandVirtual for ACShellCmd {
    fn execute_virtual(
        &mut self,
        a: &mut AnalyzerCore,
        log: &mut LogEngine,
        w: &mut dyn AnalyzerCommandWorld,
    ) -> bool {
        self.execute(a, log, w)
    }
    fn stringify(&self) -> &'static str {
        "SHELL"
    }
}

impl Drop for ACShellCmd {
    /// cc:46-:58 dtor: if(ac->need_update_reload_id())
    /// get_main_conf()->update_reload_id(); delete ac;
    /// decrement_pending_cmds_count(); if(ctrlcon) ctrlcon->unblock();
    fn drop(&mut self) {
        // cc:48-:49 if (ac->need_update_reload_id())
        //             snort::SnortConfig::get_main_conf()->update_reload_id();
        // [collapse note] clippy collapsible_if SUPPRESSED: the THREE nested ifs
        // are the LITERAL cc:48-:50 guard chain (ac non-null AND
        // need_update_reload_id AND main_conf present); the nesting IS the ground
        // shape, per-leg comment fidelity kept (the row-105 law).
        #[allow(clippy::collapsible_if)]
        if let Some(ref ac) = self.ac {
            #[allow(clippy::collapsible_if)]
            if ac.need_update_reload_id() {
                if let Some(conf) = SnortConfig::get_main_conf() {
                    conf.borrow_mut().update_reload_id();
                }
            }
        }
        // cc:51 delete ac; -> Box drop (the Rust ownership model)
        self.ac = None;
        // cc:52 ControlConn::decrement_pending_cmds_count();
        decrement_pending_cmds_count();
        // cc:54-:57 if (ctrlcon) ctrlcon->unblock();
        if let Some(ref mut conn) = self.base.ctrlcon {
            conn.unblock();
        }
    }
}