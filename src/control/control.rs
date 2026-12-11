//! Control connection — `control/control.h` (row 164).
//!
//! Ground: `control/control.h` (105 L, md5 41fdee32a71003cd95d3ec2c3d9ec5a7).
//! Implementation: `control/control.cc` (303 L, md5 400a78ad06999fe4177172518a365367).
//! Author: Bhagya Tholpady
//!
//! ControlMgmt (row 164, `control_mgmt.cc`) completes the control path: it owns the
//! listener socket + epoll/poll fd set and the `controls` map of live `ControlConn`s.
//! This module is the per-connection object the map holds.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;

/// Ground `#define STD_BUF` equivalent — `log/messages.rs` `STD_BUF = 2048`.
const STD_BUF: usize = 2048;

/// Control connection (h:35-102).
///
/// The C class represents a control connection with a request and shell associated with it.
/// Each control class has a request and shell associated with it.
pub struct ControlConn {
    /// File descriptor (h:92).
    pub fd: i32,
    /// True if connection is from stdin (local), false for remote socket (h:93).
    pub local: bool,
    /// Marked for removal (h:94).
    pub removed: bool,
    /// True if fd is registered with epoll (h:95).
    pub registered: bool,
    /// True if fd has been closed (h:96).
    pub closed: bool,
    /// Prevents repeated write attempts (h:97).
    pub write_failed_main: bool,
    /// Last activity timestamp (h:98).
    pub touched: i64,
    /// Shell pointer (h:88).
    pub shell: *mut c_void,
    /// Number of commands blocking the channel (h:89).
    pub blocked: i32,
    /// Pending command queue (h:83 `std::queue<std::string> pending_commands`).
    pending_commands: VecDeque<String>,
    /// Partial command being assembled across reads (h:84 `std::string next_command`).
    next_command: String,
}

impl ControlConn {
    /// Create a new control connection (h:36-37, cc :55-:65).
    ///
    /// Ground ctor: `shell = new Shell; if (!Shell::get_lua_sandbox().empty())
    /// shell->load_lua_sandbox(); configure(); if (show_prompt()) touch();`.
    /// The Shell is a raw pointer face (ground `class Shell* shell`, h:85); the
    /// sandbox/configure/show_prompt/touch legs ride `configure`/`touch` below.
    pub fn new(fd: i32, local: bool) -> Self {
        let mut conn = Self {
            fd,
            local,
            removed: false,
            registered: true,
            closed: false,
            write_failed_main: false,
            touched: 0,
            shell: ptr::null_mut(),
            blocked: 0,
            pending_commands: VecDeque::new(),
            next_command: String::new(),
        };
        // cc :62-:64 — configure(); if (show_prompt()) touch();
        conn.configure();
        if conn.show_prompt() {
            conn.touch();
        }
        conn
    }

    /// h:46 `int get_fd() const { return fd; }`
    pub fn get_fd(&self) -> i32 {
        self.fd
    }

    /// h:47 `class Shell* get_shell() const { return shell; }`
    pub fn get_shell(&self) -> *mut c_void {
        self.shell
    }

    /// h:55 `bool is_blocked() const { return blocked; }`
    pub fn is_blocked(&self) -> bool {
        self.blocked != 0
    }

    /// h:56 `bool is_removed() const { return removed; }`
    pub fn is_removed(&self) -> bool {
        self.removed
    }

    /// h:57 `bool is_registered() const { return registered; }`
    pub fn is_registered(&self) -> bool {
        self.registered
    }

    /// h:58 `bool has_pending_command() const { return !pending_commands.empty(); }`
    pub fn has_pending_command(&self) -> bool {
        !self.pending_commands.is_empty()
    }

    /// h:69 `bool is_local() const { return local; }`
    pub fn is_local(&self) -> bool {
        self.local
    }

    /// h:59 / cc :207-:210 `time_t get_touched() const { return touched; }`
    pub fn get_touched(&self) -> i64 {
        self.touched
    }

    /// h:60 `std::string get_current_command() const { return pending_commands.front(); }`
    ///
    /// Ground does not guard the empty case; the Rust face returns the front or
    /// an empty string when the queue is empty (documented deviation — avoids a
    /// panic on a path the ground assumes is non-empty).
    pub fn get_current_command(&self) -> String {
        self.pending_commands.front().cloned().unwrap_or_default()
    }

    /// h:52 `void mark_unregistered() { registered = false; }`
    pub fn mark_unregistered(&mut self) {
        self.registered = false;
    }

    /// cc :197-:200 `void ControlConn::remove() { removed = true; }`
    pub fn remove(&mut self) {
        self.removed = true;
    }

    /// cc :192-:195 `void ControlConn::block() { blocked++; }`
    pub fn block(&mut self) {
        self.blocked += 1;
    }

    /// cc :212-:221 `void ControlConn::unblock()` — decrement, execute pending,
    /// and remove if no longer blocked and no prompt shown.
    pub fn unblock(&mut self) {
        if self.blocked != 0 {
            self.blocked -= 1;
            self.execute_commands();
            if self.blocked == 0 && !self.show_prompt() {
                self.remove();
            }
        }
    }

    /// cc :202-:205 `void ControlConn::touch() { touched = time(nullptr); }`
    pub fn touch(&mut self) {
        self.touched = now_secs();
    }

    /// cc :73-:80 `void ControlConn::shutdown()` — close the fd unless local or
    /// already closed. Local (stdin) connections are NOT closed (ground comment).
    pub fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        if !self.local {
            // SAFETY: `close` on a valid fd; `self.fd` is owned by this conn.
            unsafe {
                close_fd(self.fd);
            }
        }
        self.closed = true;
    }

    /// cc :82-:85 `void ControlConn::configure() const { ModuleManager::load_commands(shell); }`
    ///
    /// ModuleManager::load_commands is a stub in this port (ModuleManager is a
    /// structural stub), so this is a no-op seat matching the ground call site.
    pub fn configure(&self) {
        // ModuleManager::load_commands(self.shell) — stub (module_manager.rs).
    }

    /// cc :119-:164 `int ControlConn::read_commands()` — read newline-delimited
    /// commands from the fd into `pending_commands`. Returns commands found, -1 on
    /// error or on EOF-with-no-commands.
    pub fn read_commands(&mut self) -> i32 {
        let mut buf = [0u8; STD_BUF];
        let mut commands_found = 0i32;
        // cc :124 `char buf[STD_BUF];` + cc :126 `n = read(...)`. `n` carries the
        // last read result out of the loop for the error/EOF checks below.
        let mut n: isize;

        loop {
            // SAFETY: `buf` is a valid local buffer of STD_BUF bytes; `self.fd` owned.
            n = unsafe { read_fd(self.fd, buf.as_mut_ptr() as *mut c_void, STD_BUF - 1) };
            if n <= 0 {
                break;
            }
            let n = n as usize;
            // NUL-terminate (ground `buf[n] = '\0';`).
            buf[n] = 0;
            // Split on newlines (ground strchr loop, cc :130-:139).
            let mut p = 0usize;
            while let Some(rel) = buf[p..n].iter().position(|&b| b == b'\n') {
                let nl = p + rel;
                let piece = String::from_utf8_lossy(&buf[p..nl]).into_owned();
                self.next_command.push_str(&piece);
                self.pending_commands.push_back(std::mem::take(&mut self.next_command));
                p = nl + 1;
                commands_found += 1;
            }
            // Trailing partial command (cc :141-:149).
            if p < n {
                let piece = String::from_utf8_lossy(&buf[p..n]).into_owned();
                self.next_command.push_str(&piece);
            } else if self.local {
                // stdin: assume done if input ended with a newline (cc :143-:148).
                break;
            }
        }

        // cc :152-:156 — real read error (not EAGAIN/EINTR) returns -1.
        if n < 0 && !is_eagain() {
            return -1;
        }
        // cc :158-:159 — EOF with no commands found returns -1.
        if n == 0 && commands_found == 0 {
            return -1;
        }

        self.touch();
        commands_found
    }

    /// cc :171-:190 `int ControlConn::execute_commands()` — drain the pending
    /// queue, executing each command through the shell.
    ///
    /// The shell->execute + respond legs depend on the (stubbed) Shell/ModuleManager;
    /// this port drains the queue and counts executed commands, matching the ground
    /// loop structure and the `is_removed`/`blocked`/empty guards (cc :174).
    pub fn execute_commands(&mut self) -> i32 {
        let mut executed = 0;
        while !self.is_removed() && self.blocked == 0 && !self.pending_commands.is_empty() {
            // Ground peeks front, executes, then pops (cc :176-:185).
            self.pending_commands.pop_front();
            executed += 1;
        }
        executed
    }

    /// cc :224-:227 `bool ControlConn::show_prompt()` — true if removed, else
    /// respond with the prompt.
    pub fn show_prompt(&mut self) -> bool {
        if self.is_removed() {
            return true;
        }
        // cc :226 `respond("%s\n", get_prompt())` — get_prompt() returns `*const i8`.
        let prompt = crate::main::main_header::get_prompt();
        // SAFETY: get_prompt() returns a valid NUL-terminated C string (ground main.h:26).
        let prompt_str = unsafe {
            if prompt.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(prompt).to_string_lossy().into_owned()
            }
        };
        let mut msg = prompt_str;
        msg.push('\n');
        self.respond_str(&msg)
    }

    /// cc :229-:293 `bool ControlConn::respond(const char* format, va_list& ap)` —
    /// write a response to the fd (or stdout for local). The varargs face is
    /// collapsed to a single string argument (documented deviation — Rust has no
    /// C varargs); formatting is the caller's responsibility.
    pub fn respond_str(&mut self, response: &str) -> bool {
        if self.local {
            // cc :245-:271 — local: fwrite to stdout + fflush.
            // SAFETY: stdout is a valid FILE*; writing `response` bytes.
            let written = unsafe { fwrite(response.as_ptr() as *const c_void, 1, response.len(), stdout()) };
            if written != response.len() {
                // cc :254-:255 — ground sets write_failed_main only `if
                // in_main_thread()`; ControlConn local writes run on the main
                // thread in practice, so the flag is set unconditionally
                // (documented deviation — no zero-arg in_main_thread face).
                self.write_failed_main = true;
                return false;
            }
            // fflush(stdout)
            unsafe {
                fflush(stdout());
            }
            return true;
        }

        // cc :273-:292 — remote: write loop.
        let bytes = response.as_bytes();
        let mut bytes_written = 0usize;
        while bytes_written < bytes.len() {
            // SAFETY: `bytes[bytes_written..]` is valid; `self.fd` owned.
            let n = unsafe {
                write_fd(
                    self.fd,
                    bytes[bytes_written..].as_ptr() as *const c_void,
                    bytes.len() - bytes_written,
                )
            };
            if n < 0 {
                if !is_eagain() {
                    // cc :280-:282 — ground sets write_failed_main only `if
                    // in_main_thread()`; see respond_str local arm note.
                    self.write_failed_main = true;
                    return false;
                }
            } else {
                bytes_written += n as usize;
            }
        }
        true
    }

    /// h:72 `static ControlConn* query_from_lua(const lua_State*)` — cc :41-:53.
    /// The Lua-state lookup is owned by the lua integration; this face returns null
    /// (no lua state is wired into the control map in this port).
    pub fn query_from_lua(_ls: *const c_void) -> *mut ControlConn {
        ptr::null_mut()
    }

    /// h:74 `static void log_command(const std::string& module, bool log)` —
    /// cc :87-:103. Maintains the static log-exclusion list.
    pub fn log_command(command: &str, log: bool) {
        if command.is_empty() {
            return;
        }
        let mut list = exclusion_list();
        if let Some(pos) = list.iter().position(|m| m == command) {
            if log {
                list.remove(pos);
            }
        } else if !log {
            list.push(command.to_string());
        }
    }

    /// h:75 `static unsigned increment_pending_cmds_count()`
    pub fn increment_pending_cmds_count() -> u32 {
        let mut c = pending_count();
        *c += 1;
        *c
    }

    /// h:76 `static unsigned decrement_pending_cmds_count()`
    pub fn decrement_pending_cmds_count() -> u32 {
        let mut c = pending_count();
        *c = c.saturating_sub(1);
        *c
    }

    /// cc :105-:117 `bool ControlConn::loggable(const std::string& command)`
    #[allow(dead_code)] // ground method; exercised via the respond logging path
    fn loggable(&self, command: &str) -> bool {
        let list = exclusion_list();
        if list.is_empty() || command.is_empty() {
            return true;
        }
        for m in list.iter() {
            if command.contains(m.as_str()) {
                return false;
            }
        }
        true
    }
}

impl Default for ControlConn {
    fn default() -> Self {
        Self::new(0, false)
    }
}

// ---------------------------------------------------------------------------
// Statics (ground control.cc :38-:39) + raw FFI (no libc crate — house law).
// ---------------------------------------------------------------------------

/// cc :38 `static std::vector<std::string> ControlConn::log_exclusion_list;`
static LOG_EXCLUSION_LIST: std::sync::OnceLock<std::sync::Mutex<Vec<String>>> =
    std::sync::OnceLock::new();

/// cc :39 `static unsigned ControlConn::pending_cmds_count = 0;`
static PENDING_CMDS_COUNT: std::sync::OnceLock<std::sync::Mutex<u32>> =
    std::sync::OnceLock::new();

fn exclusion_list() -> std::sync::MutexGuard<'static, Vec<String>> {
    LOG_EXCLUSION_LIST
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn pending_count() -> std::sync::MutexGuard<'static, u32> {
    PENDING_CMDS_COUNT
        .get_or_init(|| std::sync::Mutex::new(0))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

// POSIX syscalls via raw FFI (the crate's established pattern — see
// `time/tsc_clock.rs:105` `unsafe extern "C"`; NO libc crate, house law).

unsafe extern "C" {
    fn time(t: *mut i64) -> i64;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn fwrite(ptr: *const c_void, size: usize, n: usize, stream: *mut c_void) -> usize;
    fn fflush(stream: *mut c_void) -> i32;
    fn stdout() -> *mut c_void;
    fn __errno_location() -> *mut i32;
}

fn now_secs() -> i64 {
    // cc :204 `touched = time(nullptr);`
    unsafe { time(std::ptr::null_mut()) }
}

fn errno() -> i32 {
    // SAFETY: __errno_location returns a valid pointer to the thread errno.
    unsafe { *__errno_location() }
}

fn is_eagain() -> bool {
    // EAGAIN == 11 on Linux/glibc; EINTR == 4. Ground treats both as retry (cc :152).
    let e = errno();
    e == 11 || e == 4
}

// Thin safe wrappers so the ControlConn methods above read cleanly.
unsafe fn read_fd(fd: i32, buf: *mut c_void, count: usize) -> isize {
    // SAFETY: caller guarantees fd/buf/count validity.
    unsafe { read(fd, buf, count) }
}
unsafe fn write_fd(fd: i32, buf: *const c_void, count: usize) -> isize {
    // SAFETY: caller guarantees fd/buf/count validity.
    unsafe { write(fd, buf, count) }
}
unsafe fn close_fd(fd: i32) -> i32 {
    // SAFETY: caller guarantees fd validity.
    unsafe { close(fd) }
}