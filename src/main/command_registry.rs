//! Command Registry — the "AC wall" bridging Box<dyn AnalyzerCommandVirtual> to u64 IDs
//!
//! Ground: main/analyzer.cc :208-:221 execute(AnalyzerCommand*)
//! Ground: main/analyzer.cc :223-:233 reap_commands()
//! Ground: main/analyzer.cc :235-:242 finish_command(AnalyzerCommand*)
//!
//! The C++ Analyzer::execute takes a raw AnalyzerCommand* pointer. The Rust
//! AnalyzerCore::execute takes u64 command IDs. This registry bridges the two:
//! - Commands are stored in a registry with unique u64 IDs
//! - execute(id) pushes the ID to the pending queue
//! - reap/finish execute the command from the registry by ID
//!
//! This allows the structural main.cc.rs port to match the C++ architecture
//! while working within Rust's ownership model.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::log::messages::LogEngine;
use crate::main::analyzer::AnalyzerCore;
use crate::main::analyzer_command::{AnalyzerCommandVirtual, AnalyzerCommandWorld};

/// Unique command ID type (u64 to match AnalyzerCore::execute signature)
pub type CommandId = u64;

/// Thread-safe command registry bridging Box<dyn AnalyzerCommandVirtual> to u64 IDs
///
/// The registry owns all command objects and hands out unique IDs.
/// This allows AnalyzerCore::execute(u64) to work with the command object model.
pub struct CommandRegistry {
    /// Map from command ID to boxed command object
    commands: HashMap<CommandId, Box<dyn AnalyzerCommandVirtual>>,
    /// Next available command ID (monotonically increasing)
    next_id: CommandId,
}

impl CommandRegistry {
    /// Create a new empty registry
    pub fn new() -> Self {
        Self {
            commands: HashMap::new(),
            next_id: 1, // Start at 1, reserve 0 for "no command"
        }
    }

    /// Register a command and return its unique ID
    ///
    /// The registry takes ownership of the command box.
    pub fn register(&mut self, cmd: Box<dyn AnalyzerCommandVirtual>) -> CommandId {
        let id = self.next_id;
        self.commands.insert(id, cmd);
        self.next_id += 1;
        id
    }

    /// Execute a command by ID
    ///
    /// Returns true if the command executed successfully, false if ID not found.
    /// The command is NOT removed — use remove() to clean up.
    pub fn execute(
        &mut self,
        id: CommandId,
        analyzer: &mut AnalyzerCore,
        log: &mut LogEngine,
        world: &mut dyn AnalyzerCommandWorld,
    ) -> bool {
        if let Some(cmd) = self.commands.get_mut(&id) {
            cmd.execute_virtual(analyzer, log, world)
        } else {
            false
        }
    }

    /// Remove a command from the registry (cleanup after completion)
    ///
    /// Returns true if the command existed and was removed.
    pub fn remove(&mut self, id: CommandId) -> bool {
        self.commands.remove(&id).is_some()
    }

    /// Check if a command ID exists in the registry
    pub fn contains(&self, id: CommandId) -> bool {
        self.commands.contains_key(&id)
    }

    /// Get the number of registered commands
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    /// Check if the registry is empty
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    /// Clear all commands (cleanup)
    pub fn clear(&mut self) {
        self.commands.clear();
        self.next_id = 1;
    }
}

impl Default for CommandRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Thread-safe wrapper for CommandRegistry using Mutex
///
/// This allows the registry to be shared across threads if needed.
pub struct ThreadSafeCommandRegistry {
    registry: Arc<Mutex<CommandRegistry>>,
}

impl ThreadSafeCommandRegistry {
    /// Create a new thread-safe registry
    pub fn new() -> Self {
        Self {
            registry: Arc::new(Mutex::new(CommandRegistry::new())),
        }
    }

    /// Register a command and return its unique ID
    pub fn register(&self, cmd: Box<dyn AnalyzerCommandVirtual>) -> CommandId {
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.register(cmd)
    }

    /// Execute a command by ID
    pub fn execute(
        &self,
        id: CommandId,
        analyzer: &mut AnalyzerCore,
        log: &mut LogEngine,
        world: &mut dyn AnalyzerCommandWorld,
    ) -> bool {
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.execute(id, analyzer, log, world)
    }

    /// Remove a command from the registry
    pub fn remove(&self, id: CommandId) -> bool {
        let mut reg = self.registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.remove(id)
    }

    /// Clone the underlying Arc for sharing
    pub fn clone_arc(&self) -> Arc<Mutex<CommandRegistry>> {
        Arc::clone(&self.registry)
    }
}

impl Default for ThreadSafeCommandRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_new() {
        let registry = CommandRegistry::new();
        assert_eq!(registry.len(), 0);
        assert!(registry.is_empty());
    }

    #[test]
    fn test_registry_register() {
        let mut registry = CommandRegistry::new();

        // Create a dummy command (we'll use a simple mock for testing)
        // For now, just test the ID assignment
        let id1 = registry.register(Box::new(MockCommand));
        let id2 = registry.register(Box::new(MockCommand));

        assert_eq!(id1, 1);
        assert_eq!(id2, 2);
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn test_registry_contains() {
        let mut registry = CommandRegistry::new();

        let id = registry.register(Box::new(MockCommand));

        assert!(registry.contains(id));
        assert!(!registry.contains(999));
    }

    #[test]
    fn test_registry_remove() {
        let mut registry = CommandRegistry::new();

        let id = registry.register(Box::new(MockCommand));
        assert_eq!(registry.len(), 1);

        assert!(registry.remove(id));
        assert_eq!(registry.len(), 0);
        assert!(!registry.remove(id)); // Already removed
    }

    #[test]
    fn test_registry_clear() {
        let mut registry = CommandRegistry::new();

        registry.register(Box::new(MockCommand));
        registry.register(Box::new(MockCommand));
        assert_eq!(registry.len(), 2);

        registry.clear();
        assert_eq!(registry.len(), 0);
        assert!(registry.is_empty());
    }

    // Mock command for testing
    struct MockCommand;

    impl AnalyzerCommandVirtual for MockCommand {
        fn execute_virtual(
            &mut self,
            _a: &mut AnalyzerCore,
            _log: &mut LogEngine,
            _w: &mut dyn AnalyzerCommandWorld,
        ) -> bool {
            true
        }

        fn stringify(&self) -> &'static str {
            "MOCK"
        }
    }
}