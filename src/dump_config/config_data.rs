// config_data.rs — Phase 1, Step 12 (row 1038).
// Ground: dump_config/config_data.h 122 L / 3461 B / md5 605243b40fbf3309d9b17c8136a2a3dc.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// class BaseConfigNode; // un-landed
// enum Parameter::Type; // un-landed
// struct snort::Value; // un-landed

/// Base config node (ground: BaseConfigNode).
/// Note: This is a stub — Rust uses trait objects instead of virtual tables.
pub struct BaseConfigNode {
    pub parent: *mut c_void,
    pub children: Vec<*mut c_void>,
}

impl BaseConfigNode {
    pub fn new(parent: *mut c_void) -> Self {
        Self {
            parent,
            children: Vec::new(),
        }
    }

    pub fn get_children(&self) -> &Vec<*mut c_void> {
        &self.children
    }

    pub fn get_parent_node(&self) -> *mut c_void {
        self.parent
    }

    pub fn add_child_node(&mut self, node: *mut c_void) {
        self.children.push(node);
    }

    pub fn clear_nodes(_root: *mut c_void) {
        // Stub for now
    }

    pub fn sort_nodes(_node: *mut c_void) {
        // Stub for now
    }
}

/// Tree config node (ground: TreeConfigNode).
pub struct TreeConfigNode {
    pub base: BaseConfigNode,
    pub name: String,
    pub type_: u32, // snort::Parameter::Type
}

impl TreeConfigNode {
    pub fn new(parent: *mut c_void, node_name: String, node_type: u32) -> Self {
        Self {
            base: BaseConfigNode::new(parent),
            name: node_name,
            type_: node_type,
        }
    }

    pub fn get_name(&self) -> String {
        self.name.clone()
    }

    pub fn get_type(&self) -> u32 {
        self.type_
    }

    pub fn get_node(&mut self, _name: &str) -> *mut c_void {
        // Stub for now
        std::ptr::null_mut()
    }
}

/// Value config node (ground: ValueConfigNode).
pub struct ValueConfigNode {
    pub base: BaseConfigNode,
    pub value: *mut c_void, // snort::Value
    pub multi_value: bool,
    pub custom_name: String,
}

impl ValueConfigNode {
    pub fn new(parent: *mut c_void, value: *mut c_void, name: String) -> Self {
        Self {
            base: BaseConfigNode::new(parent),
            value,
            multi_value: false,
            custom_name: name,
        }
    }

    pub fn get_name(&self) -> String {
        if !self.custom_name.is_empty() {
            self.custom_name.clone()
        } else {
            // Stub: return empty string instead of value.get_name()
            String::new()
        }
    }

    pub fn get_type(&self) -> u32 {
        // Stub: return 0 instead of value.get_param_type()
        0
    }

    pub fn get_value(&self) -> *const c_void {
        self.value as *const c_void
    }

    pub fn set_value(&mut self, _v: *mut c_void) {
        // Stub for now
    }

    pub fn get_node(&mut self, _name: &str) -> *mut c_void {
        // Stub for now
        std::ptr::null_mut()
    }
}

/// Config data (ground: ConfigData).
pub struct ConfigData {
    pub file_name: String,
    pub config_trees: Vec<*mut c_void>,
}

impl ConfigData {
    pub fn new(file_name: &str) -> Self {
        Self {
            file_name: file_name.to_string(),
            config_trees: Vec::new(),
        }
    }

    pub fn add_config_tree(&mut self, root: *mut c_void) {
        self.config_trees.push(root);
    }

    pub fn sort(&mut self) {
        // Stub for now
    }

    pub fn clear(&mut self) {
        self.config_trees.clear();
    }
}
