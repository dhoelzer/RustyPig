//! ips_dnp3_obj — ported from service_inspectors/dnp3/ips_dnp3_obj.cc (262 L)
//! Original: 262 lines @ fe29cbe7403a
//!
//! DNP3 object headers rule option.
//!
//! Deviations (documented):
//! - Simplified DNP3 flow data structure (simplified session data)
//! - Partial object header matching logic (group/var check only)

/// DNP3 object headers option (ground ips_dnp3_obj.cc:71-85)
#[derive(Debug)]
pub struct Dnp3ObjOption {
    group: u8,
    var: u8,
}

impl Dnp3ObjOption {
    pub fn new(group: u8, var: u8) -> Self {
        Self { group, var }
    }

    /// Evaluate the option (ground ips_dnp3_obj.cc:108-150)
    /// Returns true if group and var match
    pub fn eval(&self, obj_group: u8, obj_var: u8) -> bool {
        self.group == obj_group && self.var == obj_var
    }
}

/// DNP3 object headers module (ground ips_dnp3_obj.cc:167-182)
#[derive(Debug)]
pub struct Dnp3ObjModule {
    pub group: u8,
    pub var: u8,
}

impl Dnp3ObjModule {
    pub fn new() -> Self {
        Self { group: 0, var: 0 }
    }

    /// Begin configuration (ground ips_dnp3_obj.cc:184-189)
    pub fn begin(&mut self) -> bool {
        self.group = 0;
        self.var = 0;
        true
    }

    /// Set configuration value (ground ips_dnp3_obj.cc:191-200)
    pub fn set(&mut self, param: &str, value: u8) -> bool {
        match param {
            "group" => {
                self.group = value;
                true
            }
            "var" => {
                self.var = value;
                true
            }
            _ => false,
        }
    }
}

impl Default for Dnp3ObjModule {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dnp3_obj_option_new() {
        let option = Dnp3ObjOption::new(101, 1);
        // Group 101, var 1 should match
        assert!(option.eval(101, 1));
    }

    #[test]
    fn test_dnp3_obj_eval_match() {
        let option = Dnp3ObjOption::new(101, 1);
        // Exact match should succeed
        assert!(option.eval(101, 1));
    }

    #[test]
    fn test_dnp3_obj_eval_no_match_group() {
        let option = Dnp3ObjOption::new(101, 1);
        // Different group should not match
        assert!(!option.eval(102, 1));
    }

    #[test]
    fn test_dnp3_obj_eval_no_match_var() {
        let option = Dnp3ObjOption::new(101, 1);
        // Different var should not match
        assert!(!option.eval(101, 2));
    }

    #[test]
    fn test_dnp3_obj_module_new() {
        let module = Dnp3ObjModule::new();
        assert_eq!(module.group, 0);
        assert_eq!(module.var, 0);
    }

    #[test]
    fn test_dnp3_obj_module_begin() {
        let mut module = Dnp3ObjModule::new();
        module.group = 101;
        module.var = 1;
        assert!(module.begin());
        assert_eq!(module.group, 0);
        assert_eq!(module.var, 0);
    }

    #[test]
    fn test_dnp3_obj_module_set_group() {
        let mut module = Dnp3ObjModule::new();
        assert!(module.set("group", 101));
        assert_eq!(module.group, 101);
    }

    #[test]
    fn test_dnp3_obj_module_set_var() {
        let mut module = Dnp3ObjModule::new();
        assert!(module.set("var", 1));
        assert_eq!(module.var, 1);
    }

    #[test]
    fn test_dnp3_obj_module_set_invalid() {
        let mut module = Dnp3ObjModule::new();
        // Invalid parameter should fail
        assert!(!module.set("invalid", 0));
    }
}