//! iec104_asdu_func — ported from service_inspectors/iec104/ips_iec104_asdu_func.cc (325 L)
//! Original: 325 lines @ fe29cbe7403a
//!
//! IEC104 ASDU (Association Data Unit) function rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// IEC104 ASDU function codes
pub const IEC104_NO_ASDU: u8 = 0;
pub const IEC104_ASDU_M_SP_NA_1: u8 = 1;
pub const IEC104_ASDU_M_SP_TA_1: u8 = 3;
pub const IEC104_ASDU_M_DP_NA_1: u8 = 5;
pub const IEC104_ASDU_M_DP_TA_1: u8 = 7;
pub const IEC104_ASDU_M_ST_NA_1: u8 = 9;
pub const IEC104_ASDU_M_ST_TA_1: u8 = 11;
pub const IEC104_ASDU_M_BO_NA_1: u8 = 13;
pub const IEC104_ASDU_M_BO_TA_1: u8 = 15;
pub const IEC104_ASDU_M_ME_NA_1: u8 = 17;
pub const IEC104_ASDU_M_ME_TA_1: u8 = 19;
pub const IEC104_ASDU_M_ME_NB_1: u8 = 21;
pub const IEC104_ASDU_M_ME_TB_1: u8 = 23;
pub const IEC104_ASDU_M_ME_NC_1: u8 = 25;
pub const IEC104_ASDU_M_ME_TC_1: u8 = 27;
pub const IEC104_ASDU_M_IT_NA_1: u8 = 35;
pub const IEC104_ASDU_M_IT_TA_1: u8 = 37;
pub const IEC104_ASDU_M_EP_TA_1: u8 = 38;
pub const IEC104_ASDU_M_EP_TB_1: u8 = 39;
pub const IEC104_ASDU_M_EP_TC_1: u8 = 40;
pub const IEC104_ASDU_M_PS_NA_1: u8 = 45;
pub const IEC104_ASDU_M_ME_ND_1: u8 = 50;

/// IEC104 ASDU function map entry
#[derive(Debug, Clone)]
pub struct Iec104AsduFuncMap {
    pub name: &'static str,
    pub func: u8,
}

/// IEC104 ASDU function map
pub const IEC104_ASDU_FUNC_MAP: &[Iec104AsduFuncMap] = &[
    Iec104AsduFuncMap { name: "reserved", func: IEC104_NO_ASDU },
    Iec104AsduFuncMap { name: "M_SP_NA_1", func: IEC104_ASDU_M_SP_NA_1 },
    Iec104AsduFuncMap { name: "m_sp_na_1", func: IEC104_ASDU_M_SP_NA_1 },
    Iec104AsduFuncMap { name: "M_SP_TA_1", func: IEC104_ASDU_M_SP_TA_1 },
    Iec104AsduFuncMap { name: "m_sp_ta_1", func: IEC104_ASDU_M_SP_TA_1 },
    Iec104AsduFuncMap { name: "M_DP_NA_1", func: IEC104_ASDU_M_DP_NA_1 },
    Iec104AsduFuncMap { name: "m_dp_na_1", func: IEC104_ASDU_M_DP_NA_1 },
    Iec104AsduFuncMap { name: "M_DP_TA_1", func: IEC104_ASDU_M_DP_TA_1 },
    Iec104AsduFuncMap { name: "m_dp_ta_1", func: IEC104_ASDU_M_DP_TA_1 },
    Iec104AsduFuncMap { name: "M_ST_NA_1", func: IEC104_ASDU_M_ST_NA_1 },
    Iec104AsduFuncMap { name: "m_st_na_1", func: IEC104_ASDU_M_ST_NA_1 },
    Iec104AsduFuncMap { name: "M_ST_TA_1", func: IEC104_ASDU_M_ST_TA_1 },
    Iec104AsduFuncMap { name: "m_st_ta_1", func: IEC104_ASDU_M_ST_TA_1 },
    Iec104AsduFuncMap { name: "M_BO_NA_1", func: IEC104_ASDU_M_BO_NA_1 },
    Iec104AsduFuncMap { name: "m_bo_na_1", func: IEC104_ASDU_M_BO_NA_1 },
    Iec104AsduFuncMap { name: "M_BO_TA_1", func: IEC104_ASDU_M_BO_TA_1 },
    Iec104AsduFuncMap { name: "m_bo_ta_1", func: IEC104_ASDU_M_BO_TA_1 },
    Iec104AsduFuncMap { name: "M_ME_NA_1", func: IEC104_ASDU_M_ME_NA_1 },
    Iec104AsduFuncMap { name: "m_me_na_1", func: IEC104_ASDU_M_ME_NA_1 },
    Iec104AsduFuncMap { name: "M_ME_TA_1", func: IEC104_ASDU_M_ME_TA_1 },
    Iec104AsduFuncMap { name: "m_me_ta_1", func: IEC104_ASDU_M_ME_TA_1 },
    Iec104AsduFuncMap { name: "M_ME_NB_1", func: IEC104_ASDU_M_ME_NB_1 },
    Iec104AsduFuncMap { name: "m_me_nb_1", func: IEC104_ASDU_M_ME_NB_1 },
    Iec104AsduFuncMap { name: "M_ME_TB_1", func: IEC104_ASDU_M_ME_TB_1 },
    Iec104AsduFuncMap { name: "m_me_tb_1", func: IEC104_ASDU_M_ME_TB_1 },
    Iec104AsduFuncMap { name: "M_ME_NC_1", func: IEC104_ASDU_M_ME_NC_1 },
    Iec104AsduFuncMap { name: "m_me_nc_1", func: IEC104_ASDU_M_ME_NC_1 },
    Iec104AsduFuncMap { name: "M_ME_TC_1", func: IEC104_ASDU_M_ME_TC_1 },
    Iec104AsduFuncMap { name: "m_me_tc_1", func: IEC104_ASDU_M_ME_TC_1 },
    Iec104AsduFuncMap { name: "M_IT_NA_1", func: IEC104_ASDU_M_IT_NA_1 },
    Iec104AsduFuncMap { name: "m_it_na_1", func: IEC104_ASDU_M_IT_NA_1 },
    Iec104AsduFuncMap { name: "M_IT_TA_1", func: IEC104_ASDU_M_IT_TA_1 },
    Iec104AsduFuncMap { name: "m_it_ta_1", func: IEC104_ASDU_M_IT_TA_1 },
    Iec104AsduFuncMap { name: "M_EP_TA_1", func: IEC104_ASDU_M_EP_TA_1 },
    Iec104AsduFuncMap { name: "m_ep_ta_1", func: IEC104_ASDU_M_EP_TA_1 },
    Iec104AsduFuncMap { name: "M_EP_TB_1", func: IEC104_ASDU_M_EP_TB_1 },
    Iec104AsduFuncMap { name: "m_ep_tb_1", func: IEC104_ASDU_M_EP_TB_1 },
    Iec104AsduFuncMap { name: "M_EP_TC_1", func: IEC104_ASDU_M_EP_TC_1 },
    Iec104AsduFuncMap { name: "m_ep_tc_1", func: IEC104_ASDU_M_EP_TC_1 },
    Iec104AsduFuncMap { name: "M_PS_NA_1", func: IEC104_ASDU_M_PS_NA_1 },
    Iec104AsduFuncMap { name: "m_ps_na_1", func: IEC104_ASDU_M_PS_NA_1 },
    Iec104AsduFuncMap { name: "M_ME_ND_1", func: IEC104_ASDU_M_ME_ND_1 },
    Iec104AsduFuncMap { name: "m_me_nd_1", func: IEC104_ASDU_M_ME_ND_1 },
];

/// IEC104 ASDU Function Option
#[derive(Debug, Clone)]
pub struct Iec104AsduFuncOption {
    pub func: u8,
}

impl Iec104AsduFuncOption {
    pub fn new(func: u8) -> Self {
        Self { func }
    }

    /// Calculate hash for this option
    pub fn hash(&self) -> u32 {
        self.func as u32
    }

    /// Check if two options are equal
    pub fn equals(&self, other: &Iec104AsduFuncOption) -> bool {
        self.func == other.func
    }

    /// Check if an ASDU function matches this option
    pub fn matches(&self, func: u8) -> bool {
        func == self.func
    }

    /// Look up function code by name
    pub fn lookup_by_name(name: &str) -> Option<u8> {
        IEC104_ASDU_FUNC_MAP.iter()
            .find(|entry| entry.name == name)
            .map(|entry| entry.func)
    }

    /// Look up function name by code
    pub fn lookup_by_code(code: u8) -> Option<&'static str> {
        IEC104_ASDU_FUNC_MAP.iter()
            .find(|entry| entry.func == code)
            .map(|entry| entry.name)
    }
}

/// IEC104 ASDU Function Rule Option configuration
#[derive(Debug, Clone)]
pub struct Iec104AsduFuncConfig {
    pub enabled: bool,
    pub options: Vec<Iec104AsduFuncOption>,
}

impl Iec104AsduFuncConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            options: Vec::new(),
        }
    }

    pub fn add_option(&mut self, option: Iec104AsduFuncOption) {
        self.options.push(option);
    }

    pub fn remove_option(&mut self, option: &Iec104AsduFuncOption) {
        self.options.retain(|o| !o.equals(option));
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_options(&self) -> &[Iec104AsduFuncOption] {
        &self.options
    }

    /// Find matching option for a given function code
    pub fn find_match(&self, func: u8) -> Option<&Iec104AsduFuncOption> {
        self.options.iter().find(|opt| opt.matches(func))
    }
}

impl Default for Iec104AsduFuncConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_iec104_asdu_func_option_new() {
        let opt = Iec104AsduFuncOption::new(IEC104_ASDU_M_SP_NA_1);
        assert_eq!(opt.func, IEC104_ASDU_M_SP_NA_1);
    }

    #[test]
    fn test_iec104_asdu_func_option_hash() {
        let opt1 = Iec104AsduFuncOption::new(1);
        let opt2 = Iec104AsduFuncOption::new(1);
        let opt3 = Iec104AsduFuncOption::new(2);
        
        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_iec104_asdu_func_option_equals() {
        let opt1 = Iec104AsduFuncOption::new(1);
        let opt2 = Iec104AsduFuncOption::new(1);
        let opt3 = Iec104AsduFuncOption::new(2);
        
        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_iec104_asdu_func_option_matches() {
        let opt = Iec104AsduFuncOption::new(IEC104_ASDU_M_SP_NA_1);
        assert!(opt.matches(IEC104_ASDU_M_SP_NA_1));
        assert!(!opt.matches(IEC104_ASDU_M_DP_NA_1));
    }

    #[test]
    fn test_iec104_asdu_func_lookup_by_name() {
        assert_eq!(Iec104AsduFuncOption::lookup_by_name("M_SP_NA_1"), Some(IEC104_ASDU_M_SP_NA_1));
        assert_eq!(Iec104AsduFuncOption::lookup_by_name("m_sp_na_1"), Some(IEC104_ASDU_M_SP_NA_1));
        assert_eq!(Iec104AsduFuncOption::lookup_by_name("invalid"), None);
    }

    #[test]
    fn test_iec104_asdu_func_lookup_by_code() {
        assert_eq!(Iec104AsduFuncOption::lookup_by_code(IEC104_ASDU_M_SP_NA_1), Some("M_SP_NA_1"));
        assert_eq!(Iec104AsduFuncOption::lookup_by_code(99), None);
    }

    #[test]
    fn test_iec104_asdu_func_config() {
        let mut config = Iec104AsduFuncConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_options().len(), 0);

        let opt1 = Iec104AsduFuncOption::new(1);
        let opt2 = Iec104AsduFuncOption::new(2);
        
        config.add_option(opt1.clone());
        config.add_option(opt2.clone());
        assert_eq!(config.get_options().len(), 2);

        config.remove_option(&opt1);
        assert_eq!(config.get_options().len(), 1);
    }

    #[test]
    fn test_iec104_asdu_func_config_find_match() {
        let mut config = Iec104AsduFuncConfig::new();
        let opt = Iec104AsduFuncOption::new(IEC104_ASDU_M_SP_NA_1);
        config.add_option(opt);

        assert!(config.find_match(IEC104_ASDU_M_SP_NA_1).is_some());
        assert!(config.find_match(99).is_none());
    }
}