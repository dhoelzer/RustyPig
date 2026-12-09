// ips_actions - ported from actions/ips_actions.cc (56 L)
// Original: 56 lines, md5: 1eea5ce007aa4110c769877c867cf565 @ fe29cbe7403a
//
// IPS actions shared library entry point - registers all action plugins.
//
// Deviations (documented):
// - ground uses snort_plugins[] array (ips_actions.cc:35-45) for SO loading;
//   the Rust port provides a function to retrieve the plugin APIs.

use crate::framework::base_api::BaseApi;
use crate::actions::act_alert::act_alert_api;
use crate::actions::act_drop::act_drop_api;
use crate::actions::act_block::act_block_api;
use crate::actions::act_reject::act_reject_api;
use crate::actions::act_pass::act_pass_api;
use crate::actions::act_log::act_log_api;
use crate::actions::act_replace::act_replace_api;
use crate::actions::act_react::act_react_api;
use crate::actions::act_file_id::act_file_id_api;

/// ips_actions_apis - ground: ips_actions.cc:35-45 (snort_plugins[])
///   Returns all IPS action plugin APIs.
pub fn ips_actions_apis() -> Vec<BaseApi> {
    vec![
        act_alert_api().base,
        act_drop_api().base,
        act_block_api().base,
        act_reject_api().base,
        act_pass_api().base,
        act_log_api().base,
        act_replace_api().base,
        act_react_api().base,
        act_file_id_api().base,
    ]
}
