//! stats_output_format.h — stats_output_format (row 999).
//!
//! Ground: stats_output_format.h :1-:28 (28 L).
//! No .cc file.

/// StatsOutputFormat enum (stats_output_format.h :23-:26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsOutputFormat {
    Text,
    Json,
}
