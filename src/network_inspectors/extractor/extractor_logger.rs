// extractor_logger helpers - ported from network_inspectors/extractor/extractor_logger.h
use std::os::raw::c_void;

pub struct ExtractorLogger {
    // Stub: C integration point.
}

impl ExtractorLogger {
    pub fn new() -> Self {
        Self {}
    }
}
