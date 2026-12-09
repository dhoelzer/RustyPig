// http_transaction_end_event helpers - ported from pub_sub/http_transaction_end_event.h
use std::os::raw::c_void;

pub struct HttpTransactionEndEvent {
    // Stub: C integration point.
}

impl HttpTransactionEndEvent {
    pub fn new() -> Self {
        Self {}
    }
}
