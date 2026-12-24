//! A3.3c-x twin: the DataBus typed-handler dispatch wall.
//!
//! Ground: data_bus.h:79-95 — `DataHandler::handle` is VIRTUAL
//! (`virtual void handle(DataEvent& e, Flow* f) { }`, data_bus.h:82), so a
//! subscriber subclass overrides it and the bus dispatches through the
//! vtable (data_bus.cc:229 `h->handle(e, f)`).
//!
//! The port's pre-A3.3c-x `DataHandler` was a CONCRETE struct with a no-op
//! `handle`, so a typed handler could not override. A3.3c-x converts the bus
//! to trait-object dispatch (`*mut dyn DataHandler`); this twin proves the
//! payoff: a typed handler that overrides `handle` IS dispatched by
//! `DataBus::publish_by_id`, and the base no-op still rides the defaulted arm.
//!
//! House pattern: the existing data_bus_parity_test.rs harness (PubKey struct
//! literal + DataBus::get_id + subscribe_by_id + publish_by_id).

use snort3::framework::data_bus::{
    BaseDataHandler, DataBus, DataEvent, DataHandler, DefaultDataEvent, PubKey,
};

/// A typed handler — the ground's `Version`/`Validation` seat shape:
/// implements `DataHandler` and OVERRIDES `handle` (the vtable leg).
struct RecordingHandler {
    pub fired: usize,
    pub module_name: *const i8,
    pub order: u32,
}

impl DataHandler for RecordingHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {
        self.fired += 1;
    }

    fn module_name(&self) -> *const i8 {
        self.module_name
    }

    fn order(&self) -> u32 {
        self.order
    }
}

static NAME: &[u8] = b"typed_handler\0";

#[test]
fn typed_handler_fires_through_the_bus() {
    // The ground's publish leg (data_bus.cc:229): a subscribed handler's
    // VIRTUAL handle() is invoked. The typed handler's override must fire.
    let mut bus = DataBus::new();
    let mut typed = RecordingHandler {
        fired: 0,
        module_name: NAME.as_ptr() as *const i8,
        order: 1,
    };
    let key = PubKey {
        publisher: NAME.as_ptr() as *const i8,
        num_events: 1,
    };
    let pid = DataBus::get_id(&key);
    bus.subscribe_by_id(pid, 0, &mut typed as *mut dyn DataHandler);

    let mut e = DefaultDataEvent::default();
    bus.publish_by_id(pid, 0, &mut e, std::ptr::null_mut());
    assert_eq!(
        typed.fired, 1,
        "the typed handler's handle() override must fire"
    );
}

#[test]
fn typed_handler_order_sorts_first() {
    // data_bus.cc:226-228: the sub list is sorted by order; the typed handler
    // with order 1 sorts before the base handler with order 0.
    let mut bus = DataBus::new();
    let mut typed = RecordingHandler {
        fired: 0,
        module_name: NAME.as_ptr() as *const i8,
        order: 1,
    };
    let mut base = BaseDataHandler::new(NAME.as_ptr() as *const i8);
    base.order = 0;
    let key = PubKey {
        publisher: NAME.as_ptr() as *const i8,
        num_events: 1,
    };
    let pid = DataBus::get_id(&key);
    bus.subscribe_by_id(pid, 0, &mut base as *mut dyn DataHandler);
    bus.subscribe_by_id(pid, 0, &mut typed as *mut dyn DataHandler);

    let subs = bus.subscribers(pid, 0);
    assert_eq!(subs.len(), 2);
    // order 1 sorts first per compare() (data_bus.cc:187-188).
    // SAFETY: the handler ptrs are owned by the bus's registry and outlive
    // the returned slice (house pattern, data_bus_parity_test.rs).
    unsafe {
        assert_eq!((*subs[0]).order(), 1);
        assert_eq!((*subs[1]).order(), 0);
    }
}

#[test]
fn base_handler_still_noops() {
    // The defaulted/base no-op leg: a BaseDataHandler publishes without
    // panicking and stays live (data_bus.h:82 base body).
    let mut bus = DataBus::new();
    let mut base = BaseDataHandler::new(NAME.as_ptr() as *const i8);
    let key = PubKey {
        publisher: NAME.as_ptr() as *const i8,
        num_events: 1,
    };
    let pid = DataBus::get_id(&key);
    bus.subscribe_by_id(pid, 0, &mut base as *mut dyn DataHandler);

    let mut e = DefaultDataEvent::default();
    bus.publish_by_id(pid, 0, &mut e, std::ptr::null_mut());
    assert!(
        base.is_live(),
        "the base handler stays live after a no-op publish"
    );
    assert_eq!(base.module_name, NAME.as_ptr() as *const i8);
}