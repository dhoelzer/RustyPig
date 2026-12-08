//! `profiler/profiler_printer.h` (186 L, md5 `05f333a4479e735fbd724cbb386f5c65` @ `fe29cbe7403a`)
//! rides the profiler printer: the C `ProfilerSorter` and `ProfilerPrinter`
//! template classes.
//!
//! The C `ProfilerSorter<View>` struct (h:37-55) has a `SortFn` typedef (h:40)
//! and a `sort` member (h:43), plus an `operator bool` (h:45-46) and two
//! `operator()` overloads (h:48-54). The C `ProfilerPrinter<View>` class
//! (h:59-184) has a `Sorter` typedef (h:63), a `PrintFn` typedef (h:64), a
//! `PrintTableFn` typedef (h:65), and methods for printing tables, rows, and
//! children. The C class is not landed (the Rust face rides a no-op stub).

/// The C `SortFn` typedef (h:40).
pub type SortFn<View> = fn(&View, &View) -> bool;

/// The C `PrintFn` typedef (h:64).
pub type PrintFn<View> = Box<dyn Fn(&View)>;

/// The C `PrintTableFn` typedef (h:65).
pub type PrintTableFn = Box<dyn Fn(&str)>;

/// The C `ProfilerSorter<View>` struct (h:37-55).
///
/// The C struct has a `SortFn` typedef and a `sort` member, plus an
/// `operator bool` and two `operator()` overloads. The Rust face rides a
/// struct with a `sort` field and a `new` ctor (the C implementation is not
/// landed).
#[allow(dead_code)]
///
/// The C struct has a `SortFn` typedef and a `sort` member, plus an
/// `operator bool` and two `operator()` overloads. The Rust face rides a
/// struct with a `sort` field and a `new` ctor (the C implementation is not
/// landed).
pub struct ProfilerSorter<View> {
    /// The C `name` member (h:42).
    pub name: String,
    /// The C `sort` member (h:43).
    /// The C `SortFn` typedef (h:40) rides as a function pointer.
    pub sort: Option<SortFn<View>>,
}

impl<View> ProfilerSorter<View> {
    /// The C ctor (implicit, h:37-55).
    /// The Rust face rides a `new` that constructs the ProfilerSorter with a
    /// name and sort function.
    pub fn new(name: String, sort: Option<SortFn<View>>) -> Self {
        Self { name, sort }
    }

    /// The C `operator bool` (h:45-46): `operator bool() const { return sort != nullptr; }`.
    /// The Rust face rides an `is_set` that returns true if the sort function
    /// is set.
    pub fn is_set(&self) -> bool {
        // The C `operator bool` returns true if `sort != nullptr` (h:46).
        self.sort.is_some()
    }

    /// The C `operator()` overload (h:51-54): `bool operator()(const View& lhs, const View& rhs) const`.
    /// The Rust face rides an `compare` that calls the sort function.
    pub fn compare(&self, lhs: &View, rhs: &View) -> bool {
        // The C `operator()` calls `sort(lhs, rhs)` (h:54).
        if let Some(sort_fn) = self.sort {
            sort_fn(lhs, rhs)
        } else {
            false
        }
    }
}

/// The C `ProfilerPrinter<View>` class (h:59-184).
///
/// The C class has a `Sorter` typedef, a `PrintFn` typedef, a `PrintTableFn`
/// typedef, and methods for printing tables, rows, and children. The Rust
/// face rides a struct with fields for the fields, print function, sort, and
/// print table function (the C implementation is not landed).
#[allow(dead_code)]
///
/// The C class has a `Sorter` typedef, a `PrintFn` typedef, a `PrintTableFn`
/// typedef, and methods for printing tables, rows, and children. The Rust
/// face rides a struct with fields for the fields, print function, sort, and
/// print table function (the C implementation is not landed).
pub struct ProfilerPrinter<View> {
    /// The C `fields` member (h:179).
    fields: Option<*const super::profiler_stats_table::Field>,
    /// The C `print` member (h:180).
    print: Option<PrintFn<View>>,
    /// The C `sort` member (h:181).
    sort: ProfilerSorter<View>,
    /// The C `total` member (h:182).
    total: f32,
    /// The C `print_t` member (h:183).
    print_t: Option<PrintTableFn>,
}

impl<View> ProfilerPrinter<View> {
    /// The C ctor (h:67-68): `ProfilerPrinter(const StatsTable::Field* fields, const PrintFn print, const Sorter& sort, const PrintTableFn print_t)`.
    /// The Rust face rides a `new` that constructs the ProfilerPrinter.
    pub fn new(
        fields: Option<*const super::profiler_stats_table::Field>,
        print: Option<PrintFn<View>>,
        sort: ProfilerSorter<View>,
        print_t: Option<PrintTableFn>,
    ) -> Self {
        Self { fields, print, sort, total: 0.0, print_t }
    }

    /// The C `print_table` method (h:70-100): `void print_table(const std::string& title, Entry& root, unsigned count, int max_depth = -1)`.
    /// The Rust face rides a `print_table` that is a no-op (the C implementation is not landed).
    pub fn print_table(&mut self, _title: &str, _root: &mut super::profiler_tree_builder::Entry<View>, _count: u32, _max_depth: i32) {
        // The C `print_table(title, root, count, max_depth)` rides as a no-op
        // (the Rust posture — the C implementation is not landed).
    }

    /// The C `print_recursive` method (h:102-109): `void print_recursive(const Entry& root, Entry& cur, int layer, unsigned count, int max_depth)`.
    /// The Rust face rides a `print_recursive` that is a no-op (the C implementation is not landed).
    pub fn print_recursive(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &mut super::profiler_tree_builder::Entry<View>, _layer: i32, _count: u32, _max_depth: i32) {
        // The C `print_recursive(root, cur, layer, count, max_depth)` rides as a
        // no-op (the Rust posture — the C implementation is not landed).
    }

    /// The C `print_children` method (h:111-132): `void print_children(const Entry& root, Entry& cur, int layer, unsigned count, int max_depth)`.
    /// The Rust face rides a `print_children` that is a no-op (the C implementation is not landed).
    pub fn print_children(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &mut super::profiler_tree_builder::Entry<View>, _layer: i32, _count: u32, _max_depth: i32) {
        // The C `print_children(root, cur, layer, count, max_depth)` rides as a
        // no-op (the Rust posture — the C implementation is not landed).
    }

    /// The C `print_row` method (h:134-171): `void print_row(const Entry& root, const Entry& cur, int layer, unsigned num)`.
    /// The Rust face rides a `print_row` that is a no-op (the C implementation is not landed).
    pub fn print_row(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &super::profiler_tree_builder::Entry<View>, _layer: i32, _num: u32) {
        // The C `print_row(root, cur, layer, num)` rides as a no-op (the Rust
        // posture — the C implementation is not landed).
    }

    /// The C `get_total` method (h:173-175): `float get_total() { return total; }`.
    /// The Rust face rides a `get_total` that returns the total.
    pub fn get_total(&self) -> f32 {
        // The C `get_total()` returns `total` (h:174).
        self.total
    }
}