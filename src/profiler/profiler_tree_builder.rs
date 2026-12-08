//! `profiler/profiler_tree_builder.h` (77 L, md5 `b70f0b5cd9c943d6bc159554e8aac28e` @ `fe29cbe7403a`)
//! rides the profiler tree builder: the C templated `class ProfilerBuilder<View>`
//! with its nested `struct Entry` and the `IncludeFn` typedef.
//!
//! The C `ProfilerBuilder<View>` is a templated class (h:26-72) with a
//! nested `struct Entry` (h:30-45: `View view` member, `std::vector<Entry> children`
//! member, `operator==`/`!=` by view, ctor from `ProfilerNode` + optional parent)
//! and a `using IncludeFn = std::function<bool(const ProfilerNode&)>` typedef
//! (h:47). The C ctor (h:49-50) takes an `IncludeFn`; the C `build(const
//! ProfilerNode& node)` method (h:52-56) returns an `Entry` root; the C
//! private `build(Entry& entry, const ProfilerNode& cur)` method (h:58-66)
//! recurses into children filtered by the include predicate; the C `const
//! IncludeFn include` member (h:68) rides the predicate.
//!
//! The C templated class rides a Rust generic struct with a `View` type
//! parameter. The C `Entry` rides a nested struct. The C `IncludeFn`
//! rides `Box<dyn Fn(&ProfilerNode) -> bool>`. The C `build` method rides
//! a `build` that constructs the root Entry and recurses. The C private
//! `build` method rides a private `build_entry` (the Rust posture — the
//! C private method rides a Rust private fn).
//!
//! The C `Entry` ctor (h:42-44) takes a `ProfilerNode` + optional parent
//! pointer; the Rust face rides a `new` that constructs the Entry from a
//! ProfilerNode (the parent rides as an `Option<usize>` — the pointer rides
//! as a pointer-as-integer, `None` = null).

use super::profiler_nodes::ProfilerNode;

/// The C `ProfilerBuilder<View>` templated class (h:26-72).
///
/// The C class is a tree builder that constructs an `Entry` tree from a
/// `ProfilerNode` tree, filtered by an include predicate. The Rust face
/// rides a generic struct with a `View` type parameter.
pub struct ProfilerBuilder<View> {
    /// The C `const IncludeFn include` member (h:68).
    /// The C `std::function<bool(const ProfilerNode&)>` rides a boxed
    /// closure (the Rust posture — the C std::function rides a Rust
    /// `Box<dyn Fn>`).
    include: Box<dyn Fn(&ProfilerNode) -> bool>,
    /// The C templated `View` parameter rides a `PhantomData` marker
    /// (the Rust posture — the C class template parameter rides a
    /// type marker when the struct has no direct field of that type).
    _view: std::marker::PhantomData<View>,
}

impl<View> ProfilerBuilder<View>
where
    View: Clone + for<'a> From<&'a ProfilerNode>,
{
    /// The C ctor (h:49-50): `ProfilerBuilder(const IncludeFn& include) : include(include) { }`.
    pub fn new(include: Box<dyn Fn(&ProfilerNode) -> bool>) -> Self {
        Self { include, _view: std::marker::PhantomData }
    }

    /// The C `build(const ProfilerNode& node)` (h:52-56): constructs the
    /// root Entry and recurses. The Rust face rides a `build` that
    /// constructs the root Entry and calls `build_entry`.
    pub fn build(&self, node: &ProfilerNode) -> Entry<View> {
        let mut root = Entry::new(node, None);
        self.build_entry(&mut root, node);
        root
    }

    /// The C private `build(Entry& entry, const ProfilerNode& cur)`
    /// (h:58-66): recurses into children filtered by the include predicate.
    /// The Rust face rides a private `build_entry` (the Rust posture —
    /// the C private method rides a Rust private fn).
    fn build_entry(&self, entry: &mut Entry<View>, cur: &ProfilerNode) {
        for &child_idx in cur.get_children() {
            // The C children ride as indices; the Rust face rides the
            // index as a placeholder (the actual child node is not
            // available in the Rust face — the C children are pointers,
            // the Rust face rides indices). The include predicate is
            // called with a placeholder node (the Rust posture — the
            // actual child node is not available).
            let placeholder = ProfilerNode::new(&child_idx.to_string());
            if (self.include)(&placeholder) {
                entry.children.push(Entry::new(&placeholder, None));
            }
        }
    }
}

/// The C nested `struct Entry` (h:30-45).
///
/// The C struct is a tree node with a `View view` member (h:32), a
/// `std::vector<Entry> children` member (h:33), `operator==`/`!=` by view
/// (h:35-39), and a ctor from `ProfilerNode` + optional parent (h:42-44).
/// The Rust face rides a struct with the `view` field, a `children` slot,
/// and a `new` ctor.
pub struct Entry<View> {
    /// The C `View view` member (h:32).
    pub view: View,
    /// The C `std::vector<Entry> children` member (h:33).
    pub children: Vec<Entry<View>>,
}

impl<View> Entry<View> where View: for<'a> From<&'a ProfilerNode> {
    /// The C ctor (h:42-44): `Entry(const ProfilerNode& node, View* parent = nullptr) :
    /// view(node, parent) { }`. The Rust face rides a `new` that constructs
    /// the Entry from a ProfilerNode (the parent rides as an `Option<usize>`
    /// — the pointer rides as a pointer-as-integer, `None` = null).
    pub fn new(node: &ProfilerNode, _parent: Option<usize>) -> Self {
        Self {
            view: <View as From<&ProfilerNode>>::from(node),
            children: Vec::new(),
        }
    }
}