//! `profiler/profiler_nodes.h` (116 L, md5 `bb08b173198fe9790361993a47acedf5` @ `fe29cbe7403a`)
//! rides the profiler node tree: the C `class ProfilerNode` (a named node
//! with children + a getter + stats) and `class ProfilerNodeMap` (the
//! unordered-map registry of nodes).
//!
//! The C `ProfilerNode` has a `const std::string name` member (h:66), a
//! `std::vector<ProfilerNode*> children` member (h:71), a
//! `std::shared_ptr<GetProfileFunctor> getter` member (h:72), and a
//! `snort::ProfileStats stats` member (h:73). The Rust face rides a struct
//! with the `name` field (the C `name` member), a `children: Vec<usize>`
//! slot (the C children vector — the node pointers ride as indices), a
//! `getter: Option<usize>` slot (the C getter — the shared_ptr rides as a
//! pointer-as-integer, `None` = null), and a `stats: ProfileStatsFace`
//! slot (the C stats — the ProfileStats type is not landed in Rust, so the
//! slot rides as a data-free face — the same fold posture as the connector
//! row's BaseApi fold).
//!
//! The C `ProfilerNodeMap` has a `map_type nodes` member (h:113) — the
//! Rust face rides a `nodes: Vec<(String, ProfilerNode)>` slot (the C
//! map_type — the C unordered_map rides an insertion-ordered Vec for the
//! node registry — the root determinism posture).
//!
//! The C inline `operator==`/`operator!=` (h:76-79) compare by name; the
//! Rust face rides the `PartialEq`/`Eq` impls (the name-comparison
//! posture).
//!
//! This row opens the `profiler/` module (the profiler node tree seat).

/// The C `snort::ProfileStats` type is not landed in Rust (the 18a
/// data-free posture — the stats are profiled at runtime, not modelled).
/// The Rust face rides a data-free marker struct (the fold posture).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileStatsFace;

/// The C `ProfilerNode` class (h:37-74).
///
/// The C class is a named node with children + a getter + stats. The Rust
/// face rides a struct with the `name` field, a `children` slot (the C
/// children vector — the node pointers ride as indices), a `getter` slot
/// (the C getter — the shared_ptr rides as a pointer-as-integer, `None` =
/// null), and a `stats` slot (the C stats — the ProfileStats type is not
/// landed in Rust, so the slot rides as a data-free face).
#[derive(Clone, Debug, Default)]
pub struct ProfilerNode {
    /// The C `const std::string name` member (h:66).
    pub name: String,
    /// The C `std::vector<ProfilerNode*> children` member (h:71).
    /// The C node pointers ride as indices into the map's node registry.
    pub children: Vec<usize>,
    /// The C `std::shared_ptr<GetProfileFunctor> getter` member (h:72).
    /// The C shared_ptr rides as a pointer-as-integer (`None` = null).
    pub getter: Option<usize>,
    /// The C `snort::ProfileStats stats` member (h:73).
    /// The ProfileStats type is not landed in Rust; the slot rides as a
    /// data-free face (the fold posture).
    pub stats: ProfileStatsFace,
}

impl ProfilerNode {
    /// The C ctor (h:40-41): `ProfilerNode(const std::string& key) : name { key } { }`.
    pub fn new(key: &str) -> Self {
        Self {
            name: key.to_string(),
            ..Default::default()
        }
    }

    /// The C `is_set()` (h:46-47): `bool is_set() const { return bool(getter); }`.
    pub fn is_set(&self) -> bool {
        self.getter.is_some()
    }

    /// The C `add_child(ProfilerNode* node)` (h:60-61): `children.emplace_back(node)`.
    /// The C node pointer rides as an index into the map's node registry.
    pub fn add_child(&mut self, index: usize) {
        self.children.push(index);
    }

    /// The C `get_children()` (h:63-64): `const std::vector<ProfilerNode*>& get_children() const`.
    pub fn get_children(&self) -> &[usize] {
        &self.children
    }
}

/// The C inline `operator==` (h:76-77): `lhs.name == rhs.name`.
impl PartialEq for ProfilerNode {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

/// The C inline `operator!=` (h:79): `lhs.name != rhs.name`.
impl Eq for ProfilerNode {}

/// The C `ProfilerNodeMap` class (h:82-114).
///
/// The C class is the unordered-map registry of nodes. The Rust face rides
/// a struct with a `nodes: Vec<(String, ProfilerNode)>` slot (the C
/// map_type — the C unordered_map rides an insertion-ordered Vec for the
/// node registry — the root determinism posture).
#[derive(Clone, Debug, Default)]
pub struct ProfilerNodeMap {
    /// The C `map_type nodes` member (h:113).
    pub nodes: Vec<(String, ProfilerNode)>,
}

impl ProfilerNodeMap {
    /// The C `register_node(const std::string&, const char*, snort::Module*)`
    /// (h:93). The Rust face rides a `register_node` that inserts a new
    /// node into the map (the C registration posture — the Module* rides
    /// as a pointer-as-integer, `None` = null).
    pub fn register_node(&mut self, key: &str, _name: &str, _module: Option<usize>) -> &mut ProfilerNode {
        // the C registration posture — the entry rides the ordered Vec
        // (re-registering a key mutates the existing entry in place)
        if let Some(pos) = self.nodes.iter().position(|(k, _)| k == key) {
            return &mut self.nodes[pos].1;
        }
        self.nodes.push((key.to_string(), ProfilerNode::new(key)));
        &mut self.nodes.last_mut().unwrap().1
    }

    /// The C `get_root()` (h:108). The Rust face rides a `get_root` that
    /// returns a reference to the first node (the C root-node posture —
    /// the C has a single root; the Rust face rides the first inserted
    /// node).
    pub fn get_root(&self) -> Option<&ProfilerNode> {
        self.nodes.first().map(|(_, n)| n)
    }

    /// The C `get_node(const std::string&)` (h:111). The Rust face rides
    /// a `get_node` that returns a mutable reference to the node with the
    /// given key (the C private accessor posture).
    pub fn get_node(&mut self, key: &str) -> Option<&mut ProfilerNode> {
        self.nodes.iter_mut().find(|(k, _)| k == key).map(|(_, n)| n)
    }
}