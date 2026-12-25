// appid_app_descriptor parity test — port of ground appid_app_descriptor.h data structures.
use snort3::network_inspectors::appid::appid_app_descriptor::{
    MAX_APPID_SUBTYPES_ENTRIES, AppIdServiceSubtype, AppIdServiceSubtypeListNode, AppIdServiceSubtypeList,
};

#[test]
fn subtype_default() {
    let st = AppIdServiceSubtype::default();
    assert!(st.service.is_empty());
    assert!(st.vendor.is_empty());
    assert!(st.version.is_empty());
}

#[test]
fn subtype_list_default() {
    let list = AppIdServiceSubtypeList::default();
    assert_eq!(list.size(), 0);
}

#[test]
fn subtype_list_append() {
    let mut list = AppIdServiceSubtypeList::default();
    list.append().service = "http".to_string();
    list.append().service = "ftp".to_string();
    assert_eq!(list.size(), 2);
    assert_eq!(list.subtypes[0].service, "http");
    assert_eq!(list.subtypes[1].service, "ftp");
}

#[test]
fn subtype_list_clear() {
    let mut list = AppIdServiceSubtypeList::default();
    list.append().service = "test".to_string();
    list.clear();
    assert_eq!(list.size(), 0);
}

#[test]
fn subtype_list_node_default() {
    let node = AppIdServiceSubtypeListNode::default();
    assert!(node.data.service.is_empty());
    assert!(node.next.is_none());
}
