//! Tests for `DissectorRegistry::all_protocol_info()`.
//!
//! Verifies that the protocol metadata view stays in lockstep with
//! `all_field_schemas()` and that every built-in dissector declares the
//! specifications it implements and where it sits in the stack.

use packet_dissector::field::FieldDescriptor;
use packet_dissector::registry::DissectorRegistry;

/// Walk `fields` and fail if a `children` slice is one of its ancestors.
///
/// Slice identity is `(pointer, length)` so a prefix such as
/// `PARAM_FIELDS.split_at(...)` is not treated as the parent slice.
/// Shared child slices are allowed. A cycle is not: recursive walks,
/// including `FieldDescriptor`'s `PartialEq`, would not terminate.
fn assert_schema_acyclic(
    short_name: &str,
    fields: &'static [FieldDescriptor],
    ancestors: &mut Vec<(*const FieldDescriptor, usize)>,
) {
    if fields.is_empty() {
        return;
    }
    let id = (fields.as_ptr(), fields.len());
    assert!(
        !ancestors.contains(&id),
        "{short_name}: field descriptor schema is cyclic"
    );
    ancestors.push(id);
    for fd in fields {
        if let Some(children) = fd.children {
            assert_schema_acyclic(short_name, children, ancestors);
        }
    }
    ancestors.pop();
}

#[test]
fn all_protocol_info_matches_all_field_schemas() {
    let registry = DissectorRegistry::default();
    let infos = registry.all_protocol_info();
    let schemas = registry.all_field_schemas();

    assert_eq!(
        infos.len(),
        schemas.len(),
        "all_protocol_info() and all_field_schemas() must cover the same dissectors"
    );

    for (info, schema) in infos.iter().zip(schemas.iter()) {
        assert_eq!(
            info.short_name, schema.short_name,
            "all_protocol_info() must use the same order as all_field_schemas()"
        );
        assert_eq!(info.name, schema.name);
        assert!(
            std::ptr::eq(info.fields, schema.fields),
            "{}: fields must be the same descriptors",
            info.short_name
        );
    }
}

/// Every registered dissector must declare the specifications it implements
/// and its position in the dissection stack.
#[test]
fn every_registered_dissector_declares_references_and_layer() {
    let registry = DissectorRegistry::default();

    for info in registry.all_protocol_info() {
        assert!(
            !info.references.is_empty(),
            "{}: references() must not be empty",
            info.short_name
        );
        for reference in info.references {
            assert!(
                !reference.id.is_empty(),
                "{}: reference id must not be empty",
                info.short_name
            );
            assert!(
                !reference.title.is_empty(),
                "{}: reference title must not be empty",
                info.short_name
            );
            assert!(
                reference.url.starts_with("https://"),
                "{}: reference {} url must start with https:// (got {})",
                info.short_name,
                reference.id,
                reference.url
            );
        }
        assert!(
            info.layer.is_some(),
            "{}: layer() must not be None",
            info.short_name
        );
    }
}

/// Every registered field schema must be a DAG of `children` slices.
#[test]
fn every_registered_field_schema_is_acyclic() {
    let registry = DissectorRegistry::default();
    for schema in registry.all_field_schemas() {
        assert_schema_acyclic(schema.short_name, schema.fields, &mut Vec::new());
    }
}
