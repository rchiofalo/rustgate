// SPDX-FileCopyrightText: 2026 Roberto Chiofalo
// SPDX-License-Identifier: AGPL-3.0-only

//! The text form of a message's destination, shared by the JSON and
//! GeoJSON payloads and the dead-letter records.

use rustgate_core::message::Destination;

/// Render `dest` as `group:<name>`, `direct:<cn>`, `broadcast` or
/// `multicast:<a>,<b>,...`.
pub(crate) fn format_destination(dest: &Destination) -> String {
    match dest {
        Destination::Group(g) => format!("group:{g}"),
        Destination::Direct(id) => format!("direct:{}", id.cn),
        Destination::Broadcast => "broadcast".to_string(),
        Destination::Multicast(groups) => {
            // `Arc<str>` is the canonical lean form for group fanout
            // (closes #784); deref the inner `Arc<str>` to `&str` for
            // the comma-joined wire shape.
            let joined: Vec<&str> = groups.iter().map(|g| &**g).collect();
            format!("multicast:{}", joined.join(","))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_destination_multicast_three_groups_uses_comma_separator() {
        // `format_destination` joins the multicast groups with a
        // literal comma. Pin the separator exactly — a regression
        // to `";"`, `" "`, or URL-encoded `"%2C"` would silently
        // break every downstream parser that split on `","` to
        // recover the group list.
        let dest = Destination::Multicast(vec!["alpha".into(), "bravo".into(), "charlie".into()]);
        let rendered = format_destination(&dest);
        assert_eq!(
            rendered, "multicast:alpha,bravo,charlie",
            "multicast join must use a bare `,` separator with no whitespace"
        );
    }

    #[test]
    fn format_destination_multicast_empty_group_vector_yields_bare_prefix() {
        // Edge case — `Destination::Multicast(vec![])` is possible
        // at the type level even if rare at the router layer. The
        // function must still render the `"multicast:"` prefix
        // with an empty suffix (not panic, not drop the prefix).
        // A naive `groups[0]`-style implementation would panic on
        // an empty vector; the current iter-based implementation
        // does not, and this test pins the contract.
        let dest = Destination::Multicast(vec![]);
        let rendered = format_destination(&dest);
        assert_eq!(
            rendered, "multicast:",
            "empty multicast vector must render the bare prefix with no suffix"
        );
    }

    #[test]
    fn format_destination_group_with_empty_name_yields_bare_prefix() {
        // Symmetric edge case — `Destination::Group("".to_string())`
        // is a valid value at the type level. The format must emit
        // `"group:"` without panicking or synthesising any default
        // group name. The test pins that an empty group name
        // survives as an empty suffix rather than being silently
        // replaced (a regression that filled in a default would
        // silently route orphaned messages into a real group).
        let dest = Destination::Group(String::new().into());
        let rendered = format_destination(&dest);
        assert_eq!(
            rendered, "group:",
            "empty group name must render as the bare prefix, not be replaced by a default"
        );
    }
}
