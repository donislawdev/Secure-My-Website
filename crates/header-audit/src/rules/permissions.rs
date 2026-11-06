//! Inspect the declared allowlists only. Frame inheritance and user permission
//! prompts are outside a response-header audit.
use crate::evidence::{PermissionScope as Scope, Permissions};
use reqwest::{Url, header::HeaderMap};
use sfv::{BareItem, Dictionary, ListEntry, Parser, Version};

const MAX_POLICY_BYTES: usize = 4096;

pub(super) fn inspect(headers: &HeaderMap) -> Result<Permissions, &'static str> {
    let mut permissions = Permissions::default();
    let mut remaining = MAX_POLICY_BYTES;
    for field in headers.get_all("permissions-policy") {
        remaining = remaining
            .checked_sub(field.as_bytes().len())
            .ok_or("detail.permissionsLimited")?;
        let dictionary: Dictionary = Parser::new(field.as_bytes())
            .with_version(Version::Rfc8941)
            .parse()
            .map_err(|_| "detail.permissionsUnassessed")?;
        for (name, slot) in [
            ("camera", &mut permissions.camera),
            ("microphone", &mut permissions.microphone),
            ("geolocation", &mut permissions.geolocation),
        ] {
            if let Some(entry) = dictionary.get(name) {
                // This collector does not attest field-line order. Do not choose
                // between declarations of the same feature in different lines.
                *slot = if *slot == Scope::Undeclared {
                    scope(entry)
                } else {
                    Scope::Unassessed
                };
            }
        }
    }
    Ok(permissions)
}

fn scope(entry: &ListEntry) -> Scope {
    let items = match entry {
        ListEntry::Item(item) => std::slice::from_ref(item),
        ListEntry::InnerList(list) => list.items.as_slice(),
    };
    let mut scope = Scope::Empty;
    for item in items {
        match &item.bare_item {
            BareItem::Token(t) if t.as_str() == "*" => return Scope::AnyOrigin,
            BareItem::Token(t) if t.as_str() == "self" => {
                if scope == Scope::Empty {
                    scope = Scope::SelfOnly;
                }
            }
            BareItem::String(s) if explicit_origin(s.as_str()) => {
                if scope != Scope::Unassessed {
                    scope = Scope::OriginList;
                }
            }
            _ => scope = Scope::Unassessed,
        }
    }
    scope
}

// Recognize canonical HTTP(S) origins, with the optional trailing slash.
// Other source expressions (including subdomain patterns) require review.
fn explicit_origin(source: &str) -> bool {
    let origin = source.strip_suffix('/').unwrap_or(source);
    !origin.contains('*')
        && Url::parse(origin).is_ok_and(|url| {
            matches!(url.scheme(), "https" | "http") && url.origin().ascii_serialization() == origin
        })
}
