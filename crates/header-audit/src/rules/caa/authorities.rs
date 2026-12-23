//! Which CAA domains belong to the organization that signed a certificate, from the
//! Common CA Database (https://www.ccadb.org), which the authorities keep themselves.

use serde::Deserialize;
use std::{collections::HashMap, sync::OnceLock};

#[derive(Deserialize)]
struct Table {
    authorities: Vec<Authority>,
}

/// Names of one authority or of companies that share one, and the domains it answers to.
#[derive(Deserialize)]
struct Authority {
    organizations: Vec<String>,
    domains: Vec<String>,
}

/// The domains a CAA record can name to allow `organization`. None when it is not in the
/// database, for example a private authority.
pub(super) fn domains(organization: &str) -> Option<&'static [String]> {
    static TABLE: OnceLock<Vec<Authority>> = OnceLock::new();
    static NAMES: OnceLock<HashMap<&'static str, &'static [String]>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let table = TABLE.get_or_init(|| {
            let table: Table =
                serde_json::from_str(include_str!("../../../../../resources/caa-domains.json"))
                    .expect("caa-domains.json is a table");
            table.authorities
        });
        let names = |authority: &'static Authority| {
            let names = authority.organizations.iter();
            names.map(|name| (name.as_str(), authority.domains.as_slice()))
        };
        table.iter().flat_map(names).collect()
    });
    names.get(organization).copied()
}

#[cfg(test)]
mod tests {
    use super::domains;

    /// What the authorities say on their own pages.
    #[test]
    fn well_known_authorities_are_in_the_table() {
        for (organization, domain) in [
            ("Let's Encrypt", "letsencrypt.org"),
            ("Google Trust Services", "pki.goog"),
            ("DigiCert Inc", "digicert.com"),
            ("Amazon", "amazontrust.com"),
            ("Sectigo Limited", "sectigo.com"),
            ("GlobalSign nv-sa", "globalsign.com"),
            ("Asseco Data Systems S.A.", "certum.pl"),
        ] {
            let found = domains(organization).unwrap_or_default();
            assert!(found.iter().any(|name| name == domain), "{organization}");
        }
        assert_eq!(domains("Example Office"), None);
    }
}
