//! One bounded directive inventory with script and frame-ancestors assessments.
//! This is not a browser policy evaluator or a full source-expression validator.

use super::finding;
use crate::{Finding, Status};
use reqwest::header::HeaderMap;
#[cfg(test)]
mod compilation_tests;
#[cfg(test)]
mod duplicate_tests;
pub(super) mod fit;
mod hosts;
#[cfg(test)]
mod inline_tests;
pub(crate) mod inventory;
#[cfg(test)]
mod none_tests;
#[cfg(test)]
mod repeated_nonce_tests;
mod sandbox;
#[cfg(test)]
mod sandbox_tests;
mod selection;
#[cfg(test)]
mod strict_dynamic_tests;
mod trusted_policies;
#[cfg(test)]
mod trusted_policies_tests;
mod trusted_types;
#[cfg(test)]
mod trusted_types_tests;
#[cfg(test)]
mod unsafe_hashes_tests;
mod upgrade;
#[cfg(test)]
mod upgrade_tests;
#[cfg(test)]
mod url_assessment_tests;
use inventory::{CspInventory, InventoryBuilder, PolicyList};

const MAX_POLICIES: usize = 32;
const MAX_DIRECTIVES: usize = 128;
/// The place of `base-uri` in [`DIRECTIVES`].
const BASE_URI: usize = 12;
const DIRECTIVES: [&str; 23] = [
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "frame-ancestors",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "connect-src",
    "font-src",
    "object-src",
    "base-uri",
    "form-action",
    "worker-src",
    "frame-src",
    "media-src",
    "manifest-src",
    "child-src",
    "sandbox",
    "upgrade-insecure-requests",
    "require-trusted-types-for",
    "trusted-types",
];

/// The strictest frame-ancestors list among the enforcing policies, because a
/// browser embeds a page only when every policy allows it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum FrameAncestors {
    Absent,
    /// `*`, or a scheme such as `https:`, lets pages of any site embed this one.
    Any,
    /// Named sites, possibly with 'self'.
    Listed,
    SameOrigin,
    Deny,
}

#[derive(Clone, Copy)]
pub(super) enum Issue {
    Uncertain,
    Limited,
}

#[derive(Clone, Copy)]
pub(super) struct Inspection {
    pub(super) frames: FrameAncestors,
    pub(super) single_policy: bool,
    /// What scripts may do. None when every policy is empty.
    script: Option<Scripts>,
    element_wildcard: Option<bool>,
}

impl Inspection {
    pub(super) const EMPTY: Self = Self {
        frames: FrameAncestors::Absent,
        single_policy: false,
        script: None,
        element_wildcard: None,
    };
}

/// The response headers with the CSP meta elements of the page added as further
/// enforced policies, without the directives browsers ignore in a meta element
/// (HTML, "Content security policy state"). None when the page has none.
pub(super) fn with_meta(headers: &HeaderMap, meta: &[String]) -> Result<Option<HeaderMap>, Issue> {
    if meta.is_empty() {
        return Ok(None);
    }
    if meta.len() > crate::page::MAX_META_POLICIES
        || meta
            .iter()
            .any(|value| value.len() > crate::MAX_VALUE_BYTES)
    {
        return Err(Issue::Limited);
    }
    let mut combined = headers.clone();
    for value in meta {
        // A comma separates policies in a header, but not in a meta element.
        if value.contains(',') {
            return Err(Issue::Uncertain);
        }
        let kept = value
            .split(';')
            .filter(|directive| {
                let name = directive
                    .trim_ascii_start()
                    .split(|c: char| c.is_ascii_whitespace())
                    .next()
                    .unwrap_or_default();
                !["report-uri", "frame-ancestors", "sandbox"]
                    .iter()
                    .any(|ignored| name.eq_ignore_ascii_case(ignored))
            })
            .collect::<Vec<_>>()
            .join(";");
        let value = http::HeaderValue::from_str(&kept).map_err(|_| Issue::Uncertain)?;
        combined.append("content-security-policy", value);
    }
    Ok(Some(combined))
}

/// Whether an enforced policy declares upgrade-insecure-requests. Browsers apply
/// it whatever follows its name, and Report-Only policies upgrade nothing.
pub(super) fn upgrades_requests(headers: &HeaderMap) -> bool {
    headers
        .get_all("content-security-policy")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split([',', ';']))
        .any(|directive| {
            directive
                .split_ascii_whitespace()
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("upgrade-insecure-requests"))
        })
}

/// `meta` is true when the page has CSP meta elements, which `headers` then
/// already holds, unless they could not be assessed.
pub(super) fn evaluate(
    headers: &HeaderMap,
    inspection: Result<Inspection, Issue>,
    meta: bool,
    facts: &mut Vec<crate::evidence::SettingFact>,
) -> Finding {
    use crate::evidence::SettingFact;
    if headers.contains_key("content-security-policy")
        || headers.contains_key("content-security-policy-report-only")
    {
        let value = match (
            headers.contains_key("content-security-policy"),
            headers.contains_key("content-security-policy-report-only"),
        ) {
            (true, true) => "value.bothPolicies",
            (true, false) => "value.enforcement",
            _ => "value.reportOnly",
        };
        facts.push(SettingFact::new("fact.csp.mode", value));
    }
    if let Ok(Inspection {
        element_wildcard: Some(wildcard),
        ..
    }) = inspection
    {
        facts.push(SettingFact::new(
            "fact.csp.elementWildcard",
            if wildcard {
                "value.flagPresent"
            } else {
                "value.flagAbsent"
            },
        ));
    }
    if !headers.contains_key("content-security-policy") && !meta {
        return finding(
            "csp",
            Status::Warning,
            if headers.contains_key("content-security-policy-report-only") {
                "detail.cspReportOnly"
            } else {
                "detail.cspMissing"
            },
        );
    }
    let (status, detail) = match inspection {
        // An empty policy restricts nothing, the same as no policy.
        Ok(value) => value
            .script
            .map_or((Status::Warning, "detail.cspEmpty"), Scripts::verdict),
        Err(Issue::Uncertain) => (Status::Review, "detail.cspUncertain"),
        Err(Issue::Limited) => (Status::Review, "detail.cspLimited"),
    };
    finding("csp", status, detail)
}

/// Puts a warning in place of a result that trusts the nonce, when the site sent the same
/// nonce twice.
pub(crate) fn apply_repeated_nonce(findings: &mut [Finding]) {
    if let Some(slot) = findings
        .iter_mut()
        .find(|slot| slot.id == "csp" && slot.status != Status::Warning)
    {
        *slot = finding("csp", Status::Warning, "detail.cspNonceRepeated");
    }
}

/// The nonces scripts are trusted by in the enforced policies of a response.
pub(crate) fn script_nonces(headers: &HeaderMap) -> Vec<String> {
    let policies = headers.get_all("content-security-policy").iter();
    let policies = policies.filter_map(|value| value.to_str().ok());
    let mut nonces: Vec<_> = policies
        .flat_map(|value| value.split([',', ';']))
        .filter(|directive| {
            let name = directive.split_ascii_whitespace().next();
            name.is_some_and(|name| {
                DIRECTIVES[..3]
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known))
            })
        })
        .flat_map(|directive| directive.split_ascii_whitespace().skip(1))
        .filter(|token| inventory::source_category(token) == "value.cspNonce")
        .map(str::to_owned)
        .collect();
    nonces.sort_unstable();
    nonces.dedup();
    nonces
}

/// Shared header byte/field limits must be checked before calling this function.
/// Borrowed directive values last only until the end of each policy iteration.
pub(super) fn inspect(
    headers: &HeaderMap,
    settings: &mut crate::ObservedSettings,
) -> Result<Inspection, Issue> {
    let inspect_header = |header: &'static str, assess_enforcement| {
        if !headers.contains_key(header) {
            return (Ok(Inspection::EMPTY), None);
        }
        let mut builder = InventoryBuilder::new();
        let result = inspect_list(headers, header, &mut builder, assess_enforcement);
        let list = match result {
            Ok(_) => builder.finish(),
            Err(Issue::Limited) => PolicyList::Limit,
            Err(Issue::Uncertain) => PolicyList::Unsupported,
        };
        (result, Some(list))
    };
    let (assessment, enforced) = inspect_header("content-security-policy", true);
    let (_, report_only) = inspect_header("content-security-policy-report-only", false);
    if enforced.is_some() || report_only.is_some() {
        settings.csp = Some(CspInventory {
            enforced,
            report_only,
        });
    }
    assessment
}

fn inspect_list(
    headers: &HeaderMap,
    header: &str,
    inventory: &mut InventoryBuilder,
    assess_enforcement: bool,
) -> Result<Inspection, Issue> {
    let mut result = Inspection::EMPTY;
    let mut policies = 0;
    let mut directives = 0;
    let mut enforced = 0;
    for value in headers.get_all(header) {
        let value = value.to_str().map_err(|_| Issue::Uncertain)?;
        // Preserve the framing inspector's supported syntax and fail closed on
        // quoted delimiters. Unassessed does not mean a browser rejects the CSP.
        if value.contains('"')
            || !value
                .bytes()
                .all(|byte| byte == b'\t' || (b' '..=b'~').contains(&byte))
        {
            return Err(Issue::Uncertain);
        }
        for policy in value.split(',') {
            policies += 1;
            if policies > MAX_POLICIES {
                return Err(Issue::Limited);
            }
            let policy = ReadPolicy::read(policy, &mut directives)?;
            if policy.empty {
                continue;
            }
            inventory.record(&policy.sources, &policy.duplicates, policy.other_directives);
            if assess_enforcement {
                enforced += 1;
                result.add(&policy.sources, enforced == 1);
            }
        }
    }
    Ok(result)
}

type Sources<'a> = [Option<&'a str>; DIRECTIVES.len()];

/// One policy of a header, by the places of [`DIRECTIVES`].
struct ReadPolicy<'a> {
    /// The value of the first declaration, the only one browsers read.
    sources: Sources<'a>,
    duplicates: [u16; DIRECTIVES.len()],
    other_directives: bool,
    empty: bool,
}

impl<'a> ReadPolicy<'a> {
    /// `directives` counts the directives of the whole header, empty ones included.
    fn read(policy: &'a str, directives: &mut usize) -> Result<Self, Issue> {
        let mut read = Self {
            sources: [None; DIRECTIVES.len()],
            duplicates: [0; DIRECTIVES.len()],
            other_directives: false,
            empty: true,
        };
        for directive in policy.split(';') {
            *directives += 1;
            if *directives > MAX_DIRECTIVES {
                return Err(Issue::Limited);
            }
            let directive = directive.trim_matches([' ', '\t']);
            if !directive.is_empty() {
                read.add(directive)?;
            }
        }
        Ok(read)
    }

    fn add(&mut self, directive: &'a str) -> Result<(), Issue> {
        let (name, value) = directive.split_once([' ', '\t']).unwrap_or((directive, ""));
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Issue::Uncertain);
        }
        self.empty = false;
        match DIRECTIVES
            .iter()
            .position(|known| name.eq_ignore_ascii_case(known))
        {
            None => self.other_directives = true,
            // The shared directive budget bounds every counter.
            Some(index) if self.sources[index].is_some() => self.duplicates[index] += 1,
            Some(index) => self.sources[index] = Some(value),
        }
        Ok(())
    }
}

impl Inspection {
    /// Adds an enforcing policy. `only` is false when there was another before it.
    fn add(&mut self, sources: &Sources, only: bool) {
        self.single_policy = only;
        // Report the literal token only for one enforcing policy and a declared
        // element source list (including its standard fallback).
        let elements = sources[2].or(sources[1]).or(sources[0]);
        self.element_wildcard = elements
            .filter(|_| only)
            .map(|list| has_keyword(Some(list), "*"));
        self.script.get_or_insert_default().add(sources);
        if let Some(value) = sources[4] {
            self.frames = self.frames.max(frame_ancestors(value));
        }
    }
}

fn frame_ancestors(value: &str) -> FrameAncestors {
    let mut tokens = value.split_ascii_whitespace();
    let first = tokens.next();
    let only = tokens.next().is_none();
    if only && first.is_none_or(|source| source.eq_ignore_ascii_case("'none'")) {
        FrameAncestors::Deny
    } else if only && first.is_some_and(|source| source.eq_ignore_ascii_case("'self'")) {
        FrameAncestors::SameOrigin
    } else if value.split_ascii_whitespace().any(|source| {
        matches!(
            inventory::source_category(source),
            "value.wildcard" | "value.httpScheme" | "value.httpsScheme"
        )
    }) {
        FrameAncestors::Any
    } else {
        FrameAncestors::Listed
    }
}

/// What the enforcing policies let scripts do together. A script runs only when every
/// policy allows it, so a policy that has no list for it changes nothing.
#[derive(Clone, Copy, Default)]
struct Scripts {
    /// Script tags. None until a policy limits them.
    elements: Option<Allowed>,
    /// Event handlers and other attributes. None until a policy limits them.
    attributes: Option<Allowed>,
    /// Whether code built from text runs. None until a policy has script-src or
    /// default-src, which also stand for scripts no other directive names.
    eval: Option<bool>,
    /// A policy limits what the base element may say.
    base_uri: bool,
}

#[derive(Clone, Copy)]
struct Allowed {
    inline: bool,
    anywhere: bool,
    /// Scripts are trusted by a nonce, or by strict-dynamic with a hash, and not by where
    /// they come from.
    by_mark: bool,
}

impl Scripts {
    fn add(&mut self, sources: &Sources) {
        let [
            default_src,
            script_src,
            script_src_elem,
            script_src_attr,
            ..,
        ] = *sources;
        let base = script_src.or(default_src);
        let narrow = |allowed: &mut Option<Allowed>, list: Option<&str>| {
            if list.is_none() {
                return;
            }
            let list = ScriptList::read(list);
            let before = allowed.unwrap_or(Allowed {
                inline: true,
                anywhere: true,
                by_mark: true,
            });
            *allowed = Some(Allowed {
                inline: before.inline && list.allows_inline(),
                anywhere: before.anywhere && list.loads_from_anywhere(),
                by_mark: before.by_mark && list.trusts_by_mark(),
            });
        };
        narrow(&mut self.elements, script_src_elem.or(base));
        narrow(&mut self.attributes, script_src_attr.or(base));
        if base.is_some() {
            self.eval = Some(self.eval.unwrap_or(true) && ScriptList::read(base).eval);
        }
        // CSP Evaluator asks for 'none' or 'self', and a list that takes any site is
        // no limit.
        self.base_uri |= sources[BASE_URI].is_some() && !ScriptList::read(sources[BASE_URI]).broad;
    }

    /// The weights follow the Mozilla HTTP Observatory: unsafe-inline, broad sources and
    /// no script restriction at all leave the page open to injected scripts, unsafe-eval
    /// weakens it less.
    fn verdict(self) -> (Status, &'static str) {
        let is = |allowed: Option<Allowed>, what: fn(&Allowed) -> bool| {
            allowed.as_ref().is_some_and(what)
        };
        let inline = is(self.elements, |a| a.inline) || is(self.attributes, |a| a.inline);
        match (inline, self.eval) {
            (true, Some(true)) => (Status::Warning, "detail.cspInlineEval"),
            (true, _) => (Status::Warning, "detail.cspInline"),
            _ if is(self.elements, |a| a.anywhere) => (Status::Warning, "detail.cspBroadSources"),
            (false, Some(true)) => (Status::Review, "detail.cspEval"),
            // An injected base element would send the page's own marked scripts with a
            // relative address to another site. The condition is that of CSP Evaluator.
            (false, Some(false)) if is(self.elements, |a| a.by_mark) && !self.base_uri => {
                (Status::Review, "detail.cspBaseUri")
            }
            (false, Some(false)) => (Status::Pass, "detail.cspScriptSources"),
            _ if self.elements.is_some() || self.attributes.is_some() => {
                (Status::Review, "detail.cspScriptPartial")
            }
            _ => (Status::Warning, "detail.cspNoScriptPolicy"),
        }
    }
}

/// What one script source list contains, by the categories the details show.
#[derive(Default)]
struct ScriptList {
    inline: bool,
    eval: bool,
    nonce: bool,
    hash: bool,
    strict_dynamic: bool,
    broad: bool,
}

impl ScriptList {
    fn read(sources: Option<&str>) -> Self {
        let mut list = Self::default();
        for token in sources.unwrap_or_default().split_ascii_whitespace() {
            match inventory::source_category(token) {
                "value.cspInline" => list.inline = true,
                "value.cspEval" => list.eval = true,
                "value.cspNonce" => list.nonce = true,
                "value.cspHash" => list.hash = true,
                "value.cspStrictDynamic" => list.strict_dynamic = true,
                "value.wildcard" | "value.httpScheme" | "value.httpsScheme"
                | "value.dataScheme" => {
                    list.broad = true;
                }
                _ => {}
            }
        }
        list
    }

    /// CSP3 "Does a source list allow all inline behavior": a nonce, a hash or, for
    /// scripts, strict-dynamic makes browsers ignore unsafe-inline.
    fn allows_inline(&self) -> bool {
        self.inline && !self.nonce && !self.hash && !self.strict_dynamic
    }

    fn trusts_by_mark(&self) -> bool {
        self.nonce || (self.hash && self.strict_dynamic)
    }

    /// `*`, `http:`, `https:` or `data:` let scripts come from any site. With
    /// strict-dynamic, CSP3 browsers ignore host and scheme sources.
    fn loads_from_anywhere(&self) -> bool {
        self.broad && !self.strict_dynamic
    }
}

fn has_keyword(sources: Option<&str>, keyword: &str) -> bool {
    sources.is_some_and(|value| {
        value
            .split_ascii_whitespace()
            .any(|source| source.eq_ignore_ascii_case(keyword))
    })
}
