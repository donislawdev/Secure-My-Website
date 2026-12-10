// Missing evidence takes precedence over configuration advice for a check.
pub(super) fn key(id: &str, detail_key: &str) -> &'static str {
    match detail_key {
        "detail.httpsAfterHttp" => "guidance.httpsAfterHttp",
        "detail.certificateRenewalDue" => "guidance.certificateRenewalDue",
        "detail.certificateEndsSoon" => "guidance.certificateEndsSoon",
        "detail.redirect" | "detail.redirectNoHttp" => "guidance.httpRedirect",
        "detail.redirectNoAnswer" => "guidance.redirectNoAnswer",
        "detail.redirectMissing" => "guidance.redirectMissing",
        "detail.redirectLate" | "detail.redirectOtherHost" => "guidance.redirectFirst",
        "detail.redirectBroken" => "guidance.redirectBroken",
        "detail.redirectNotChecked" => "guidance.redirectNotChecked",
        "detail.redirectEnteredHttp" => "guidance.httpsAfterHttp",
        "detail.redirectStopped" => "guidance.redirect",
        "detail.contentTypeUncertain" => "guidance.contentType",
        "detail.documentOnly" => "guidance.outsideHtml",
        "detail.noDocument" => "guidance.noDocument",
        "detail.notModified" => "guidance.notModified",
        "detail.hstsHttp" => "guidance.hstsHttp",
        "detail.hstsIp" => "guidance.hstsIp",
        "detail.hstsUncertain" | "detail.hstsLimited" => "guidance.hstsInspect",
        "detail.hstsPreloadReady" | "detail.hstsPreloadHeader" => "guidance.hstsPreload",
        "detail.hstsPreloadRedirect" => "guidance.hstsPreloadRedirect",
        "detail.hstsPreloadFirstResponse" => "guidance.hstsPreloadFirstResponse",
        "detail.cspUncertain" | "detail.cspLimited" => "guidance.cspInspect",
        "detail.cspMultiple" => "guidance.cspMultiple",
        "detail.cspInline" | "detail.cspEval" | "detail.cspInlineEval" => {
            "guidance.cspScriptKeywords"
        }
        "detail.cspBroadSources" => "guidance.cspBroadSources",
        "detail.framingCspUncertain" | "detail.framingCspLimited" => "guidance.framingInspect",
        "detail.corsUncertain" | "detail.corsOriginUnassessed" => "guidance.corsInspect",
        "detail.corsCredentialsInvalid" | "detail.corsCredentialsWithoutOrigin" => {
            "guidance.corsCredentials"
        }
        "detail.corsWildcardCredentials" => "guidance.corsWildcardCredentials",
        "detail.corsNull" | "detail.corsNullCredentials" => "guidance.corsNull",
        "detail.cookiesNone" => "guidance.cookiesNone",
        "detail.cookiesRejected" => "guidance.cookiesRejected",
        "detail.cookiesUnencrypted" => "guidance.cookiesUnencrypted",
        "detail.cookiesReview" => "guidance.cookiesReview",
        "detail.disclosureNone" => "guidance.disclosureNone",
        "detail.disclosureSoftware" => "guidance.disclosureSoftware",
        "detail.cacheShared" => "guidance.cacheShared",
        "detail.cacheNoStore" | "detail.cacheNotStorable" | "detail.cacheCookieNotShared" => {
            "guidance.cacheNone"
        }
        "detail.cacheCookieShared" | "detail.cacheCookieCopy" => "guidance.cacheCookie",
        "detail.cacheNoMarker" => "guidance.cacheNoMarker",
        "detail.cacheRefused" => "guidance.cacheRefused",
        "detail.isolationNoDocument" => "guidance.noDocument",
        "detail.isolationTypeUncertain" => "guidance.contentType",
        "detail.isolationIgnored" => "guidance.isolationIgnored",
        "detail.isolationIsolated" | "detail.isolationOpener" => "guidance.isolationOpener",
        "detail.isolationOpenerDefault" => "guidance.isolationOpenerDefault",
        "detail.isolationResource" => "guidance.isolationResource",
        "detail.isolationResourceOpen" => "guidance.isolationResourceOpen",
        "detail.legacyNone" => "guidance.legacyNone",
        "detail.legacyXssOff" => "guidance.legacyXssOff",
        "detail.legacyUnused" => "guidance.legacyUnused",
        _ => match id {
            "https" => "guidance.https",
            "hsts" => "guidance.hsts",
            "csp" => "guidance.csp",
            "nosniff" => "guidance.nosniff",
            "referrer" => "guidance.referrer",
            "framing" => "guidance.framing",
            "permissions" => "guidance.permissions",
            "cors" => "guidance.cors",
            "cookies" => "guidance.cookies",
            "disclosure" => "guidance.disclosure",
            "cache" => "guidance.cache",
            "legacy" => "guidance.legacy",
            _ => "guidance.review",
        },
    }
}
