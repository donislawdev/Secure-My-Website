// Missing evidence takes precedence over configuration advice for a check.
pub(super) fn key(id: &str, detail_key: &str) -> &'static str {
    match detail_key {
        "detail.redirectStopped" => "guidance.redirect",
        "detail.contentTypeUncertain" => "guidance.contentType",
        "detail.documentOnly" => "guidance.outsideHtml",
        "detail.hstsHttp" => "guidance.hstsHttp",
        "detail.hstsIp" => "guidance.hstsIp",
        "detail.hstsUncertain" | "detail.hstsLimited" => "guidance.hstsInspect",
        "detail.framingCspUncertain" | "detail.framingCspLimited" => "guidance.framingInspect",
        _ => match id {
            "https" => "guidance.https",
            "hsts" => "guidance.hsts",
            "csp" => "guidance.csp",
            "nosniff" => "guidance.nosniff",
            "referrer" => "guidance.referrer",
            "framing" => "guidance.framing",
            "permissions" => "guidance.permissions",
            "cors" => "guidance.cors",
            _ => "guidance.review",
        },
    }
}
