//! Looking for files that should never be public, only when turned on.

use crate::support::{cli, http_ok, report_of, serve_site};

#[test]
fn exposed_files_are_asked_only_when_turned_on_and_their_contents_are_not_kept() {
    use header_audit::exposed_files::{FILES, FileKind, MISSING_PAGE};
    let t = header_audit::text::english;
    // The page that does not exist first, then the files.
    let paths: Vec<_> = std::iter::once(MISSING_PAGE)
        .chain(FILES.iter().map(|file| file.path))
        .collect();
    let (code, stdout, _) = cli(&["https://a.test/", "--exposed-files", "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(&t("exposedFiles.dryRun").replace("{paths}", &paths.join(", "))),
        "{stdout}"
    );
    assert!(
        stdout.contains(&t("exposedFiles.dryRunListings").replace("{count}", "5")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&t("exposedFiles.dryRunSourceMaps").replace("{count}", "5")),
        "{stdout}"
    );
    // Also allowed with a project, which never saves it.
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("scan.json");
    std::fs::write(
        &project,
        r#"{"schemaVersion":1,"addresses":["https://a.test/"],"authentication":"none"}"#,
    )
    .unwrap();
    let (code, stdout, _) = cli(&[
        "--project",
        project.to_str().unwrap(),
        "--exposed-files",
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(&paths.join(", ")), "{stdout}");

    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    // A debug page is usually a 404, so its body is read too.
    let rails = "<title>Action Controller: Exception caught</title>";
    let debug_page = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rails}",
        rails.len()
    );
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", "<p>shop</p>"), debug_page];
        responses.extend(FILES.iter().map(|file| match file.kind {
            FileKind::GitHead => http_ok("text/plain", "ref: refs/heads/main\n"),
            _ => not_found.to_owned(),
        }));
        responses
    });
    let (code, stdout, stderr) = cli(&[&format!("{address}/"), "--exposed-files", "--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let expected: Vec<_> = std::iter::once("GET / HTTP/1.1".to_owned())
        .chain(paths.iter().map(|path| format!("GET {path} HTTP/1.1")))
        .collect();
    assert_eq!(worker.join().unwrap(), expected);
    // A line on stderr says the list started and how many requests it can send.
    let started = t("cli.progressExposedFiles")
        .replace("{place}", &address)
        .replace("{total}", &(FILES.len() + 1).to_string());
    assert!(stderr.contains(&started), "{stderr}");
    assert!(!stdout.contains("refs/heads") && !stdout.contains("Action Controller"));
    let report = report_of(stdout.as_bytes());
    let files = &report["settings"]["exposedFiles"];
    assert_eq!(files["origin"], address.as_str());
    assert_eq!(
        files["missingPage"],
        serde_json::json!({"status": 404, "result": {"kind": "debug", "page": "rails"}})
    );
    let head = files["answers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|answer| answer["path"] == "/.git/HEAD")
        .unwrap();
    assert_eq!(head["result"]["kind"], "found");
    assert_eq!(files["answers"].as_array().map(Vec::len), Some(FILES.len()));
    let finding = |report: &serde_json::Value| {
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == "exposedfiles")
            .cloned()
            .unwrap()
    };
    assert_eq!(
        finding(&report)["detailKey"],
        "detail.exposedFilesRepository"
    );

    // Without the option nothing is asked and the result says it was off.
    let (address, worker) = serve_site(|_| vec![http_ok("text/html", "<p>shop</p>")]);
    let (_, stdout, _) = cli(&[&format!("{address}/"), "--json"]);
    assert_eq!(worker.join().unwrap(), ["GET / HTTP/1.1"]);
    let report = report_of(stdout.as_bytes());
    assert!(report["settings"].get("exposedFiles").is_none());
    assert_eq!(finding(&report)["detailKey"], "detail.exposedFilesOff");
}

#[test]
fn paths_from_a_file_are_read_before_any_request_and_asked_after_the_list() {
    use header_audit::exposed_files::{FILES, MISSING_PAGE};
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("paths.txt");
    std::fs::write(&file, "# backups\n/backup-2024.zip\n/old site/\n").unwrap();
    let file_arg = file.to_str().unwrap();
    // The option turns the files on, and the dry run names the paths as sent.
    let (code, stdout, _) = cli(&[
        "https://a.test/",
        "--exposed-files-from",
        file_arg,
        "--dry-run",
    ]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(MISSING_PAGE), "{stdout}");
    assert!(
        stdout.contains(
            &t("exposedFiles.dryRunOwn").replace("{paths}", "/backup-2024.zip, /old%20site/")
        ),
        "{stdout}"
    );
    // A wrong line is named, and nothing is sent.
    let wrong = directory.path().join("wrong.txt");
    std::fs::write(&wrong, "/backup-2024.zip\n/.env\n").unwrap();
    let (code, stdout, stderr) = cli(&[
        "https://a.test/",
        "--exposed-files-from",
        wrong.to_str().unwrap(),
    ]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert_eq!(
        stderr.trim_end(),
        t("error.ownPathsListed").replace("{line}", "2")
    );
    // Refused wherever --exposed-files is, and given once.
    let project = directory.path().join("project.json");
    for args in [
        vec!["--report", file_arg, "--exposed-files-from", file_arg],
        vec![
            "https://a.test/",
            "--exposed-files-from",
            file_arg,
            "--save-project",
            project.to_str().unwrap(),
        ],
        vec![
            "https://a.test/",
            "--exposed-files-from",
            file_arg,
            "--exposed-files-from",
            file_arg,
        ],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!project.exists());

    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", "<p>shop</p>")];
        responses.extend((0..=FILES.len()).map(|_| not_found.to_owned()));
        responses.push(http_ok("application/zip", "PK"));
        responses.push(not_found.to_owned());
        responses
    });
    let (_, stdout, stderr) = cli(&[
        &format!("{address}/"),
        "--exposed-files-from",
        file_arg,
        "--json",
    ]);
    let expected: Vec<_> = ["/", MISSING_PAGE]
        .into_iter()
        .chain(FILES.iter().map(|file| file.path))
        .chain(["/backup-2024.zip", "/old%20site/"])
        .map(|path| format!("GET {path} HTTP/1.1"))
        .collect();
    assert_eq!(worker.join().unwrap(), expected, "{stderr}");
    assert!(!stdout.contains("PK"));
    let report = report_of(stdout.as_bytes());
    let files = &report["settings"]["exposedFiles"];
    assert_eq!(
        files["ownPaths"],
        serde_json::json!(["/backup-2024.zip", "/old%20site/"])
    );
    assert_eq!(files["answers"][FILES.len()]["result"]["kind"], "found");
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "exposedfiles")
        .cloned()
        .unwrap();
    assert_eq!(finding["detailKey"], "detail.exposedFilesOwn");
    assert_eq!(finding["status"], "review");
}

#[test]
fn the_folders_and_the_source_maps_of_the_page_are_asked_after_the_files() {
    use header_audit::exposed_files::{FILES, MISSING_PAGE};
    // Scripts are chosen before images, each folder once, and a file of another
    // site or of the root has no folder to ask. Then the map of each script.
    let page = r#"<img src="/uploads/2026/a.png"><script src="/assets/app.js"></script>
        <script src="/assets/vendor.js"></script><img src="https://cdn.test/x/b.png">
        <link rel="icon" href="/favicon.ico">"#;
    let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (address, worker) = serve_site(move |_| {
        let mut responses = vec![http_ok("text/html", page)];
        responses.extend((0..=FILES.len()).map(|_| not_found.to_owned()));
        responses.push(not_found.to_owned());
        responses.push(http_ok(
            "text/html",
            "<html><head><title>Index of /uploads/2026/</title></head>",
        ));
        responses.push(http_ok(
            "application/json",
            r#"{"version":3,"file":"app.js","sources":["../src/app.ts"],"mappings":"AAAA"}"#,
        ));
        responses.push(not_found.to_owned());
        responses
    });
    let (_, stdout, stderr) = cli(&[&format!("{address}/"), "--exposed-files", "--json"]);
    let expected: Vec<_> = ["/", MISSING_PAGE]
        .into_iter()
        .chain(FILES.iter().map(|file| file.path))
        .chain([
            "/assets/",
            "/uploads/2026/",
            "/assets/app.js.map",
            "/assets/vendor.js.map",
        ])
        .map(|path| format!("GET {path} HTTP/1.1"))
        .collect();
    assert_eq!(worker.join().unwrap(), expected, "{stderr}");
    assert!(
        stderr
            .contains(&header_audit::text::english("cli.progressListings").replace("{total}", "2")),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            &header_audit::text::english("cli.progressSourceMaps").replace("{total}", "2")
        ),
        "{stderr}"
    );
    let report = report_of(stdout.as_bytes());
    assert_eq!(
        report["settings"]["exposedFiles"]["listings"],
        serde_json::json!({
            "kind": "asked",
            "paths": [
                {"path": "/assets/", "status": 404, "result": {"kind": "notFound"}},
                {"path": "/uploads/2026/", "status": 200, "result": {"kind": "found"}}
            ],
            "more": false
        })
    );
    assert_eq!(
        report["settings"]["exposedFiles"]["sourceMaps"],
        serde_json::json!({
            "kind": "asked",
            "paths": [
                {"path": "/assets/app.js.map", "status": 200, "result": {"kind": "found"}},
                {"path": "/assets/vendor.js.map", "status": 404, "result": {"kind": "notFound"}}
            ],
            "more": false
        })
    );
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "exposedfiles")
        .cloned()
        .unwrap();
    // A folder that lists its files comes before a source map.
    assert_eq!(finding["detailKey"], "detail.exposedFilesListing");
    assert_eq!(finding["status"], "review");
}
