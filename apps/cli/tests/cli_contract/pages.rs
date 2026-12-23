//! Finding the pages to scan on a site or in a file.

use crate::support::{cli, http_ok, serve_site};

#[test]
fn a_sitemap_search_checks_the_suggested_pages_of_the_site() {
    let t = header_audit::text::english;
    let (address, worker) = serve_site(|address| {
        let sitemap = format!(
            "<urlset><url><loc>{address}/</loc></url><url><loc>{address}/blog</loc></url><url><loc>https://elsewhere.test/</loc></url></urlset>"
        );
        vec![
            http_ok("text/plain", "User-agent: *\nSitemap: /sitemap.xml\n"),
            http_ok("application/xml", &sitemap),
            http_ok("text/html", ""),
            http_ok("text/html", ""),
        ]
    });
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("found.json");
    let (code, stdout, stderr) = cli(&[
        "--sitemap",
        &address,
        "--json",
        "--output",
        saved.to_str().unwrap(),
    ]);
    assert_eq!(
        worker.join().unwrap(),
        [
            "GET /robots.txt HTTP/1.1",
            "GET /sitemap.xml HTTP/1.1",
            "GET / HTTP/1.1",
            "GET /blog HTTP/1.1",
        ]
    );
    // Plain HTTP pages have warnings.
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains("Pages found: 2. Sections: 2. Suggested for the scan: 2."));
    assert!(stderr.contains(&t("pages.noteOtherSite").replace("{count}", "1")));
    assert!(stderr.contains(&t("cli.pagesChecking").replace("{count}", "2")));
    let scan: serde_json::Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    let addresses: Vec<&str> = scan["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["address"].as_str().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [format!("{address}/"), format!("{address}/blog")]
    );
}

#[test]
fn a_page_search_checks_the_pages_it_links_to_and_leaves_out_links_that_do_something() {
    let t = header_audit::text::english;
    let (address, worker) = serve_site(|address| {
        let page = r#"<a href="/login">Log in</a><a href="/logout">Log out</a><a href="/shop/?add-to-cart=1">Buy</a><a href="https://elsewhere.test/">Other</a>"#;
        let sitemap = format!("<urlset><url><loc>{address}/blog</loc></url></urlset>");
        vec![
            http_ok("text/html", page),
            http_ok("text/plain", "Sitemap: /sitemap.xml\n"),
            http_ok("application/xml", &sitemap),
            http_ok("text/html", ""),
            http_ok("text/html", ""),
            http_ok("text/html", ""),
        ]
    });
    let (code, _, stderr) = cli(&["--find-pages", &address, "--status", "warning"]);
    assert_eq!(
        worker.join().unwrap(),
        [
            "GET / HTTP/1.1",
            "GET /robots.txt HTTP/1.1",
            "GET /sitemap.xml HTTP/1.1",
            "GET / HTTP/1.1",
            "GET /login HTTP/1.1",
            "GET /blog HTTP/1.1",
        ],
        "the page itself, its links that open a page, then the sitemap"
    );
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("Pages found: 5. Sections: 5. Suggested for the scan: 3."));
    assert!(stderr.contains(&t("pages.noteLinks").replace("{count}", "4")));
    assert!(stderr.contains(&t("pages.noteNotSuggested").replace("{count}", "2")));
}

#[test]
fn pages_from_a_file_are_suggested_saved_and_read_back_without_requests() {
    let t = header_audit::text::english;
    let directory = tempfile::tempdir().unwrap();
    let csv = directory.path().join("pages.csv");
    std::fs::write(
        &csv,
        "Title;URL\nHome;https://shop.test/\nBlog;https://shop.test/blog\nPost;https://shop.test/blog/a\nPost;https://shop.test/blog/b\n",
    )
    .unwrap();
    let csv_arg = csv.to_str().unwrap();
    // A dry run reads the file and shows the plan for the suggested pages.
    let (code, stdout, stderr) = cli(&["--pages-from", csv_arg, "--dry-run"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("Addresses (3):"));
    assert!(stdout.contains("https://shop.test/blog/a"));
    assert!(!stdout.contains("https://shop.test/blog/b"));
    assert!(
        stderr.contains(
            &t("pages.noteColumnNamed")
                .replace("{number}", "2")
                .replace("{name}", "URL")
        )
    );
    // The saved list has every page and checks only the suggested ones.
    let list = directory.path().join("pages.txt");
    let list_arg = list.to_str().unwrap();
    let (code, stdout, stderr) = cli(&["--pages-from", csv_arg, "--save-url-list", list_arg]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.is_empty());
    assert!(stderr.contains(&t("cli.pagesSaved").replace("{count}", "3")));
    let text = std::fs::read_to_string(&list).unwrap();
    assert!(text.contains("\n# https://shop.test/blog/b\n"));
    let (code, stdout, _) = cli(&["--url-list", list_arg, "--dry-run"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("Addresses (3):"));
    // An existing list is never replaced.
    let (code, _, stderr) = cli(&["--pages-from", csv_arg, "--save-url-list", list_arg]);
    assert_eq!(code, Some(2));
    assert!(
        stderr.trim_end().ends_with(t("pages.listExists")),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&list).unwrap(), text);
    // A file without addresses says why and checks nothing.
    let empty = directory.path().join("empty.txt");
    std::fs::write(&empty, "# nothing here\nnot a host\n").unwrap();
    let (code, _, stderr) = cli(&["--pages-from", empty.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains(t("pages.noPages")));
    assert!(stderr.contains(&t("pages.noteInvalid").replace("{count}", "1")));
}

#[test]
fn a_search_dry_run_sends_nothing_and_page_options_combine_only_as_documented() {
    let t = header_audit::text::english;
    let trap = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let site = format!("http://{}/", trap.local_addr().unwrap());
    for (option, plan) in [
        ("--sitemap", "cli.dryRunSitemap"),
        ("--find-pages", "cli.dryRunFindPages"),
    ] {
        let (code, stdout, _) = cli(&[option, &site, "--dry-run"]);
        assert_eq!(code, Some(0));
        assert_eq!(stdout.trim_end(), t(plan).replace("{address}", &site));
    }
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("pages.txt");
    std::fs::write(&file, "https://shop.test/\n").unwrap();
    let file_arg = file.to_str().unwrap();
    let out = directory.path().join("out.txt");
    let out_arg = out.to_str().unwrap();
    for args in [
        vec!["--sitemap", &site, "--pages-from", file_arg],
        vec!["--sitemap", &site, "https://shop.test/"],
        vec!["--sitemap", &site, "--find-pages", &site],
        vec!["--find-pages", &site, "--find-pages", &site],
        vec!["--find-pages", &site, "--url-list", file_arg],
        vec!["--report", file_arg, "--find-pages", &site],
        vec!["--find-pages"],
        vec!["--pages-from", file_arg, "--url-list", file_arg],
        vec!["--pages-from", file_arg, "--project", file_arg],
        vec!["--report", file_arg, "--pages-from", file_arg],
        vec!["--save-url-list", out_arg, "https://shop.test/"],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--json",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--dry-run",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--bearer-stdin",
        ],
        vec![
            "--pages-from",
            file_arg,
            "--save-url-list",
            out_arg,
            "--save-project",
            out_arg,
        ],
        vec!["--sitemap"],
        vec!["--sitemap", "--dry-run"],
        vec!["--sitemap", &site, "--sitemap", &site],
    ] {
        let (code, _, stderr) = cli(&args);
        assert_eq!(
            (code, stderr.trim_end()),
            (Some(2), t("error.arguments")),
            "{args:?}"
        );
    }
    assert!(!out.exists());
}
