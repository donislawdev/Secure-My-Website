use super::{
    BUDGET, Budget, DebugPage, ExposedFiles, FILES, FileAnswer, FileKind, FileResult, Folder, List,
    ListRef, Lists, MAX_FOLDERS, MAX_LISTING_FOLDERS, MAX_READ_BYTES, MISSING_PAGE, MissingPage,
    OwnPaths, PER_OWN_PATH, PageFiles, PagePaths, PageProbe, PageResult, PathAnswer,
    ServerSoftware, Shape, ask_all, first_folder, occurrences, own, recognize, valid_folder,
};

mod listings;
mod source_maps;
use reqwest::{Url, header::HeaderMap};
use std::io::{Read, Write};

fn content_type(value: &str) -> HeaderMap {
    let mut map = HeaderMap::new();
    if !value.is_empty() {
        map.insert("content-type", value.parse().unwrap());
    }
    map
}

#[test]
fn signatures_tell_each_file_from_pages_that_answer_every_address() {
    use FileKind::*;
    let page =
        b"<!doctype html><html><head><title>Shop</title></head><body>Not found</body></html>";
    let sha1 = b"3f786850e387550fdab836ed7e6dc881de23001b\n";
    let sha256 = b"6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b\n";
    let sql_gz = gzip(MYSQL_DUMP);
    let tar_gz = gzip(&tar_block("backup/index.php"));
    // A page sent with Content-Encoding gzip is gzip too.
    let page_gz = gzip(page);
    let cases: &[(FileKind, &[u8], &str, bool)] = &[
        (Env, b"APP_KEY=base64:abc\nDB_PASSWORD=secret\n", "text/plain", true),
        (Env, b"\xef\xbb\xbf# local\r\nexport API_TOKEN = x\r\n\r\nDEBUG=\r\n", "", true),
        // A private key in quotes goes on over several lines.
        (Env, b"KEY=\"-----BEGIN KEY-----\nMIIB\n-----END KEY-----\"\nNEXT=1\n", "", true),
        (Env, b"APP_KEY=x\n", "text/html; charset=utf-8", false),
        (Env, page, "text/plain", false),
        (Env, b"var a=1;\nfunction f(){}\n", "", false),
        (Env, b"1A=x\n", "", false),
        (Env, b"# only a comment\n", "", false),
        (Env, b"", "", false),
        (Env, b"A=\xff\n", "", false),
        (GitHead, b"ref: refs/heads/main\n", "", true),
        (GitHead, sha1, "", true),
        (GitHead, sha256, "", true),
        (GitHead, b"3f786850e387550fdab836ed7e6dc881de23001\n", "", false),
        (GitHead, b"ref: heads/main\n", "", false),
        (GitHead, page, "", false),
        (
            GitConfig,
            b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
            "",
            true,
        ),
        (GitConfig, b"[core]\n\tbare = false\n", "", false),
        (Htpasswd, b"admin:$apr1$abc$def\nops:$2y$05$xyz\n", "", true),
        (Htpasswd, b"old:abJnggxhB/yWI\nsha:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n", "", true),
        (Htpasswd, b"admin:plain-text-password\n", "", false),
        (Htpasswd, b":$apr1$abc$def\n", "", false),
        (Htpasswd, page, "", false),
        (HgRequires, b"dotencode\nfncache\ngeneraldelta\nrevlogv1\nstore\n", "", true),
        (HgRequires, b"revlogv1\n", "", true),
        (HgRequires, b"fncache\n", "", false),
        (HgRequires, b"Store\n", "", false),
        (SvnDb, b"SQLite format 3\0\x10\0\x01\x01", "", true),
        (SvnDb, b"SQLite format 3 ", "", false),
        // Each dump as its tool writes its first lines (mysqldump.cc, the
        // mysqldump of MariaDB, pg_backup_archiver.c, ExportSql.php of phpMyAdmin).
        (SqlDump, MYSQL_DUMP, "application/sql", true),
        (
            SqlDump,
            b"/*M!999999\\- enable the sandbox mode */ \n-- MariaDB dump 10.19-11.4.4-MariaDB, for Linux (x86_64)\n",
            "",
            true,
        ),
        (SqlDump, b"--\n-- PostgreSQL database dump\n--\n\n", "text/plain", true),
        (SqlDump, b"-- phpMyAdmin SQL Dump\n-- version 5.2.2\n", "", true),
        (
            SqlDump,
            b"<?xml version=\"1.0\"?>\n<mysqldump xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n",
            "text/xml",
            true,
        ),
        // mysqldump --compact writes no comment.
        (SqlDump, b"/*!40101 SET NAMES utf8mb4 */;\nCREATE TABLE `users` (\n", "", true),
        (SqlDump, b"  insert into users values (1);\n", "", true),
        (SqlDump, MYSQL_DUMP, "text/html", false),
        (SqlDump, b"SELECT 1;\nCREATE TABLES\n", "", false),
        (SqlDump, b"How to read a CREATE TABLE statement\n", "", false),
        (SqlDump, b"Insert into the form the code we sent you.\n", "text/plain", false),
        (SqlDump, b"See the -- MySQL dump -- header of a backup.\n", "text/plain", false),
        (SqlDump, b"\xef\xbb\xbfCREATE TABLE users (id int);\n", "", true),
        (SqlDump, page, "text/plain", false),
        (SqlDumpGz, &sql_gz, "application/gzip", true),
        (SqlDumpGz, &page_gz, "text/html", false),
        (SqlDumpGz, &tar_gz, "", false),
        (SqlDumpGz, MYSQL_DUMP, "", false),
        (SqliteDatabase, b"SQLite format 3\0\x10\0\x01\x01", "", true),
        (SqliteDatabase, b"SQLite format 2\0", "", false),
        (ZipArchive, b"PK\x03\x04\x14\0\0\0\x08\0", "application/zip", true),
        (ZipArchive, b"PK\x07\x08PK\x03\x04\x14\0", "", true),
        // An archive with no file in it.
        (ZipArchive, b"PK\x05\x06\0\0\0\0\0\0\0\0", "", false),
        (ZipArchive, b"PK\x07\x08\0\0", "", false),
        (TarGzArchive, &tar_gz, "application/gzip", true),
        (TarGzArchive, &sql_gz, "", false),
        (TarGzArchive, &page_gz, "", false),
        (TarGzArchive, b"\x1f\x8b\x08\0not deflate", "", false),
        (ServerStatus, b"<html><head>\n<title>Apache Status</title>\n</head>", "", true),
        (ServerStatus, b"<body><h1>Apache Server Status for shop.test (via 10.0.0.1)</h1>", "", true),
        (ServerStatus, page, "", false),
        (
            Phpinfo,
            b"<title>PHP 8.4.1 - phpinfo()</title></head><body><h1 class=\"p\">PHP Version 8.4.1</h1>",
            "text/html",
            true,
        ),
        (Phpinfo, b"<title>PHP 8.4.1 - phpinfo()</title>", "", false),
        (Env, b"VITE_API_KEY=abc\n", "application/octet-stream", true),
        (Env, b"NEXT_PUBLIC_URL=https://shop.test\nSECRET=x\n", "", true),
        (Env, page, "text/html", false),
        (
            GitCredentials,
            b"https://ops:ghp_token@github.com\nhttps://ci:p%40ss@git.shop.test/repo\n",
            "",
            true,
        ),
        // No password, or not a URL on every line.
        (GitCredentials, b"https://ops@github.com\n", "", false),
        (GitCredentials, b"https://ops:x@github.com\nhello\n", "", false),
        (GitCredentials, b"see https://ops:x@github.com\n", "", false),
        (
            WpConfig,
            b"<?php\n/** The base configuration */\ndefine( 'DB_NAME', 'shop' );\ndefine( 'DB_PASSWORD', 'secret' );\n",
            "application/x-trash",
            true,
        ),
        (WpConfig, b"\xef\xbb\xbf  <?php define('DB_PASSWORD', 'x');", "", true),
        // A guide that quotes the file is a page, and its code does not start it.
        (
            WpConfig,
            b"<p>Set <code>&lt;?php define('DB_PASSWORD', ...)</code></p>",
            "text/html",
            false,
        ),
        (WpConfig, b"Edit DB_PASSWORD in <?php files\n", "text/plain", false),
        (WpConfig, b"<?php\ndefine( 'DB_NAME', 'shop' );\n", "", false),
        (
            Npmrc,
            b"; npm settings\nregistry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_abc\n",
            "",
            true,
        ),
        (Npmrc, b"[scope]\n_auth = dXNlcjpwYXNz\nalways-auth\n", "", true),
        // Settings without a sign-in, or with an empty one, are not counted.
        (Npmrc, b"registry=https://registry.npmjs.org/\nsave-exact=true\n", "", false),
        (Npmrc, b"//registry.npmjs.org/:_authToken=\n", "", false),
        (Npmrc, b"_authToken=x\n", "text/html", false),
        (Npmrc, b"_authToken=x\nnot an npm line\n", "", false),
        (
            SftpConfig,
            b"{\n    // sftp, ftp or ftps\n    \"type\": \"sftp\",\n    \"host\": \"shop.test\",\n    \"user\": \"deploy\",\n    \"password\": \"x\",\n    \"remote_path\": \"/var/www/\",\n}",
            "application/json",
            true,
        ),
        (SftpConfig, b"{\"host\": \"shop.test\", \"username\": \"x\", \"remote_path\": \"/\"}", "", false),
        (
            VscodeSftp,
            b"{\n  \"name\": \"Shop\",\n  \"host\": \"shop.test\",\n  \"protocol\": \"sftp\",\n  \"username\": \"deploy\",\n  \"remotePath\": \"/var/www\" // the site\n}",
            "",
            true,
        ),
        (VscodeSftp, b"{\"host\": \"shop.test\"}", "", false),
        (
            ServerInfoPage,
            b"<head>\n  <title>Server Information</title>\n</head>\n<body><h1 style=\"text-align: center\">Apache Server Information</h1>",
            "text/html",
            true,
        ),
        (ServerInfoPage, b"<title>Server Information</title>", "text/html", false),
        (
            ActuatorEnv,
            b"{\n  \"activeProfiles\" : [ ],\n  \"propertySources\" : [ {\n    \"name\" : \"server.ports\"",
            "application/vnd.spring-boot.actuator.v3+json",
            true,
        ),
        (ActuatorEnv, b"{\"propertySources\": []}", "", false),
        (
            Actuator,
            b"{\"_links\":{\"self\":{\"href\":\"https://shop.test/actuator\",\"templated\":false},\"heapdump\":{\"href\":\"https://shop.test/actuator/heapdump\",\"templated\":false}}}",
            "application/json",
            true,
        ),
        // Spring Boot links only health unless told otherwise.
        (
            Actuator,
            b"{\"_links\":{\"self\":{\"href\":\"https://shop.test/actuator\"},\"health\":{\"href\":\"https://shop.test/actuator/health\"}}}",
            "application/json",
            false,
        ),
        (
            Elmah,
            b"<title>Error log for /LM/W3SVC/1/ROOT on WEB01 (Page #1)</title></head><body><h1 id=\"PageTitle\">Error Log for <span id=\"ApplicationName\">",
            "text/html",
            true,
        ),
        (Elmah, b"<h1>Error Log for the shop</h1>", "text/html", false),
        (
            JoomlaConfig,
            b"<?php\nclass JConfig {\n\tpublic $offline = false;\n\tpublic $password = 'secret';\n",
            "",
            true,
        ),
        (JoomlaConfig, b"<?php\nclass JConfig {\n\tpublic $offline = false;\n", "", false),
        (
            DrupalSettings,
            b"<?php\n/**\n * $databases['default']['default'] = [\n */\n$databases['default']['default'] = array (\n  'password' => 'x',\n",
            "text/plain",
            true,
        ),
        // default.settings.php shows the line only in a comment.
        (
            DrupalSettings,
            b"<?php\n/**\n * $databases['default']['default'] = [\n *   'password' => 'x',\n */\n$databases = [];\n",
            "",
            false,
        ),
        (
            MediaWikiSettings,
            b"<?php\n# Protect against web entry\n$wgDBserver = \"localhost\";\n$wgDBpassword = \"secret\";\n",
            "",
            true,
        ),
        (MediaWikiSettings, b"Set $wgDBpassword in LocalSettings.php\n", "", false),
        (
            MagentoLocalXml,
            b"<config>\n  <global>\n    <crypt>\n      <key><![CDATA[8f0a]]></key>\n    </crypt>\n    <resources><default_setup><connection><password><![CDATA[x]]></password>",
            "application/xml",
            true,
        ),
        // The template that ships with Magento has placeholders, not a password.
        (
            MagentoLocalXml,
            b"<config><global><crypt><key>{{key}}</key></crypt><default_setup><password>{{db_pass}}</password>",
            "application/xml",
            false,
        ),
        (
            SymfonyParameters,
            b"# This file is auto-generated during the composer install\nparameters:\n    database_host: 127.0.0.1\n    database_password: x\n    secret: 3f7c\n",
            "",
            true,
        ),
        (SymfonyParameters, b"framework:\n    secret: x\n", "", false),
        (
            RailsDatabase,
            b"default: &default\n  adapter: postgresql\n  encoding: unicode\n\nproduction:\n  <<: *default\n  password: x\n",
            "",
            true,
        ),
        (RailsDatabase, b"production:\n  host: shop.test\n", "", false),
        (
            AwsCredentials,
            b"[default]\naws_access_key_id=AKIAEXAMPLE\naws_secret_access_key = wJalrEXAMPLE\n",
            "",
            true,
        ),
        (AwsCredentials, b"[default]\naws_access_key_id=AKIAEXAMPLE\n", "", false),
        (AwsCredentials, b"aws_access_key_id=\naws_secret_access_key=\n", "", false),
        (
            DockerConfig,
            b"{\n\t\"auths\": {\n\t\t\"https://index.docker.io/v1/\": {\n\t\t\t\"auth\": \"dXNlcjpwYXNz\"\n\t\t}\n\t}\n}",
            "application/json",
            true,
        ),
        // A credential store keeps the passwords elsewhere.
        (DockerConfig, b"{\"auths\": {}, \"credsStore\": \"desktop\"}", "", false),
        (
            PrivateKey,
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n",
            "",
            true,
        ),
        (PrivateKey, b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n", "", true),
        (PrivateKey, b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBg\n", "", false),
        (
            TerraformState,
            b"{\n  \"version\": 4,\n  \"terraform_version\": \"1.14.0\",\n  \"serial\": 3,\n  \"lineage\": \"b1c2\",\n",
            "",
            true,
        ),
        (TerraformState, b"{\"terraform_version\": \"1.14.0\"}", "", false),
        (
            PhpErrorLog,
            b"[15-Dec-2026 09:00:00 UTC] PHP Warning:  Undefined variable $x in /var/www/index.php on line 3\n",
            "text/plain",
            true,
        ),
        (
            PhpErrorLog,
            b"\n[15-Dec-2026 09:00:00 Europe/Warsaw] PHP Fatal error:  Uncaught Error\n",
            "",
            true,
        ),
        (PhpErrorLog, b"[15-Dec-2026 09:00:00] PHP Warning: x\n", "", false),
        (PhpErrorLog, b"[15-Dec-2026 09:00:00 UTC] Started\n", "", false),
        (PhpErrorLog, b"[2026-12-15 09:00:00] production.ERROR: x\n", "", false),
        (
            LaravelLog,
            b"[2026-12-15 09:00:00] production.ERROR: SQLSTATE[HY000] [2002] Connection refused {\"exception\":\"[object]\n",
            "text/plain",
            true,
        ),
        (
            LaravelLog,
            b"[2026-12-15T09:00:00.123456+00:00] local.INFO: started\n",
            "",
            true,
        ),
        (LaravelLog, b"[2026-12-15 09:00:00] production.SEVERE: x\n", "", false),
        (LaravelLog, b"[2026-12-15 09:00:00] .ERROR: x\n", "", false),
        (LaravelLog, b"[15-Dec-2026 09:00:00 UTC] PHP Warning:  x\n", "", false),
        (
            SymfonyProfiler,
            b"<title>PHP 8.4.1 - phpinfo()</title></head><body><h1 class=\"p\">PHP Version 8.4.1</h1>",
            "text/html",
            true,
        ),
        (
            AspNetTrace,
            b"<table><tr><td><h1>Application Trace</h1></td><td>[ <a href=\"Trace.axd?clear=1\" class=\"link\">clear current trace</a> ]",
            "text/html",
            true,
        ),
        (AspNetTrace, b"<h1>Application Trace</h1>", "text/html", false),
        (
            DockerCompose,
            b"services:\n  web:\n    image: nginx:1.29\n  db:\n    environment:\n      POSTGRES_PASSWORD: x\n",
            "",
            true,
        ),
        (DockerCompose, b"services:\n  - shop\n", "", false),
        (
            WebXml,
            b"<?xml version=\"1.0\"?>\n<web-app xmlns=\"https://jakarta.ee/xml/ns/jakartaee\" version=\"6.0\">\n",
            "application/xml",
            true,
        ),
        (WebXml, b"<web-app>", "text/html", false),
        (
            IgnitionHealthCheck,
            b"{\"can_execute_commands\":true}",
            "application/json",
            true,
        ),
        (
            IgnitionHealthCheck,
            b"{\"can_execute_commands\":false}",
            "application/json",
            true,
        ),
        (IgnitionHealthCheck, b"{\"status\":\"ok\"}", "application/json", false),
        (
            WerkzeugConsole,
            b"<!doctype html>\n<html lang=en>\n  <head>\n    <title>Console // Werkzeug Debugger</title>\n",
            "text/html; charset=utf-8",
            true,
        ),
        (
            WerkzeugConsole,
            b"<title>TypeError // Werkzeug Debugger</title>",
            "text/html",
            false,
        ),
        (WerkzeugConsole, b"<title>Admin console</title>", "text/html", false),
        // As springdoc, Swashbuckle, ASP.NET Core 11, FastAPI and Springfox write
        // them, then cut by the read inside "info".
        (
            ApiDocs,
            br#"{"openapi":"3.0.1","info":{"title":"OpenAPI definition","version":"v0"},"servers":[{"url":"http://localhost:8080"}],"paths":{}}"#,
            "application/json",
            true,
        ),
        (
            ApiDocs,
            b"{\n  \"openapi\": \"3.0.4\",\n  \"info\": {\n    \"title\": \"Shop.Api\",\n    \"version\": \"1.0\"\n  },\n  \"paths\": {",
            "application/json; charset=utf-8",
            true,
        ),
        (
            ApiDocs,
            b"\xef\xbb\xbf{\n  \"openapi\": \"3.2.0\",\n  \"info\": {\n    \"title\": \"Shop | v1\",\n",
            "application/json",
            true,
        ),
        (
            ApiDocs,
            br#"{"openapi":"3.1.0","info":{"title":"FastAPI","version":"0.1.0"},"paths":{}}"#,
            "application/json",
            true,
        ),
        (
            ApiDocs,
            br#"{"swagger":"2.0","info":{"description":"Api Documentation","version":"1.0"},"host":"shop.test","basePath":"/","paths":{}}"#,
            "application/json",
            true,
        ),
        (
            ApiDocs,
            br#"{"openapi":"3.1.0","info":{"title":"Shop","description":"Every operation"#,
            "",
            true,
        ),
        // Canary: the same document without "info" is no description, and
        // neither is a version the specifications do not name.
        (ApiDocs, br#"{"openapi":"3.1.0","paths":{}}"#, "", false),
        (ApiDocs, br#"{"openapi":3.1,"info":{}}"#, "", false),
        (ApiDocs, br#"{"openapi":"3","info":{}}"#, "", false),
        (ApiDocs, br#"{"openapi":"2.0","info":{}}"#, "", false),
        (ApiDocs, br#"{"openapi":"3.1.0.1","info":{}}"#, "", false),
        (ApiDocs, br#"{"openapi":"3.x","info":{}}"#, "", false),
        (ApiDocs, br#"{"swagger":"3.0","info":{}}"#, "", false),
        // Only the top level of a JSON object counts, never YAML.
        (ApiDocs, br#"{"info":{},"data":{"openapi":"3.1.0"}}"#, "", false),
        (ApiDocs, br#"[{"openapi":"3.1.0","info":{}}]"#, "", false),
        (ApiDocs, b"openapi: 3.1.0\ninfo:\n  title: Shop\n", "", false),
        (DsStore, b"\0\0\0\x01Bud1\0\0\x10\0", "", true),
        (DsStore, b"\0\0\0\x02Bud1", "", false),
        (DsStore, b"Bud1", "", false),
    ];
    for (kind, bytes, media, expected) in cases {
        let headers = content_type(media);
        assert_eq!(
            kind.matches(bytes, true, &headers),
            *expected,
            "{kind:?} {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    // No signature takes a page that a site shows for every address, and every
    // kind on the list has a case above that it takes.
    for file in FILES {
        assert!(
            !file.kind.matches(page, true, &content_type("text/html")),
            "{file:?}"
        );
        assert!(
            cases
                .iter()
                .any(|(kind, _, _, expected)| *kind == file.kind && *expected),
            "{file:?}"
        );
    }
}

/// The first lines mysqldump writes, as client/mysqldump.cc prints them.
const MYSQL_DUMP: &[u8] = b"-- MySQL dump 10.13  Distrib 8.4.3, for Linux (x86_64)\n--\n-- Host: localhost    Database: shop\n";

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// The first block of a tar archive: the name, then "ustar" at byte 257, as
/// POSIX pax lays out the header.
fn tar_block(name: &str) -> Vec<u8> {
    let mut block = vec![0; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[257..265].copy_from_slice(b"ustar\x0000");
    block
}

#[test]
fn a_compressed_copy_is_judged_by_what_it_holds_even_when_the_read_cuts_it() {
    // Text that compresses poorly, so the first bytes of the gzip body hold only
    // the start of it.
    let mut dump = MYSQL_DUMP.to_vec();
    for row in 0..4000_u32 {
        dump.extend(
            format!(
                "INSERT INTO t VALUES ({}, '{:x}');\n",
                row,
                row.wrapping_mul(2_654_435_761)
            )
            .bytes(),
        );
    }
    let body = gzip(&dump);
    assert!(body.len() > MAX_READ_BYTES, "{}", body.len());
    let cut = &body[..MAX_READ_BYTES];
    let none = HeaderMap::new();
    assert!(FileKind::SqlDumpGz.matches(cut, false, &none));
    // Only the gzip header and nothing it holds.
    assert!(!FileKind::SqlDumpGz.matches(&body[..12], false, &none));
    // Canary: the same check on what is not gzip takes nothing.
    assert!(!FileKind::SqlDumpGz.matches(&dump[..MAX_READ_BYTES], false, &none));
    let tar = gzip(&[tar_block("site/"), dump].concat());
    assert!(tar.len() > MAX_READ_BYTES, "{}", tar.len());
    assert!(FileKind::TarGzArchive.matches(&tar[..MAX_READ_BYTES], false, &none));
}

/// The error pages as each framework and server writes them, from their source.
#[test]
fn the_missing_page_names_debug_pages_and_server_versions() {
    use DebugPage::*;
    use ServerSoftware::*;
    let debug = |page| PageResult::Debug { page };
    let version = |server| PageResult::ServerVersion { server };
    let other = PageResult::Other {};
    let cases: &[(&[u8], PageResult)] = &[
        (
            b"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta http-equiv=\"content-type\" content=\"text/html; charset=utf-8\">\n  <title>Page not found at /secure-my-website-no-such-page</title>\n  <meta name=\"color-scheme\" content=\"light dark\" />\n  <meta name=\"robots\" content=\"NONE,NOARCHIVE\">\n</head>\n<body>\n  <header id=\"summary\">\n    <h1>Page not found <small>(404)</small></h1>\n    <table class=\"meta\">\n      <tr>\n        <th scope=\"row\">Request Method:</th>\n",
            debug(Django),
        ),
        // Django 3.2 had no scope on the heading cells.
        (
            b"<title>Page not found at /x</title>\n  <meta name=\"robots\" content=\"NONE,NOARCHIVE\">\n<th>Request Method:</th>",
            debug(Django),
        ),
        // The page Django shows with DEBUG = False.
        (
            b"<!doctype html>\n<html lang=\"en\">\n<head>\n  <title>Not Found</title>\n</head>\n<body>\n  <h1>Not Found</h1><p>The requested resource was not found on this server.</p>\n</body>\n</html>\n",
            other.clone(),
        ),
        (
            b"<!-- No route found for &quot;GET https://shop.test/secure-my-website-no-such-page&quot; (404 Not Found) -->\n<!DOCTYPE html>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"UTF-8\" />\n        <meta name=\"robots\" content=\"noindex,nofollow\" />\n        <title>No route found for &quot;GET https://shop.test/secure-my-website-no-such-page&quot; (404 Not Found)</title>\n",
            debug(Symfony),
        ),
        (
            b"<!-- Not Found (404 Not Found) -->\r\n<!DOCTYPE html>\r\n<title>Not Found (404 Not Found)</title>",
            debug(Symfony),
        ),
        // The page Symfony shows outside debug mode.
        (
            b"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n    <meta charset=\"UTF-8\" />\n    <title>An Error Occurred: Not Found</title>\n</head>\n<body>\n<div class=\"container\">\n    <h1>Oops! An Error Occurred</h1>\n",
            other.clone(),
        ),
        // A comment and a title of other pages.
        (
            b"<!-- Generated by a static site -->\n<!DOCTYPE html>\n<title>Generated by a static site</title>",
            other.clone(),
        ),
        (
            b"<!-- Not Found (404 Not Found) -->\n<!DOCTYPE html>\n<title>Shop</title>",
            other.clone(),
        ),
        (
            b"<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\" />\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <meta name=\"turbo-visit-control\" content=\"reload\">\n  <title>Action Controller: Exception caught</title>\n",
            debug(Rails),
        ),
        // public/404.html of a new Rails application.
        (
            b"<!doctype html>\n<html lang=\"en\">\n  <head>\n    <title>The page you were looking for doesn't exist (404 Not found)</title>\n",
            other.clone(),
        ),
        (
            b"<!doctype html>\n<html lang=\"en\">\n  <head>\n    <script type=\"module\" src=\"/@vite/client\"></script>\n\n    <meta charset=\"UTF-8\" />\n",
            debug(Vite),
        ),
        (
            b"<head><script type=\"module\" src=\"/app/@vite/client\"></script>",
            debug(Vite),
        ),
        // A site built with Vite.
        (
            b"<head>\n    <script type=\"module\" crossorigin src=\"/assets/index-BdQq_4o_.js\"></script>\n",
            other.clone(),
        ),
        (
            b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.27.3</center>\r\n</body>\r\n</html>\r\n",
            version(Nginx),
        ),
        // server_tokens off.
        (
            b"<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>",
            other.clone(),
        ),
        // The name and its slash without a number is no version.
        (b"<hr><center>nginx/</center>\r\n</body>", other.clone()),
        (
            b"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>Apache/2.4.62 (Debian) Server at shop.test Port 443</address>\n</body></html>\n",
            version(Apache),
        ),
        // ServerTokens Prod.
        (
            b"<hr>\n<address>Apache Server at shop.test Port 443</address>\n</body></html>\n",
            other.clone(),
        ),
        (
            b"<!doctype html><html lang=\"en\"><head><title>HTTP Status 404 - Not Found</title></head><body><h1>HTTP Status 404 - Not Found</h1><hr class=\"line\" /><p><b>Type</b> Status Report</p><hr class=\"line\" /><h3>Apache Tomcat/10.1.34</h3></body></html>",
            version(Tomcat),
        ),
        (
            b"<hr class=\"line\" /><h3>Apache Tomcat</h3></body></html>",
            other.clone(),
        ),
        (
            b"<span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>\r\n\r\n            <h2> <i>The resource cannot be found.</i> </h2></span>\r\n            <hr width=100% size=1 color=silver>\r\n\r\n            <b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4797.0\r\n\r\n",
            version(AspNet),
        ),
        (
            b"<span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>",
            other.clone(),
        ),
        // A server in front can sign the debug page: the debug page counts.
        (
            b"<title>Action Controller: Exception caught</title>\n<hr><center>nginx/1.27.3</center>",
            debug(Rails),
        ),
        (b"", other.clone()),
        (b"\xff\xfe<\x00h\x00", other.clone()),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            recognize(bytes),
            *expected,
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    for page in DebugPage::ALL {
        assert!(
            cases.iter().any(|(_, result)| *result == debug(page)),
            "{page:?}"
        );
    }
    for server in ServerSoftware::ALL {
        assert!(
            cases.iter().any(|(_, result)| *result == version(server)),
            "{server:?}"
        );
    }
}

#[test]
fn a_line_or_a_character_cut_by_the_read_limit_is_not_judged() {
    let mut env = "A=1\n".repeat(MAX_READ_BYTES / 4 - 1).into_bytes();
    env.extend_from_slice(b"BROKEN LINE");
    assert!(FileKind::Env.matches(&env, false, &HeaderMap::new()));
    assert!(!FileKind::Env.matches(&env, true, &HeaderMap::new()));
    // A two-byte character cut after its first byte.
    let mut cut = "A=1\n".repeat(10).into_bytes();
    cut.extend_from_slice(b"B=\xc3");
    assert!(FileKind::Env.matches(&cut, false, &HeaderMap::new()));
    assert!(!FileKind::Env.matches(&cut, true, &HeaderMap::new()));
}

/// Answers each connection with what `answer` returns for its path, and sends
/// the path on.
fn server(answer: fn(&str) -> Vec<u8>) -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
            assert!(!request.to_ascii_lowercase().contains("\r\nauthorization:"));
            assert!(!request.to_ascii_lowercase().contains("\r\ncookie:"));
            let _ = sent.send(path.clone());
            // The client stops reading a large body, so this may fail.
            let _ = stream.write_all(&answer(&path));
        }
    });
    (format!("http://127.0.0.1:{port}"), received)
}

fn client() -> reqwest::blocking::Client {
    crate::client_builder(crate::tls::config().unwrap())
        .build()
        .unwrap()
}

fn response(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// The answers of an origin without a folder, as an audit keeps them.
fn at_origin(origin: &str, list: List) -> ExposedFiles {
    ExposedFiles {
        origin: origin.to_owned(),
        missing_page: list.missing_page,
        answers: list.answers,
        own_paths: None,
        folder: None,
        listings: PagePaths::PageNotRead {},
        source_maps: PagePaths::PageNotRead {},
    }
}

/// Asks no path taken from a page: the page of these tests was not read.
fn no_page_paths(_: PageProbe, _: &str, _: &[String], _: &mut dyn FnMut()) -> Vec<PathAnswer> {
    unreachable!("no path of a page that was not read is asked")
}

/// The missing page, then the first `count` files.
fn paths(count: usize) -> Vec<String> {
    std::iter::once(MISSING_PAGE)
        .chain(FILES[..count].iter().map(|file| file.path))
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_file_is_asked_once_in_order_and_only_its_contents_count() {
    let (origin, asked) = server(|path| match path {
        "/.git/HEAD" => response("200 OK", "", b"ref: refs/heads/main\n"),
        // A redirect is not followed.
        "/.env" => response("302 Found", "Location: /.env.bak\r\n", b""),
        "/phpinfo.php" => response(
            "200 OK",
            "Content-Type: text/html\r\n",
            b"<html>shop</html>",
        ),
        _ => response("404 Not Found", "", b"missing"),
    });
    let mut sent = 0;
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || sent += 1));
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), paths(FILES.len()));
    // Each request is told once it has its answer: the missing page and each file.
    assert_eq!(sent, 1 + FILES.len());
    assert_eq!(files.origin, origin);
    assert_eq!(
        files.missing_page,
        MissingPage {
            status: Some(404),
            result: PageResult::Other {},
        }
    );
    let expected: Vec<_> = FILES
        .iter()
        .map(|file| match file.path {
            "/.git/HEAD" => (file.path, Some(200), FileResult::Found {}),
            "/.env" => (file.path, Some(302), FileResult::NotFound {}),
            "/phpinfo.php" => (file.path, Some(200), FileResult::NotFound {}),
            _ => (file.path, Some(404), FileResult::NotFound {}),
        })
        .collect();
    let got: Vec<_> = files
        .answers
        .iter()
        .map(|a| (a.path.as_str(), a.status, a.result.clone()))
        .collect();
    assert_eq!(got, expected);
    assert!(files.valid());
}

#[test]
fn a_large_file_is_read_only_up_to_the_limit() {
    let (origin, _) = server(|path| match path {
        "/.env" => response("200 OK", "", "SECRET=1\n".repeat(200_000).as_bytes()),
        _ => response("404 Not Found", "", b""),
    });
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || {}));
    assert_eq!(files.answers[0].result, FileResult::Found {});
    assert_eq!(files.answers.len(), FILES.len());
}

#[test]
fn a_rate_limit_or_a_failed_request_ends_the_list() {
    let (origin, asked) = server(|path| match path {
        "/.git/config" => response("429 Too Many Requests", "Retry-After: 60\r\n", b""),
        _ => response("404 Not Found", "", b""),
    });
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || {}));
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), paths(3));
    assert_eq!(files.answers.len(), 3);
    assert_eq!(files.answers[2].result, FileResult::RateLimited {});
    assert_eq!(files.answers[2].status, Some(429));
    assert!(files.valid());

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || {}));
    assert_eq!(
        files.missing_page,
        MissingPage {
            status: None,
            result: PageResult::Failed {
                key: "error.connection".into()
            },
        }
    );
    assert!(files.answers.is_empty());
    assert!(files.valid());
}

#[test]
fn the_error_page_is_read_whatever_its_status_and_can_end_the_list() {
    let (origin, _) = server(|path| match path {
        MISSING_PAGE => response(
            "404 Not Found",
            "Content-Type: text/html\r\n",
            b"<title>Action Controller: Exception caught</title>",
        ),
        _ => response("404 Not Found", "", b""),
    });
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || {}));
    assert_eq!(
        files.missing_page.result,
        PageResult::Debug {
            page: DebugPage::Rails
        }
    );
    assert_eq!(files.answers.len(), FILES.len());

    let (origin, asked) = server(|_| response("429 Too Many Requests", "", b""));
    let files = at_origin(&origin, ask_all(&client(), &origin, &[], &mut || {}));
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), paths(0));
    assert_eq!(files.missing_page.status, Some(429));
    assert_eq!(files.missing_page.result, PageResult::RateLimited {});
    assert!(files.answers.is_empty());
    assert!(files.valid());
}

#[test]
fn a_folder_is_asked_with_the_same_paths_under_it() {
    let (origin, asked) = server(|path| match path {
        "/app/.git/HEAD" => response("200 OK", "", b"ref: refs/heads/main\n"),
        _ => response("404 Not Found", "", b""),
    });
    let list = ask_all(&client(), &format!("{origin}/app"), &[], &mut || {});
    let expected: Vec<_> = paths(FILES.len())
        .into_iter()
        .map(|path| format!("/app{path}"))
        .collect();
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), expected);
    // The answers keep the paths of the list, and the rows put the folder first.
    assert_eq!(list.answers[1].path, "/.git/HEAD");
    assert_eq!(list.answers[1].result, FileResult::Found {});
}

/// A list where nothing was found, and one a 429 ended at the missing page.
fn clean() -> List {
    List {
        missing_page: MissingPage {
            status: Some(404),
            result: PageResult::Other {},
        },
        answers: FILES
            .iter()
            .map(|file| FileAnswer {
                path: file.path.to_owned(),
                status: Some(404),
                result: FileResult::NotFound {},
            })
            .collect(),
    }
}

fn slowed() -> List {
    List {
        missing_page: MissingPage {
            status: Some(429),
            result: PageResult::RateLimited {},
        },
        answers: Vec::new(),
    }
}

#[test]
fn the_folder_is_the_first_folder_of_the_address() {
    for (address, folder) in [
        ("https://shop.test/", None),
        ("https://shop.test/app", None),
        ("https://shop.test/index.php?next=/app/", None),
        ("https://shop.test//app/", None),
        ("https://shop.test/app/", Some("/app/")),
        ("https://shop.test/app/page?id=1#top", Some("/app/")),
        // An application is published under its first folder, not under a route.
        ("https://shop.test/blog/2024/01/post", Some("/blog/")),
        ("https://shop.test/a/../b/c", Some("/b/")),
        (
            "https://shop.test/sklep w%C3%B3z/x",
            Some("/sklep%20w%C3%B3z/"),
        ),
    ] {
        let url = Url::parse(address).unwrap();
        assert_eq!(first_folder(&url).as_deref(), folder, "{address}");
        assert!(folder.is_none_or(valid_folder), "{address}");
    }
    for path in [
        "",
        "/",
        "//",
        "/app",
        "app/",
        "/a/b/",
        "/./",
        "/../",
        "/a b/",
        "/a?/",
        "/a#/",
        "/app/?x=1",
    ] {
        assert!(!valid_folder(path), "{path:?}");
    }
}

#[test]
fn each_origin_and_folder_is_asked_once_and_folders_have_a_limit() {
    let mut asked = Vec::new();
    let mut lists = Lists::new(
        |base: &str, own: &[String], _: &mut dyn FnMut()| {
            assert!(own.is_empty());
            asked.push(base.to_owned());
            if base == "https://slow.test" || base == "https://late.test/b" {
                slowed()
            } else {
                clean()
            }
        },
        no_page_paths,
        OwnPaths::default(),
    );
    let mut folder_of = |address: &str| {
        let files = lists.for_address(
            &Url::parse(address).unwrap(),
            &PageFiles::NotRead,
            &mut |_| {},
        );
        assert!(files.valid(), "{address}");
        files.folder
    };
    let asked_in = |path: &str, list: List| {
        Some(Folder::Asked {
            path: path.into(),
            missing_page: list.missing_page,
            answers: list.answers,
        })
    };
    let stopped = |path: &str| Some(Folder::Stopped { path: path.into() });
    assert_eq!(folder_of("https://shop.test/"), None);
    assert_eq!(
        folder_of("https://shop.test/app/page"),
        asked_in("/app/", clean())
    );
    assert_eq!(
        folder_of("https://shop.test/app/other"),
        asked_in("/app/", clean())
    );
    assert_eq!(folder_of("https://shop.test/b/x"), asked_in("/b/", clean()));
    assert_eq!(folder_of("https://shop.test/c/"), asked_in("/c/", clean()));
    assert_eq!(
        folder_of("https://shop.test/d/x"),
        Some(Folder::OverLimit { path: "/d/".into() })
    );
    // Answers already asked stay, and another origin has a limit of its own.
    assert_eq!(
        folder_of("https://shop.test/app/"),
        asked_in("/app/", clean())
    );
    assert_eq!(folder_of("https://blog.test/d/x"), asked_in("/d/", clean()));
    // A site that asked to slow down, at the origin or in a folder, gets no more
    // requests, and a folder asked before keeps its answers.
    assert_eq!(folder_of("https://slow.test/app/"), stopped("/app/"));
    assert_eq!(folder_of("https://late.test/a/x"), asked_in("/a/", clean()));
    assert_eq!(
        folder_of("https://late.test/b/x"),
        asked_in("/b/", slowed())
    );
    assert_eq!(folder_of("https://late.test/c/x"), stopped("/c/"));
    assert_eq!(folder_of("https://late.test/a/y"), asked_in("/a/", clean()));
    assert_eq!(
        asked,
        [
            "https://shop.test",
            "https://shop.test/app",
            "https://shop.test/b",
            "https://shop.test/c",
            "https://blog.test",
            "https://blog.test/d",
            "https://slow.test",
            "https://late.test",
            "https://late.test/a",
            "https://late.test/b",
        ]
    );
    assert_eq!(MAX_FOLDERS, 3);
}

#[test]
fn rows_show_files_found_one_by_one_and_the_rest_by_answer() {
    let answer = |path: &str, status, result| FileAnswer {
        path: path.into(),
        status,
        result,
    };
    let mut files = ExposedFiles {
        origin: "https://shop.test".into(),
        missing_page: MissingPage {
            status: Some(404),
            result: PageResult::Debug {
                page: DebugPage::Django,
            },
        },
        answers: vec![
            answer("/.env", Some(404), FileResult::NotFound {}),
            answer("/.git/HEAD", Some(200), FileResult::Found {}),
            // A page shown for every address answered, but is not the file.
            answer("/.git/config", Some(200), FileResult::NotFound {}),
            answer("/wp-config.php.bak", Some(403), FileResult::NotFound {}),
            answer("/wp-config.php~", Some(404), FileResult::NotFound {}),
            answer("/.env.local", Some(429), FileResult::RateLimited {}),
        ],
        own_paths: None,
        folder: None,
        listings: PagePaths::PageNotRead {},
        source_maps: PagePaths::PageNotRead {},
    };
    assert!(files.valid());
    let language = crate::text::Language::En;
    let fill = |key: &str, status: &str| {
        crate::text::fill(
            language.text(key),
            &[("status", status.to_owned())].into_iter().collect(),
        )
    };
    let rows = files.display_rows(language);
    let labels: Vec<_> = rows.iter().map(|(label, _)| label.clone()).collect();
    assert_eq!(
        labels,
        [
            language.text("exposedFiles.origin").to_owned(),
            language.text("exposedFiles.missingPage").to_owned(),
            "/.git/HEAD".to_owned(),
            fill("exposedFiles.notFound", "404"),
            fill("exposedFiles.answered", "200"),
            fill("exposedFiles.notFound", "403"),
            "/.env.local".to_owned(),
            language.text("exposedFiles.rest").to_owned(),
            language.text("exposedFiles.listings").to_owned(),
            language.text("exposedFiles.sourceMaps").to_owned(),
        ]
    );
    assert!(rows[1].1.starts_with(MISSING_PAGE), "{}", rows[1].1);
    assert!(
        rows[1]
            .1
            .contains(language.text("exposedFiles.debugDjango")),
        "{}",
        rows[1].1
    );
    assert!(
        rows[2]
            .1
            .contains(language.text("exposedFiles.foundGitHead")),
        "{}",
        rows[2].1
    );
    assert_eq!(rows[3].1, "/.env, /wp-config.php~");
    assert_eq!(rows[4].1, "/.git/config");
    assert_eq!(rows[5].1, "/wp-config.php.bak");
    assert_eq!(rows[6].1, fill("exposedFiles.rateLimited", "429"));
    assert!(
        rows[7].1.starts_with("/.env.production, /.env.prod"),
        "{}",
        rows[7].1
    );
    assert!(rows[7].1.contains("/.DS_Store, because"), "{}", rows[7].1);
    assert!(
        rows.iter().all(|(_, value)| !value.contains('{')),
        "{rows:?}"
    );

    // A page for every address, any other answer, and a version.
    let page_text = |key: &str, status: u16| {
        crate::text::fill(
            language.text(key),
            &[
                ("path", MISSING_PAGE.to_owned()),
                ("status", status.to_string()),
                (
                    "server",
                    language.text("exposedFiles.serverNginx").to_owned(),
                ),
            ]
            .into_iter()
            .collect(),
        )
    };
    for (status, result, key) in [
        (
            200,
            PageResult::Other {},
            "exposedFiles.missingPageAnswered",
        ),
        (302, PageResult::Other {}, "exposedFiles.missingPageOther"),
        (
            404,
            PageResult::ServerVersion {
                server: ServerSoftware::Nginx,
            },
            "exposedFiles.missingPageVersion",
        ),
    ] {
        files.missing_page = MissingPage {
            status: Some(status),
            result,
        };
        let value = &files.display_rows(language)[1].1;
        assert_eq!(*value, page_text(key, status));
        assert!(
            value.starts_with(MISSING_PAGE) && !value.contains('{'),
            "{value}"
        );
    }
    files.missing_page = MissingPage {
        status: Some(429),
        result: PageResult::RateLimited {},
    };
    files.answers.clear();
    assert!(files.valid());
    let rows = files.display_rows(language);
    assert_eq!(rows.len(), 5, "{rows:?}");
    assert_eq!(rows[1].1, fill("exposedFiles.rateLimited", "429"));
    assert!(rows[2].1.starts_with("/.env, /.git/HEAD"), "{}", rows[2].1);
    assert!(rows[2].1.contains("429"), "{}", rows[2].1);
}

#[test]
fn the_rows_of_the_folder_follow_the_rows_of_the_origin() {
    let language = crate::text::Language::En;
    let text = |key: &str| language.text(key).to_owned();
    let mut list = clean();
    list.answers[1].status = Some(200);
    list.answers[1].result = FileResult::Found {};
    list.answers.truncate(3);
    list.answers[2].status = Some(429);
    list.answers[2].result = FileResult::RateLimited {};
    let mut files = at_origin("https://shop.test", clean());
    files.folder = Some(Folder::Asked {
        path: "/app/".into(),
        missing_page: list.missing_page,
        answers: list.answers,
    });
    assert!(files.valid());
    let rows = files.display_rows(language);
    let labels: Vec<_> = rows.iter().map(|(label, _)| label.as_str()).collect();
    let not_found = text("exposedFiles.notFound").replace("{status}", "404");
    assert_eq!(
        labels,
        [
            text("exposedFiles.origin").as_str(),
            &text("exposedFiles.missingPage"),
            &not_found,
            &text("exposedFiles.folder"),
            &text("exposedFiles.missingPage"),
            "/app/.git/HEAD",
            &not_found,
            "/app/.git/config",
            &text("exposedFiles.rest"),
            &text("exposedFiles.listings"),
            &text("exposedFiles.sourceMaps"),
        ]
    );
    assert!(rows[3].1.starts_with("/app/"), "{}", rows[3].1);
    assert!(
        rows[4]
            .1
            .starts_with("/app/secure-my-website-no-such-page "),
        "{}",
        rows[4].1
    );
    assert_eq!(rows[6].1, "/app/.env");
    assert!(
        rows[8].1.starts_with("/app/wp-config.php.bak, "),
        "{}",
        rows[8].1
    );
    assert!(!rows[8].1.contains(", /.env"), "{}", rows[8].1);

    // A folder not asked says why, and has no rows of its own.
    files.folder = Some(Folder::OverLimit {
        path: "/app/".into(),
    });
    assert!(files.valid());
    let rows = files.display_rows(language);
    assert_eq!(rows.len(), 6, "{rows:?}");
    assert!(
        rows[3].1.contains(&MAX_FOLDERS.to_string()),
        "{}",
        rows[3].1
    );
    assert!(
        rows.iter().all(|(_, value)| !value.contains('{')),
        "{rows:?}"
    );
}

/// The paths are public names, asked once each, and each kind has its text.
#[test]
fn every_file_on_the_list_is_a_plain_path_with_a_text() {
    let mut seen = std::collections::HashSet::from([MISSING_PAGE]);
    let keys = DebugPage::ALL
        .map(DebugPage::key)
        .into_iter()
        .chain(ServerSoftware::ALL.map(ServerSoftware::key));
    for key in keys {
        for language in [crate::text::Language::En, crate::text::Language::Pl] {
            assert_ne!(language.text(key), key);
        }
    }
    for file in FILES {
        assert!(seen.insert(file.path), "{} twice", file.path);
        assert!(
            file.path.starts_with('/')
                && file
                    .path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-~".contains(&b)),
            "{}",
            file.path
        );
        for language in [crate::text::Language::En, crate::text::Language::Pl] {
            assert_ne!(
                language.text(file.kind.found_key()),
                file.kind.found_key(),
                "{file:?}"
            );
        }
    }
}

/// The desktop app reads the list from resources/exposed-files.json. When this
/// fails, run it again with UPDATE_EXPOSED_FILES=1 to write the file.
#[test]
fn the_list_the_window_reads_is_this_list() {
    #[derive(serde::Serialize)]
    struct Listed {
        path: &'static str,
        found: &'static str,
    }
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct List {
        missing_page: &'static str,
        debug_pages: serde_json::Map<String, serde_json::Value>,
        servers: serde_json::Map<String, serde_json::Value>,
        max_folders: usize,
        max_listing_folders: usize,
        max_source_maps: usize,
        max_page_path_bytes: usize,
        /// The time one list of a site or a folder may take, for the note under
        /// the form.
        list_seconds: u64,
        max_own_paths: usize,
        max_own_path_bytes: usize,
        files: Vec<Listed>,
    }
    // Each name as the report writes it, with its text.
    let named =
        |name: serde_json::Value, key: &str| (name.as_str().unwrap().to_owned(), key.into());
    let list = List {
        missing_page: MISSING_PAGE,
        debug_pages: DebugPage::ALL
            .into_iter()
            .map(|page| named(serde_json::to_value(page).unwrap(), page.key()))
            .collect(),
        servers: ServerSoftware::ALL
            .into_iter()
            .map(|server| named(serde_json::to_value(server).unwrap(), server.key()))
            .collect(),
        max_folders: MAX_FOLDERS,
        max_listing_folders: MAX_LISTING_FOLDERS,
        max_source_maps: super::MAX_SOURCE_MAPS,
        max_page_path_bytes: super::MAX_PAGE_PATH_BYTES,
        list_seconds: BUDGET.as_secs(),
        max_own_paths: own::MAX_OWN_PATHS,
        max_own_path_bytes: own::MAX_OWN_PATH_BYTES,
        files: FILES
            .iter()
            .map(|file| Listed {
                path: file.path,
                found: file.kind.found_key(),
            })
            .collect(),
    };
    let written = serde_json::to_string_pretty(&list).unwrap() + "\n";
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../resources/exposed-files.json");
    if std::env::var_os("UPDATE_EXPOSED_FILES").is_some() {
        std::fs::write(&path, &written).unwrap();
    }
    let saved = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        saved.replace("\r\n", "\n") == written,
        "resources/exposed-files.json is not the list of exposed_files.rs. \
         Run this test with UPDATE_EXPOSED_FILES=1."
    );
}

fn saved(json: serde_json::Value) -> Option<ExposedFiles> {
    serde_json::from_value::<ExposedFiles>(json)
        .ok()
        .filter(ExposedFiles::valid)
}

/// The same cases are read by the desktop model test, so both refuse the same files.
#[test]
fn only_answers_this_probe_can_produce_are_read_back() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        valid: bool,
        files: serde_json::Value,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../tests/fixtures/exposed-files.json")).unwrap();
    assert!(cases.iter().filter(|case| !case.valid).count() > 15);
    for case in cases {
        let files = expand(&case.files);
        let read = saved(files.clone());
        assert_eq!(read.is_some(), case.valid, "{}", case.name);
        if let Some(read) = read {
            assert_eq!(serde_json::to_value(&read).unwrap(), files, "{}", case.name);
        }
    }
}

/// A case as the program writes it. "every" is the answer of each file of the
/// list and "except" the answers of named paths, at the origin and in the folder,
/// so the cases hold when the list grows. "ownAnswers" follow them. Without
/// "listings" or "sourceMaps" the page was not read, and "omitted" leaves the
/// field out. The desktop model test expands them the same way.
fn expand(files: &serde_json::Value) -> serde_json::Value {
    let mut files = files.clone();
    if let Some(object) = files.as_object_mut() {
        for field in ["listings", "sourceMaps"] {
            match object.get(field) {
                None => {
                    object.insert(field.into(), serde_json::json!({ "kind": "pageNotRead" }));
                }
                Some(paths) if paths == "omitted" => {
                    object.remove(field);
                }
                Some(_) => {}
            }
        }
        expand_list(object);
        if let Some(folder) = object.get_mut("folder").and_then(|f| f.as_object_mut()) {
            expand_list(folder);
        }
    }
    files
}

fn expand_list(object: &mut serde_json::Map<String, serde_json::Value>) {
    if let Some(every) = object.remove("every") {
        let except = object
            .remove("except")
            .and_then(|except| except.as_array().cloned())
            .unwrap_or_default();
        for answer in &except {
            assert!(
                FILES.iter().any(|file| answer["path"] == file.path),
                "{answer}"
            );
        }
        let answers = FILES
            .iter()
            .map(|file| {
                except
                    .iter()
                    .find(|answer| answer["path"] == file.path)
                    .cloned()
                    .unwrap_or_else(|| {
                        let mut answer = every.clone();
                        answer["path"] = file.path.into();
                        answer
                    })
            })
            .collect();
        object.insert("answers".into(), serde_json::Value::Array(answers));
    }
    // The answers to the paths the user added follow the list.
    if let Some(own) = object.remove("ownAnswers") {
        let answers = object
            .entry("answers")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let (Some(answers), Some(own)) = (answers.as_array_mut(), own.as_array()) {
            answers.extend(own.iter().cloned());
        }
    }
}

fn own(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}

/// The answers of an origin with the paths the user added.
fn with_own(origin: &str, own: &[String], list: List) -> ExposedFiles {
    ExposedFiles {
        own_paths: Some(own.to_vec()),
        ..at_origin(origin, list)
    }
}

#[test]
fn paths_of_the_user_are_asked_after_the_list_and_count_when_they_answer_unlike_the_missing_page() {
    // The page that does not exist is a 404, so any 2xx counts.
    let (origin, asked) = server(|path| match path {
        "/backup-2024.zip" => response("200 OK", "Content-Type: application/zip\r\n", b"PK"),
        "/admin/" => response("301 Moved Permanently", "Location: /login\r\n", b""),
        _ => response("404 Not Found", "", b"missing"),
    });
    let added = own(&["/backup-2024.zip", "/admin/", "/old%20site.tar"]);
    let files = with_own(
        &origin,
        &added,
        ask_all(&client(), &origin, &added, &mut || {}),
    );
    let mut expected = paths(FILES.len());
    expected.extend(added.iter().cloned());
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), expected);
    assert!(files.valid());
    let results: Vec<_> = files.answers[FILES.len()..]
        .iter()
        .map(|answer| (answer.path.as_str(), answer.status, answer.result.clone()))
        .collect();
    assert_eq!(
        results,
        [
            ("/backup-2024.zip", Some(200), FileResult::Found {}),
            ("/admin/", Some(301), FileResult::NotFound {}),
            ("/old%20site.tar", Some(404), FileResult::NotFound {}),
        ]
    );
    let rows = files.display_rows(crate::text::Language::En);
    assert!(rows.iter().any(|(label, value)| label == "/backup-2024.zip"
        && value.contains("200")
        && value.contains("page that does not exist")));
    assert!(
        rows.iter()
            .any(|(label, value)| label == "Your paths" && value.contains("your file: 3"))
    );
}

#[test]
fn a_site_that_answers_every_address_alike_hides_no_path_of_the_user() {
    // A page shown for every address, which writes the address it was asked
    // for and a nonce of the same length on each visit.
    let (origin, _) = server(|path| {
        let nonce: u32 = rand_like(path);
        let body = format!("<html><p>Nothing at {path}</p><i>{nonce:08x}</i></html>");
        match path {
            "/backup-2024.zip" => response("200 OK", "Content-Type: application/zip\r\n", b"PK"),
            "/notes.txt" => response(
                "200 OK",
                "Content-Type: text/html\r\n",
                b"<html>my notes, a page of its own</html>",
            ),
            "/data.json" => response(
                "201 Created",
                "Content-Type: text/html\r\n",
                body.as_bytes(),
            ),
            _ => response("200 OK", "Content-Type: text/html\r\n", body.as_bytes()),
        }
    });
    let added = own(&[
        "/backup-2024.zip",
        "/notes.txt",
        "/data.json",
        "/a-much-longer-path-than-the-others/x.html",
        "/sklep%20w%C3%B3z",
    ]);
    let list = ask_all(&client(), &origin, &added, &mut || {});
    let found: Vec<_> = list.answers[FILES.len()..]
        .iter()
        .filter(|answer| answer.result == FileResult::Found {})
        .map(|answer| answer.path.as_str())
        .collect();
    // Another type, another size or another status counts. The same page with
    // another address in it does not.
    assert_eq!(found, ["/backup-2024.zip", "/notes.txt", "/data.json"]);
}

/// A number that differs between paths but has the same width when written.
fn rand_like(path: &str) -> u32 {
    path.bytes().fold(0x8000_0000_u32, |hash, byte| {
        hash.rotate_left(5) ^ u32::from(byte)
    }) | 0x1000_0000
}

#[test]
fn a_rate_limit_among_the_paths_of_the_user_ends_the_list() {
    let (origin, _) = server(|path| match path {
        "/two" => response("429 Too Many Requests", "", b""),
        _ => response("404 Not Found", "", b"missing"),
    });
    let added = own(&["/one", "/two", "/three"]);
    let files = with_own(
        &origin,
        &added,
        ask_all(&client(), &origin, &added, &mut || {}),
    );
    assert!(files.valid());
    assert_eq!(files.answers.len(), FILES.len() + 2);
    let rows = files.display_rows(crate::text::Language::En);
    let rest = rows
        .iter()
        .find(|(label, _)| label == "Files not checked")
        .unwrap();
    assert!(rest.1.starts_with("/three, "), "{rest:?}");
}

#[test]
fn an_origin_asks_the_paths_of_the_user_and_its_folder_does_not() {
    let mut asked = Vec::new();
    let added = OwnPaths::new(&own(&["/backup-2024.zip"])).unwrap();
    let mut lists = Lists::new(
        |base: &str, own: &[String], _: &mut dyn FnMut()| {
            asked.push((base.to_owned(), own.to_vec()));
            let mut list = clean();
            list.answers.extend(own.iter().map(|path| FileAnswer {
                path: path.clone(),
                status: Some(404),
                result: FileResult::NotFound {},
            }));
            list
        },
        no_page_paths,
        added,
    );
    let files = lists.for_address(
        &Url::parse("https://shop.test/app/page").unwrap(),
        &PageFiles::NotRead,
        &mut |_| {},
    );
    drop(lists);
    assert!(files.valid());
    assert_eq!(
        files.own_paths.as_deref(),
        Some(&own(&["/backup-2024.zip"])[..])
    );
    assert!(files.lists().all(ListRef::clean));
    assert_eq!(
        asked,
        [
            ("https://shop.test".to_owned(), own(&["/backup-2024.zip"])),
            ("https://shop.test/app".to_owned(), Vec::new()),
        ]
    );
    // Saved without the paths, the same answers are not what this program writes.
    let without = ExposedFiles {
        own_paths: None,
        ..files.clone()
    };
    assert!(!without.valid());
}

#[test]
fn the_budget_grows_with_the_paths_of_the_user() {
    assert_eq!(Budget::for_list(0).total, BUDGET);
    assert_eq!(
        Budget::for_list(own::MAX_OWN_PATHS).total,
        BUDGET + PER_OWN_PATH * 100
    );
    assert_eq!(
        Budget::for_list(usize::MAX).total,
        BUDGET + PER_OWN_PATH * u32::MAX
    );
}

#[test]
fn the_size_of_an_answer_leaves_out_the_path_it_was_asked_for() {
    let headers = HeaderMap::new();
    let shape = |body: &[u8], path: &str| Shape::of(body, true, &headers, path).size;
    assert_eq!(shape(b"at /a, /a", "/a"), Some(5));
    assert_eq!(shape(b"at /a b and /a%20b", "/a%20b"), Some(8));
    // The decoded path inside the encoded one is not taken out twice past zero.
    assert_eq!(shape(b"/%25", "/%25"), Some(0));
    assert_eq!(
        Shape::of(&[b'x'; MAX_READ_BYTES], false, &headers, "/a").size,
        None
    );
    assert_eq!(occurrences(b"aaaa", b"aa"), 2);
    assert_eq!(occurrences(b"abc", b""), 0);
}
