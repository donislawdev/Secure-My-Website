//! Each signature against the file itself, a page that answers every address and
//! text that only looks like the file.

use super::{MYSQL_DUMP, content_type, gzip, tar_block};
use crate::exposed_files::{
    FILES,
    FileKind::{self, *},
};

/// A kind, the bytes, their Content-Type, and whether the signature takes them.
type Case<'a> = (FileKind, &'a [u8], &'a str, bool);

const PAGE: &[u8] =
    b"<!doctype html><html><head><title>Shop</title></head><body>Not found</body></html>";
const SHA1: &[u8] = b"3f786850e387550fdab836ed7e6dc881de23001b\n";
const SHA256: &[u8] = b"6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b\n";

const CASES: &[Case<'static>] = &[
    (Env, b"APP_KEY=base64:abc\nDB_PASSWORD=secret\n", "text/plain", true),
    (Env, b"\xef\xbb\xbf# local\r\nexport API_TOKEN = x\r\n\r\nDEBUG=\r\n", "", true),
    // A private key in quotes goes on over several lines.
    (Env, b"KEY=\"-----BEGIN KEY-----\nMIIB\n-----END KEY-----\"\nNEXT=1\n", "", true),
    (Env, b"APP_KEY=x\n", "text/html; charset=utf-8", false),
    (Env, PAGE, "text/plain", false),
    (Env, b"var a=1;\nfunction f(){}\n", "", false),
    (Env, b"1A=x\n", "", false),
    (Env, b"# only a comment\n", "", false),
    (Env, b"", "", false),
    (Env, b"A=\xff\n", "", false),
    (GitHead, b"ref: refs/heads/main\n", "", true),
    (GitHead, SHA1, "", true),
    (GitHead, SHA256, "", true),
    (GitHead, b"3f786850e387550fdab836ed7e6dc881de23001\n", "", false),
    (GitHead, b"ref: heads/main\n", "", false),
    (GitHead, PAGE, "", false),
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
    (Htpasswd, PAGE, "", false),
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
    (SqlDump, PAGE, "text/plain", false),
    (SqlDumpGz, MYSQL_DUMP, "", false),
    (SqliteDatabase, b"SQLite format 3\0\x10\0\x01\x01", "", true),
    (SqliteDatabase, b"SQLite format 2\0", "", false),
    (ZipArchive, b"PK\x03\x04\x14\0\0\0\x08\0", "application/zip", true),
    (ZipArchive, b"PK\x07\x08PK\x03\x04\x14\0", "", true),
    // An archive with no file in it.
    (ZipArchive, b"PK\x05\x06\0\0\0\0\0\0\0\0", "", false),
    (ZipArchive, b"PK\x07\x08\0\0", "", false),
    (TarGzArchive, b"\x1f\x8b\x08\0not deflate", "", false),
    (ServerStatus, b"<html><head>\n<title>Apache Status</title>\n</head>", "", true),
    (ServerStatus, b"<body><h1>Apache Server Status for shop.test (via 10.0.0.1)</h1>", "", true),
    (ServerStatus, PAGE, "", false),
    (
        Phpinfo,
        b"<title>PHP 8.4.1 - phpinfo()</title></head><body><h1 class=\"p\">PHP Version 8.4.1</h1>",
        "text/html",
        true,
    ),
    (Phpinfo, b"<title>PHP 8.4.1 - phpinfo()</title>", "", false),
    (Env, b"VITE_API_KEY=abc\n", "application/octet-stream", true),
    (Env, b"NEXT_PUBLIC_URL=https://shop.test\nSECRET=x\n", "", true),
    (Env, PAGE, "text/html", false),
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
    // A guide that quotes the file is a PAGE, and its code does not start it.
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

fn judge(cases: &[Case<'_>]) {
    for (kind, bytes, media, expected) in cases {
        assert_eq!(
            kind.matches(bytes, true, &content_type(media)),
            *expected,
            "{kind:?} {:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn signatures_tell_each_file_from_text_that_only_looks_like_it() {
    judge(CASES);
}

#[test]
fn compressed_signatures_look_at_what_is_inside() {
    let sql = gzip(MYSQL_DUMP);
    let tar = gzip(&tar_block("backup/index.php"));
    // A page sent with Content-Encoding gzip is gzip too.
    let page = gzip(PAGE);
    let cases: &[Case<'_>] = &[
        (SqlDumpGz, &sql, "application/gzip", true),
        (SqlDumpGz, &page, "text/html", false),
        (SqlDumpGz, &tar, "", false),
        (TarGzArchive, &tar, "application/gzip", true),
        (TarGzArchive, &sql, "", false),
        (TarGzArchive, &page, "", false),
    ];
    judge(cases);
    // The kinds this table takes, so the next test can rely on it.
    let taken: Vec<_> = cases.iter().filter(|c| c.3).map(|c| c.0).collect();
    assert_eq!(taken, COMPRESSED);
}

const COMPRESSED: [FileKind; 2] = [SqlDumpGz, TarGzArchive];

#[test]
fn no_signature_takes_a_page_and_every_listed_kind_has_a_case_it_takes() {
    for file in FILES {
        assert!(
            !file.kind.matches(PAGE, true, &content_type("text/html")),
            "{file:?}"
        );
        let taken = CASES
            .iter()
            .any(|(kind, _, _, expected)| *kind == file.kind && *expected);
        assert!(taken || COMPRESSED.contains(&file.kind), "{file:?}");
    }
}
