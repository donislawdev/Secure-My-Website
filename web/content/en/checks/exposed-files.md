---
title: Exposed files
linkTitle: Exposed files
seoTitle: "Exposed files check: /.env, /.git and phpinfo on your site"
description: "Find out whether /.env, the .git folder, copies of WordPress, Joomla or Drupal settings, error logs or other files that should never be public can be read."
check: exposedfiles
headers: ["/.env", "/.git/HEAD", "/wp-config.php~"]
lead: "A file left in the published folder, such as .env, the .git folder or a backup copy of the settings, hands your passwords or your source code to anyone who asks for it by name."
sources:
  - "[OWASP Web Security Testing Guide: Review Old Backup and Unreferenced Files](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/)"
  - "[Git: repository layout](https://git-scm.com/docs/gitrepository-layout)"
  - "[Apache: mod_status](https://httpd.apache.org/docs/2.4/mod/mod_status.html)"
  - "[Spring Boot: Actuator endpoints](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)"
  - "[Symfony: Profiler](https://symfony.com/doc/current/profiler.html)"
  - "[Laravel: Deployment](https://laravel.com/docs/12.x/deployment)"
  - "[WordPress: Debugging in WordPress](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/)"
---

## What it is

A web server publishes a folder, and anything left in it can be downloaded by anyone who knows its name. Some names are known to everybody: `.env` files with passwords and keys, the `.git` folder of a repository, `.htpasswd` with password hashes, a copy of `wp-config.php`, `configuration.php` or `settings.php` an editor left behind, keys for AWS or SSH, error logs of PHP and Laravel, and pages such as the Symfony profiler, `phpinfo.php` or the endpoints of a Spring Boot application. Automated scanners ask every site they find for them.

## What the program looks at

Only when you turn it on: in the window, tick {{< program "exposedFiles.option" >}} next to {{< program "check.exposedfiles" >}}, and on the command line add `--exposed-files`. It is never saved in a project, so a saved scan does not start it on its own.

Once for each site of the scan, the program asks for these {{< fact "exposedFiles" >}} paths, in this order, the files most often left with passwords first:

{{< fact-list "exposedFiles" >}}

Each is one `GET` without your token or cookies, and a redirect is not followed. It reads at most 8 KB of each answer and compares the start with what that file looks like, for example `ref: refs/` in `.git/HEAD` or `DB_PASSWORD` in a copy of `wp-config.php`, so a page your site shows for every address does not count. For Spring Boot it asks for the list of endpoints, `/actuator`, and never for the memory dump itself, because asking for it makes the server write a dump of all its memory. The report keeps only which files could be downloaded, never what is in them. After a 429 answer or a request with no answer, the rest are not asked, and the result says so.

Attackers ask for the same files, so the security tools of a site may block your address for a while. Turn it on only for sites you may test.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | A file or page with passwords or keys can be downloaded, such as `.env`, a copy of the WordPress, Joomla or Drupal settings, an SSH key or the Symfony profiler, or the files of a Git, Mercurial or Subversion repository, or an error log, or a page or file with server details, such as `phpinfo.php` or `docker-compose.yml`. |
| {{< status "review" >}} | `/.DS_Store` can be downloaded. It lists the names of the files in its folder. |
| {{< status "info" >}} | No file on the list could be downloaded, but not every file was asked, because the site asked to slow down or stopped answering. |
| {{< status "pass" >}} | None of the {{< fact "exposedFiles" >}} files could be downloaded. Files with other names can still be exposed. |
| {{< status "notApplicable" >}} | Looking for exposed files was not turned on for this scan. |

## What to do

Publish only what the site needs: build or copy it into a folder of its own, without `.git`, `.env`, backup copies and other working files. Then deny every path that starts with a dot, except `/.well-known/`, which security.txt and certificates use, and every copy that ends in `~`, `.bak`, `.old`, `.orig` or `.save`. In nginx:

```nginx
location ~ /\.(?!well-known/) {
    deny all;
}
location ~ (~|\.(bak|old|orig|save))$ {
    deny all;
}
```

In Apache:

```apache
<LocationMatch "/\.(?!well-known/)">
    Require all denied
</LocationMatch>
<LocationMatch "(~|\.(bak|old|orig|save))$">
    Require all denied
</LocationMatch>
```

If a file with passwords or keys could be downloaded, change every password and key in it. Removing the file does not undo a copy someone already made.

Write logs outside the published folder: in WordPress set `WP_DEBUG_LOG` to a path outside the site or turn it off, and in PHP set `error_log` the same way. A Laravel or Symfony application publishes only its `public` folder, never the project folder, and the Symfony profiler is never turned on in production.

Allow `/server-status` and `/server-info` only from your own addresses, delete `phpinfo.php` and `info.php` from the server, and let Spring Boot show only its health endpoint:

```properties
management.endpoints.web.exposure.include=health
```
