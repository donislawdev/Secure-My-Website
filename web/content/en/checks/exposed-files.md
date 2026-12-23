---
title: Exposed files
linkTitle: Exposed files
seoTitle: "Exposed files check: /.env, /.git and phpinfo on your site"
description: "Find out whether /.env, the .git folder, a database dump, a backup archive, error logs or other files that should never be public can be read."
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
  - "[MySQL: mysqldump](https://dev.mysql.com/doc/refman/8.4/en/mysqldump.html)"
  - "[PostgreSQL: pg_dump](https://www.postgresql.org/docs/current/app-pgdump.html)"
  - "[Django: DATABASES](https://docs.djangoproject.com/en/stable/ref/settings/#databases)"
  - "[WordPress: Debugging in WordPress](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/)"
  - "[Django: DEBUG](https://docs.djangoproject.com/en/stable/ref/settings/#debug)"
  - "[Symfony: How to Customize Error Pages](https://symfony.com/doc/current/controller/error_pages.html)"
  - "[Rails: Configuring Rails Applications](https://guides.rubyonrails.org/configuring.html)"
  - "[Laravel: Debug Mode](https://laravel.com/docs/12.x/configuration#debug-mode)"
  - "[Werkzeug: Debugging Applications](https://werkzeug.palletsprojects.com/en/stable/debug/)"
  - "[Vite: Deploying a Static Site](https://vite.dev/guide/static-deploy)"
  - "[nginx: server_tokens](https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens)"
  - "[Apache: ServerSignature](https://httpd.apache.org/docs/2.4/mod/core.html#serversignature)"
  - "[Tomcat: Error Report Valve](https://tomcat.apache.org/tomcat-11.0-doc/config/valve.html#Error_Report_Valve)"
  - "[CWE-548: Exposure of Information Through Directory Listing](https://cwe.mitre.org/data/definitions/548.html)"
  - "[Apache: mod_autoindex](https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html)"
  - "[nginx: autoindex](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html)"
  - "[ECMA-426: Source map format specification](https://tc39.es/ecma426/)"
  - "[webpack: devtool](https://webpack.js.org/configuration/devtool/)"
  - "[Vite: build.sourcemap](https://vite.dev/config/build-options#build-sourcemap)"
  - "[OpenAPI Specification 3.2.0](https://spec.openapis.org/oas/v3.2.0.html)"
  - "[Swagger 2.0 specification](https://swagger.io/specification/v2/)"
  - "[ASP.NET Core: Generate OpenAPI documents](https://learn.microsoft.com/aspnet/core/fundamentals/openapi/aspnetcore-openapi)"
  - "[springdoc-openapi](https://springdoc.org/)"
  - "[FastAPI: Metadata and Docs URLs](https://fastapi.tiangolo.com/tutorial/metadata/)"
---

## What it is

A web server publishes a folder, and anything left in it can be downloaded by anyone who knows its name. Some names are known to everybody: `.env` files with passwords and keys, the `.git` folder of a repository, `.htpasswd` with password hashes, a copy of `wp-config.php`, `configuration.php` or `settings.php` an editor left behind, keys for AWS or SSH, dumps of the database such as `backup.sql`, archives of the whole site such as `backup.zip`, the SQLite database of a Django or Laravel project, error logs of PHP and Laravel, and pages such as the Symfony profiler, `phpinfo.php` or the endpoints of a Spring Boot application. Automated scanners ask every site they find for them.

A site left in debug mode is just as open. Its error page is meant for developers and shows the code, settings and addresses of the application to every visitor, and some debug tools, such as the Werkzeug console, run code on the server. A default error page of the server can also name its software and version.

A source map published next to a script, such as `app.js.map` next to `app.js`, shows the source code the script was built from, often with its comments and the names of its files and folders. Many sites publish maps on purpose, but a map can also show code, keys or internal addresses that were never meant to be public.

The description of an API, an OpenAPI or Swagger file such as `openapi.json`, lists each operation of the API with its parameters. FastAPI, Spring Boot with springdoc and ASP.NET Core publish it at an address everyone knows. A public API often publishes it on purpose, but on other sites it shows anyone every operation, also ones meant only for staff or for tests.

## What the program looks at

Only when you turn it on: in the window, tick {{< program "exposedFiles.option" >}} next to {{< program "check.exposedfiles" >}}, and on the command line add `--exposed-files`. It is never saved in a project, so a saved scan does not start it on its own.

Once for each site of the scan, the program first asks for a page no site has, `{{< fact "exposedFilesMissingPage" >}}`, and looks at the error page it gets: the debug page of Django, Symfony or Rails, a page of the Vite development server, or the default error page of nginx, Apache, Apache Tomcat or ASP.NET with a version number. It reads that page whatever its status, because a debug page usually comes with 404. Then it asks for these {{< fact "exposedFiles" >}} paths, in this order, the files most often left with passwords first:

{{< fact-list "exposedFiles" >}}

Each is one `GET` without your token or cookies, and a redirect is not followed. It reads at most 8 KB of each answer and compares the start with what that file looks like, for example `ref: refs/` in `.git/HEAD`, `DB_PASSWORD` in a copy of `wp-config.php`, or `"openapi"` with a version number next to `"info"` in an API description, as the OpenAPI and Swagger specifications require, so a page your site shows for every address does not count. A compressed copy, such as `backup.sql.gz` or `backup.tar.gz`, counts only when what it holds is a database dump or an archive, which the program unpacks from those first 8 KB. For Spring Boot it asks for the list of endpoints, `/actuator`, and never for the memory dump itself, because asking for it makes the server write a dump of all its memory. The report keeps only which files could be downloaded and the name of the debug page or server it recognized, never what is in them and never the version number. It asks for one file at a time, and for up to four at once when the site answers slowly. After a 429 answer or a request with no answer, it asks for no more, and the result says so.

Then it asks the same in the first folder of each address, because an application is often published in a folder of its own. For `https://example.com/app/page` that is `/app{{< fact "exposedFilesMissingPage" >}}`, `/app/.env` and the rest of the list. The first folder of `/blog/2024/01/post` is `/blog/`, and an address without a folder, such as `/` or `/index.php`, adds none. Each folder is asked once, at most {{< fact "exposedFilesMaxFolders" >}} folders of one site in one scan. A folder over that limit, or any folder after the site asked to slow down, is not asked, and the result says so.

Last, it asks whether the folders the page loads files from show a list of their files. If the page loads `/assets/js/app.js` and `/uploads/2026/photo.jpg`, it asks for `/assets/js/` and `/uploads/2026/`. It takes them from the page it read, only from the same site and never the root, at most {{< fact "exposedFilesMaxListingFolders" >}} for each address, a folder of scripts, one of styles, one of images and so on before a second of any kind. A folder asked for an earlier address of the scan keeps its answer. A list counts when the answer is HTML with the mark its server writes: the `Index of /` title of Apache, nginx, lighttpd, ASP.NET Core and http-server, the titles Python, Tomcat, Express and Jetty write, or the list of Go. A list of IIS or Caddy is not recognized. The report keeps the folder and whether it shows a list, never the names in it. When the page could not be read, no folder is asked, and the result says so.

Then it asks whether the source maps of the scripts the page loads can be downloaded. If the page loads `/assets/app.4f2a.js`, it asks for `/assets/app.4f2a.js.map`, the name webpack, esbuild and Vite give the map, also when the script does not name it. It takes scripts whose file name ends in `.js`, `.mjs` or `.cjs`, only from the same site, the first {{< fact "exposedFilesMaxSourceMaps" >}} in the order of the page. A map asked for an earlier address of the scan keeps its answer. A map counts when the answer is JSON with `"version": 3` and a part of a source map, such as `mappings` or `sources`, as the source map standard describes it, so a page your site shows for every address does not count. A map kept inside the script, or under a name of its own, is not looked for. The report keeps the path of the map and whether it could be downloaded, never what is in it.

You can add paths of your own, such as an archive named after your domain, `/example.com.zip`, or `/old-site/`, one per line in a UTF-8 text file: in the window, under {{< program "exposedFiles.option" >}}, choose {{< program "exposedFiles.ownOpen" >}}, and on the command line add `--exposed-files-from` with the file. Up to {{< fact "exposedFilesMaxOwnPaths" >}} paths, each from `/`, asked once for each site after the list and never in a folder. The program cannot know what such a file looks like, so a path counts when the site sends it and the answer differs from the page that does not exist in status, type or size. Open it to see what it is. A path already on the list, one with `?`, `#`, `..` or a backslash, and the memory dump of Spring Boot are refused before anything is sent, with the line of the file.

Attackers ask for the same files, so the security tools of a site may block your address for a while. Turn it on only for sites you may test.

## What the program says

| Result | When |
|---|---|
| {{< status "warning" >}} | A file or page with passwords or keys can be downloaded, such as `.env`, a copy of the WordPress, Joomla or Drupal settings, an SSH key or the Symfony profiler, or a database, a dump of one or an archive of the site, such as `backup.sql`, `db.sqlite3` or `backup.zip`, or the files of a Git, Mercurial or Subversion repository, or an error log, or a page or file with server details, such as `phpinfo.php` or `docker-compose.yml`, or a debug page, such as the error page of Django, Symfony or Rails with its details, the Werkzeug console or the Laravel Ignition health check. |
| {{< status "review" >}} | `/.DS_Store` can be downloaded. It lists the names of the files in its folder. Or the error page names the server and its version, such as `nginx/1.27.3`. Or one of your own paths answers unlike the page that does not exist. Or a folder the page loads files from shows a list of its files. Or the source map of a script the page loads can be downloaded. Or the description of an API, such as `/openapi.json` or `/v3/api-docs`, can be downloaded. |
| {{< status "info" >}} | No file on the list could be downloaded, but not every file or folder was asked, because the site asked to slow down or stopped answering, or the scan reached its limit of folders. |
| {{< status "pass" >}} | None of the {{< fact "exposedFiles" >}} files could be downloaded, at the site or in the first folder of the address, the page that does not exist showed no debug page or server version, no folder checked shows a list of its files and no source map checked can be downloaded. Files with other names can still be exposed. |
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

Turn off lists of folders: in Apache remove `Indexes` from `Options`, as in `Options -Indexes`, in nginx leave `autoindex` off, which it is unless turned on, and in Tomcat keep the `listings` setting of the default servlet `false`. An `index.html` in the folder also hides its list. Then look at what the list showed, because anyone could open each file on it.

Publish source maps only when you mean to. Turn them off in the build for the public site: in webpack set `devtool: false`, in Vite leave `build.sourcemap` off, and in esbuild leave out `--sourcemap`. If your error tracker needs the maps, upload them there and leave the `.map` files off the public server: the `hidden` setting of Vite and webpack only drops the comment in the script, the map file is still written next to it. If a map was public, look in it for keys, passwords and internal addresses, and change any you find.

Publish the description of an API only when you mean to: in FastAPI set `openapi_url=None`, in Spring Boot with springdoc set `springdoc.api-docs.enabled=false`, and in ASP.NET Core call `MapOpenApi` only in development, as the project template does. If the API is public, check that its description lists only operations meant for everyone.

Keep backups and dumps of the database outside the published folder, and point the web server of a Django or Laravel site at its static or `public` folder, never at the project folder with its database. If a database could be downloaded, it held the data of your users: change the passwords and keys in it and check whether you must tell those people.

Write logs outside the published folder: in WordPress set `WP_DEBUG_LOG` to a path outside the site or turn it off, and in PHP set `error_log` the same way. A Laravel or Symfony application publishes only its `public` folder, never the project folder, and the Symfony profiler is never turned on in production.

Allow `/server-status` and `/server-info` only from your own addresses, delete `phpinfo.php` and `info.php` from the server, and let Spring Boot show only its health endpoint:

```properties
management.endpoints.web.exposure.include=health
```

Turn debug mode off on every public server: in Django set `DEBUG = False`, in Symfony `APP_ENV=prod` and `APP_DEBUG=0`, in Rails run the `production` environment, in Laravel `APP_DEBUG=false`, and in Flask do not run the Werkzeug debugger. Never put the Vite development server online, publish the folder `vite build` writes instead.

Leave the version off error pages: in nginx set `server_tokens off`, in Apache `ServerSignature Off` or `ServerTokens Prod`, in Tomcat `showServerInfo="false"` on the Error Report Valve, and in ASP.NET use error pages of your own. Hiding the version fixes nothing by itself, so keep the server up to date too.
