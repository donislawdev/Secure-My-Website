---
translatedFrom: 6c35df21c10182429c0bb8c34b4454d09623df94
title: Odsłonięte pliki
linkTitle: Odsłonięte pliki
seoTitle: "Odsłonięte pliki: /.env, /.git i phpinfo na Twojej stronie"
description: "Sprawdź, czy ze strony da się pobrać /.env, folder .git, zrzut bazy danych, archiwum kopii zapasowej, dzienniki błędów albo inne prywatne pliki."
check: exposedfiles
headers: ["/.env", "/.git/HEAD", "/wp-config.php~"]
lead: "Plik zostawiony w publikowanym folderze, na przykład .env, folder .git albo kopia zapasowa ustawień, oddaje Twoje hasła albo kod źródłowy każdemu, kto poprosi o niego po nazwie."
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

## Co to jest

Serwer WWW publikuje folder i każdy, kto zna nazwę pliku, może pobrać wszystko, co w nim zostało. Niektóre nazwy zna każdy: pliki `.env` z hasłami i kluczami, folder `.git` repozytorium, `.htpasswd` ze skrótami haseł, kopia `wp-config.php`, `configuration.php` albo `settings.php` zostawiona przez edytor, klucze AWS albo SSH, zrzuty bazy danych, na przykład `backup.sql`, archiwa całej strony, na przykład `backup.zip`, baza SQLite projektu Django albo Laravel, dzienniki błędów PHP i Laravela oraz strony takie jak profiler Symfony, `phpinfo.php` albo punkty końcowe aplikacji Spring Boot. Automatyczne skanery pytają o nie każdą stronę, na którą trafią.

Strona zostawiona w trybie debugowania jest tak samo otwarta. Jej strona błędu jest przeznaczona dla programistów i pokazuje każdemu odwiedzającemu kod, ustawienia i adresy aplikacji, a niektóre narzędzia debugowania, na przykład konsola Werkzeug, uruchamiają kod na serwerze. Domyślna strona błędu serwera może też podać jego oprogramowanie i wersję.

Mapa źródeł opublikowana obok skryptu, na przykład `app.js.map` obok `app.js`, pokazuje kod źródłowy, z którego zbudowano skrypt, często z komentarzami i nazwami jego plików i folderów. Wiele witryn publikuje mapy celowo, ale mapa może też pokazać kod, klucze albo adresy wewnętrzne, które nigdy nie miały być publiczne.

Opis API, czyli plik OpenAPI albo Swagger, na przykład `openapi.json`, wymienia każdą operację API z jej parametrami. FastAPI, Spring Boot ze springdoc i ASP.NET Core publikują go pod adresem, który zna każdy. Publiczne API często publikuje go celowo, ale na innych witrynach pokazuje każdemu wszystkie operacje, także te przeznaczone tylko dla pracowników albo do testów.

## Co sprawdza program

Tylko po włączeniu: w oknie zaznacz {{< program "exposedFiles.option" >}} przy {{< program "check.exposedfiles" >}}, a w wierszu poleceń dodaj `--exposed-files`. Ta opcja nigdy nie zapisuje się w projekcie, więc zapisane badanie nie uruchomi jej samo.

Raz na każdą witrynę badania program najpierw pyta o stronę, której nigdzie nie ma, `{{< fact "exposedFilesMissingPage" >}}`, i patrzy na stronę błędu, którą dostanie: stronę debugowania Django, Symfony albo Rails, stronę serwera deweloperskiego Vite albo domyślną stronę błędu nginx, Apache, Apache Tomcat lub ASP.NET z numerem wersji. Czyta tę stronę niezależnie od kodu odpowiedzi, bo strona debugowania zwykle przychodzi z 404. Potem pyta o te ścieżki ({{< fact "exposedFiles" >}}), w tej kolejności, najpierw pliki, w których najczęściej zostają hasła:

{{< fact-list "exposedFiles" >}}

Każde to jedno `GET` bez Twojego tokena i ciasteczek, a przekierowanie nie jest wykonywane. Z każdej odpowiedzi czyta najwyżej 8 KB i porównuje początek z tym, jak wygląda ten plik, na przykład `ref: refs/` w `.git/HEAD`, `DB_PASSWORD` w kopii `wp-config.php` albo `"openapi"` z numerem wersji obok `"info"` w opisie API, czego wymagają specyfikacje OpenAPI i Swagger, więc strona, którą Twoja witryna pokazuje pod każdym adresem, się nie liczy. Skompresowana kopia, na przykład `backup.sql.gz` albo `backup.tar.gz`, liczy się tylko wtedy, gdy w środku jest zrzut bazy albo archiwum, które program rozpakowuje z tych pierwszych 8 KB. W Spring Boot pyta o listę punktów końcowych, `/actuator`, a nigdy o sam zrzut pamięci, bo prośba o niego każe serwerowi zapisać zrzut całej pamięci. Raport zachowuje tylko to, które pliki dało się pobrać, i nazwę rozpoznanej strony debugowania albo serwera, nigdy ich treść ani numer wersji. Pyta o jeden plik naraz, a gdy witryna odpowiada wolno, najwyżej o cztery naraz. Po odpowiedzi 429 albo zapytaniu bez odpowiedzi o nic więcej nie pyta, a wynik to mówi.

Potem pyta o to samo w pierwszym folderze każdego adresu, bo aplikację często publikuje się w osobnym folderze. Dla `https://example.com/app/strona` to `/app{{< fact "exposedFilesMissingPage" >}}`, `/app/.env` i reszta listy. Pierwszym folderem `/blog/2024/01/wpis` jest `/blog/`, a adres bez folderu, na przykład `/` albo `/index.php`, nie dodaje żadnego. O każdy folder pyta raz, najwyżej o {{< fact "exposedFilesMaxFolders" >}} foldery jednej witryny w jednym badaniu. O folder ponad ten limit i o każdy folder po prośbie witryny o zwolnienie nie pyta, a wynik to mówi.

Na koniec pyta, czy foldery, z których strona ładuje pliki, pokazują listę swoich plików. Jeśli strona ładuje `/assets/js/app.js` i `/uploads/2026/zdjecie.jpg`, pyta o `/assets/js/` i `/uploads/2026/`. Bierze je ze strony, którą przeczytał, tylko z tej samej witryny i nigdy katalog główny, najwyżej {{< fact "exposedFilesMaxListingFolders" >}} przy każdym adresie: folder skryptów, folder stylów, folder obrazów i tak dalej, zanim weźmie drugi folder tego samego rodzaju. Folder sprawdzony przy wcześniejszym adresie badania zachowuje swoją odpowiedź. Lista się liczy, gdy odpowiedź to HTML ze znakiem, który pisze jej serwer: tytuł `Index of /` z Apache, nginx, lighttpd, ASP.NET Core i http-server, tytuły z Pythona, Tomcata, Expressa i Jetty albo lista z Go. Listy z IIS i Caddy program nie rozpoznaje. Raport zachowuje folder i to, czy pokazuje listę, nigdy nazw plików z listy. Gdy strony nie udało się przeczytać, program nie pyta o żaden folder, a wynik to mówi.

Potem pyta, czy da się pobrać mapy źródeł skryptów, które ładuje strona. Jeśli strona ładuje `/assets/app.4f2a.js`, pyta o `/assets/app.4f2a.js.map`, bo tak nazywają mapę webpack, esbuild i Vite, także gdy skrypt jej nie wskazuje. Bierze skrypty, których nazwa pliku kończy się na `.js`, `.mjs` albo `.cjs`, tylko z tej samej witryny, pierwsze {{< fact "exposedFilesMaxSourceMaps" >}} w kolejności strony. Mapa sprawdzona przy wcześniejszym adresie badania zachowuje swoją odpowiedź. Mapa się liczy, gdy odpowiedź to JSON z `"version": 3` i częścią mapy źródeł, na przykład `mappings` albo `sources`, tak jak opisuje ją standard map źródeł, więc strona, którą witryna pokazuje pod każdym adresem, się nie liczy. Program nie szuka mapy zapisanej w samym skrypcie ani mapy o własnej nazwie. Raport zachowuje ścieżkę mapy i to, czy dało się ją pobrać, nigdy jej treści.

Możesz dodać własne ścieżki, na przykład archiwum nazwane od Twojej domeny, `/example.com.zip`, albo `/stara-strona/`, po jednej w wierszu pliku tekstowego UTF-8: w oknie pod {{< program "exposedFiles.option" >}} wybierz {{< program "exposedFiles.ownOpen" >}}, a w wierszu poleceń dodaj `--exposed-files-from` z plikiem. Najwyżej {{< fact "exposedFilesMaxOwnPaths" >}} ścieżek, każda od `/`, o każdą program pyta raz na witrynę po liście i nigdy w folderze. Program nie wie, jak wygląda taki plik, więc ścieżka się liczy, gdy strona ją wysyła, a odpowiedź różni się od strony, której nie ma, statusem, typem albo rozmiarem. Otwórz ją, żeby zobaczyć, co to jest. Ścieżkę, która już jest na liście, ścieżkę z `?`, `#`, `..` albo ukośnikiem wstecznym i zrzut pamięci Spring Boot program odrzuca przed wysłaniem czegokolwiek, z numerem wiersza pliku.

Atakujący pytają o te same pliki, więc narzędzia ochronne strony mogą na jakiś czas zablokować Twój adres. Włączaj tylko dla stron, które możesz testować.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Da się pobrać plik albo stronę z hasłami lub kluczami, na przykład `.env`, kopię ustawień WordPressa, Joomli albo Drupala, klucz SSH albo profiler Symfony, bazę danych, jej zrzut albo archiwum strony, na przykład `backup.sql`, `db.sqlite3` albo `backup.zip`, pliki repozytorium Git, Mercurial albo Subversion, dziennik błędów albo stronę lub plik ze szczegółami serwera, na przykład `phpinfo.php` albo `docker-compose.yml`, albo stronę debugowania, na przykład stronę błędu Django, Symfony albo Rails ze szczegółami, konsolę Werkzeug albo kontrolę stanu Laravel Ignition. |
| {{< status "review" >}} | Da się pobrać `/.DS_Store`. Zawiera nazwy plików w swoim folderze. Albo strona błędu podaje serwer i jego wersję, na przykład `nginx/1.27.3`. Albo jedna z Twoich ścieżek odpowiada inaczej niż strona, której nie ma. Albo folder, z którego strona ładuje pliki, pokazuje listę swoich plików. Albo da się pobrać mapę źródeł skryptu, który ładuje strona. Albo da się pobrać opis API, na przykład `/openapi.json` albo `/v3/api-docs`. |
| {{< status "info" >}} | Żadnego pliku z listy nie dało się pobrać, ale nie o każdy plik albo folder program zapytał, bo strona poprosiła o zwolnienie albo przestała odpowiadać, albo badanie doszło do limitu folderów. |
| {{< status "pass" >}} | Żadnego pliku z listy ({{< fact "exposedFiles" >}}) nie dało się pobrać ani z witryny, ani z pierwszego folderu adresu, strona, której nie ma, nie pokazała strony debugowania ani wersji serwera, żaden sprawdzony folder nie pokazuje listy swoich plików i żadnej sprawdzonej mapy źródeł nie da się pobrać. Pliki o innych nazwach nadal mogą być dostępne. |
| {{< status "notApplicable" >}} | Szukanie odsłoniętych plików nie było włączone w tym badaniu. |

## Co zrobić

Publikuj tylko to, czego strona potrzebuje: zbuduj albo skopiuj ją do osobnego folderu, bez `.git`, `.env`, kopii zapasowych i innych plików roboczych. Potem zablokuj każdą ścieżkę zaczynającą się od kropki z wyjątkiem `/.well-known/`, której używają security.txt i certyfikaty, oraz każdą kopię kończącą się na `~`, `.bak`, `.old`, `.orig` albo `.save`. W nginx:

```nginx
location ~ /\.(?!well-known/) {
    deny all;
}
location ~ (~|\.(bak|old|orig|save))$ {
    deny all;
}
```

W Apache:

```apache
<LocationMatch "/\.(?!well-known/)">
    Require all denied
</LocationMatch>
<LocationMatch "(~|\.(bak|old|orig|save))$">
    Require all denied
</LocationMatch>
```

Jeśli dało się pobrać plik z hasłami albo kluczami, zmień każde hasło i klucz, które w nim były. Usunięcie pliku nie cofa kopii, którą ktoś już zrobił.

Wyłącz listy plików folderów: w Apache usuń `Indexes` z `Options`, na przykład `Options -Indexes`, w nginx zostaw `autoindex` wyłączone, bo takie jest, dopóki go nie włączysz, a w Tomcacie zostaw ustawienie `listings` domyślnego serwletu na `false`. Plik `index.html` w folderze też ukrywa jego listę. Potem przejrzyj, co pokazywała lista, bo każdy mógł otworzyć każdy plik z niej.

Publikuj mapy źródeł tylko wtedy, gdy tego chcesz. Wyłącz je w budowaniu publicznej strony: w webpacku ustaw `devtool: false`, w Vite zostaw `build.sourcemap` wyłączone, a w esbuild pomiń `--sourcemap`. Jeśli mapy są potrzebne narzędziu, które zbiera błędy, wgraj je tam i nie wgrywaj plików `.map` na publiczny serwer: ustawienie `hidden` w Vite i webpacku usuwa tylko komentarz ze skryptu, a plik mapy nadal powstaje obok niego. Jeśli mapa była publiczna, sprawdź w niej klucze, hasła i adresy wewnętrzne i zmień te, które znajdziesz.

Publikuj opis API tylko wtedy, gdy tego chcesz: w FastAPI ustaw `openapi_url=None`, w Spring Boot ze springdoc ustaw `springdoc.api-docs.enabled=false`, a w ASP.NET Core wywołuj `MapOpenApi` tylko w środowisku deweloperskim, tak jak robi to szablon projektu. Jeśli API jest publiczne, sprawdź, czy jego opis wymienia tylko operacje przeznaczone dla wszystkich.

Trzymaj kopie zapasowe i zrzuty bazy danych poza publikowanym folderem, a serwer WWW strony Django albo Laravel kieruj na jej folder static albo `public`, nigdy na folder projektu z bazą danych. Jeśli dało się pobrać bazę danych, były w niej dane Twoich użytkowników: zmień hasła i klucze, które w niej były, i sprawdź, czy musisz powiadomić te osoby.

Zapisuj dzienniki poza publikowanym folderem: w WordPressie ustaw `WP_DEBUG_LOG` na ścieżkę poza stroną albo go wyłącz, a w PHP tak samo ustaw `error_log`. Aplikacja Laravel albo Symfony publikuje tylko swój folder `public`, nigdy folderu projektu, a profiler Symfony nigdy nie jest włączony na produkcji.

Dopuść `/server-status` i `/server-info` tylko z własnych adresów, usuń `phpinfo.php` i `info.php` z serwera i pozwól Spring Boot pokazywać tylko punkt końcowy health:

```properties
management.endpoints.web.exposure.include=health
```

Wyłącz tryb debugowania na każdym publicznym serwerze: w Django ustaw `DEBUG = False`, w Symfony `APP_ENV=prod` i `APP_DEBUG=0`, w Rails uruchom środowisko `production`, w Laravelu `APP_DEBUG=false`, a we Flasku nie uruchamiaj debugera Werkzeug. Nigdy nie wystawiaj serwera deweloperskiego Vite do sieci, publikuj folder, który zapisuje `vite build`.

Usuń wersję ze stron błędu: w nginx ustaw `server_tokens off`, w Apache `ServerSignature Off` albo `ServerTokens Prod`, w Tomcacie `showServerInfo="false"` w Error Report Valve, a w ASP.NET użyj własnych stron błędu. Samo ukrycie wersji niczego nie naprawia, więc aktualizuj też serwer.
