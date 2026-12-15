---
translatedFrom: b5a0783a5d7f63100ed7171a36eb46a797261aff
title: Odsłonięte pliki
linkTitle: Odsłonięte pliki
seoTitle: "Odsłonięte pliki: /.env, /.git i phpinfo na Twojej stronie"
description: "Sprawdź, czy ze strony da się pobrać /.env, folder .git, kopie ustawień WordPressa, Joomli lub Drupala, dzienniki błędów albo inne prywatne pliki."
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
  - "[WordPress: Debugging in WordPress](https://developer.wordpress.org/advanced-administration/debug/debug-wordpress/)"
---

## Co to jest

Serwer WWW publikuje folder i każdy, kto zna nazwę pliku, może pobrać wszystko, co w nim zostało. Niektóre nazwy zna każdy: pliki `.env` z hasłami i kluczami, folder `.git` repozytorium, `.htpasswd` ze skrótami haseł, kopia `wp-config.php`, `configuration.php` albo `settings.php` zostawiona przez edytor, klucze AWS albo SSH, dzienniki błędów PHP i Laravela oraz strony takie jak profiler Symfony, `phpinfo.php` albo punkty końcowe aplikacji Spring Boot. Automatyczne skanery pytają o nie każdą stronę, na którą trafią.

## Co sprawdza program

Tylko po włączeniu: w oknie zaznacz {{< program "exposedFiles.option" >}} przy {{< program "check.exposedfiles" >}}, a w wierszu poleceń dodaj `--exposed-files`. Ta opcja nigdy nie zapisuje się w projekcie, więc zapisane badanie nie uruchomi jej samo.

Raz na każdą stronę badania program pyta o te ścieżki ({{< fact "exposedFiles" >}}), w tej kolejności, najpierw pliki, w których najczęściej zostają hasła:

{{< fact-list "exposedFiles" >}}

Każde to jedno `GET` bez Twojego tokena i ciasteczek, a przekierowanie nie jest wykonywane. Z każdej odpowiedzi czyta najwyżej 8 KB i porównuje początek z tym, jak wygląda ten plik, na przykład `ref: refs/` w `.git/HEAD` albo `DB_PASSWORD` w kopii `wp-config.php`, więc strona, którą Twoja witryna pokazuje pod każdym adresem, się nie liczy. W Spring Boot pyta o listę punktów końcowych, `/actuator`, a nigdy o sam zrzut pamięci, bo prośba o niego każe serwerowi zapisać zrzut całej pamięci. Raport zachowuje tylko to, które pliki dało się pobrać, nigdy ich treść. Po odpowiedzi 429 albo zapytaniu bez odpowiedzi o pozostałe pliki nie pyta, a wynik to mówi.

Atakujący pytają o te same pliki, więc narzędzia ochronne strony mogą na jakiś czas zablokować Twój adres. Włączaj tylko dla stron, które możesz testować.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Da się pobrać plik albo stronę z hasłami lub kluczami, na przykład `.env`, kopię ustawień WordPressa, Joomli albo Drupala, klucz SSH albo profiler Symfony, pliki repozytorium Git, Mercurial albo Subversion, dziennik błędów albo stronę lub plik ze szczegółami serwera, na przykład `phpinfo.php` albo `docker-compose.yml`. |
| {{< status "review" >}} | Da się pobrać `/.DS_Store`. Zawiera nazwy plików w swoim folderze. |
| {{< status "info" >}} | Żadnego pliku z listy nie dało się pobrać, ale nie o każdy program zapytał, bo strona poprosiła o zwolnienie albo przestała odpowiadać. |
| {{< status "pass" >}} | Żadnego pliku z listy ({{< fact "exposedFiles" >}}) nie dało się pobrać. Pliki o innych nazwach nadal mogą być dostępne. |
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

Zapisuj dzienniki poza publikowanym folderem: w WordPressie ustaw `WP_DEBUG_LOG` na ścieżkę poza stroną albo go wyłącz, a w PHP tak samo ustaw `error_log`. Aplikacja Laravel albo Symfony publikuje tylko swój folder `public`, nigdy folderu projektu, a profiler Symfony nigdy nie jest włączony na produkcji.

Dopuść `/server-status` i `/server-info` tylko z własnych adresów, usuń `phpinfo.php` i `info.php` z serwera i pozwól Spring Boot pokazywać tylko punkt końcowy health:

```properties
management.endpoints.web.exposure.include=health
```
