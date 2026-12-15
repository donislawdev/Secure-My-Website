---
translatedFrom: d6961c3932181f06f2940ca4208d9b88cba9255a
title: Odsłonięte pliki
linkTitle: Odsłonięte pliki
seoTitle: "Odsłonięte pliki: /.env, /.git i phpinfo na Twojej stronie"
description: "Sprawdź, czy ze strony da się pobrać /.env, folder .git, .htpasswd, phpinfo.php albo inne pliki, które nigdy nie powinny być publiczne."
check: exposedfiles
headers: ["/.env", "/.git/HEAD", "/phpinfo.php"]
lead: "Plik zostawiony w publikowanym folderze, na przykład .env albo folder .git, oddaje Twoje hasła albo kod źródłowy każdemu, kto poprosi o niego po nazwie."
sources:
  - "[OWASP Web Security Testing Guide: Review Old Backup and Unreferenced Files](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information/)"
  - "[Git: repository layout](https://git-scm.com/docs/gitrepository-layout)"
  - "[Apache: mod_status](https://httpd.apache.org/docs/2.4/mod/mod_status.html)"
---

## Co to jest

Serwer WWW publikuje folder i każdy, kto zna nazwę pliku, może pobrać wszystko, co w nim zostało. Niektóre nazwy zna każdy: pliki `.env` z hasłami i kluczami, folder `.git` repozytorium, `.htpasswd` ze skrótami haseł, strona stanu Apache i `phpinfo.php`. Automatyczne skanery pytają o nie każdą stronę, na którą trafią.

## Co sprawdza program

Tylko po włączeniu: w oknie zaznacz {{< program "exposedFiles.option" >}} przy {{< program "check.exposedfiles" >}}, a w wierszu poleceń dodaj `--exposed-files`. Ta opcja nigdy nie zapisuje się w projekcie, więc zapisane badanie nie uruchomi jej samo.

Raz na każdą stronę badania program pyta o tych dziewięć ścieżek, w tej kolejności: `/.env`, `/.git/HEAD`, `/.git/config`, `/.htpasswd`, `/.hg/requires`, `/.svn/wc.db`, `/server-status`, `/phpinfo.php` i `/.DS_Store`. Każde to jedno `GET` bez Twojego tokena i ciasteczek, a przekierowanie nie jest wykonywane. Z każdej odpowiedzi czyta najwyżej 8 KB i porównuje początek z tym, jak wygląda ten plik, na przykład `ref: refs/` w `.git/HEAD`, więc strona, którą Twoja witryna pokazuje pod każdym adresem, się nie liczy. Raport zachowuje tylko to, które pliki dało się pobrać, nigdy ich treść. Po odpowiedzi 429 albo zapytaniu bez odpowiedzi o pozostałe pliki nie pyta, a wynik to mówi.

Atakujący pytają o te same pliki, więc narzędzia ochronne strony mogą na jakiś czas zablokować Twój adres. Włączaj tylko dla stron, które możesz testować.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Da się pobrać `/.env` albo `/.htpasswd`, pliki repozytorium Git, Mercurial albo Subversion, stronę stanu Apache albo `phpinfo.php`. |
| {{< status "review" >}} | Da się pobrać `/.DS_Store`. Zawiera nazwy plików w swoim folderze. |
| {{< status "info" >}} | Żadnego pliku z listy nie dało się pobrać, ale nie o każdy program zapytał, bo strona poprosiła o zwolnienie albo przestała odpowiadać. |
| {{< status "pass" >}} | Żadnego z dziewięciu plików nie dało się pobrać. Pliki o innych nazwach nadal mogą być dostępne. |
| {{< status "notApplicable" >}} | Szukanie odsłoniętych plików nie było włączone w tym badaniu. |

## Co zrobić

Publikuj tylko to, czego strona potrzebuje: zbuduj albo skopiuj ją do osobnego folderu, bez `.git`, `.env` i innych plików roboczych. Potem zablokuj każdą ścieżkę zaczynającą się od kropki z wyjątkiem `/.well-known/`, której używają security.txt i certyfikaty. W nginx:

```nginx
location ~ /\.(?!well-known/) {
    deny all;
}
```

W Apache:

```apache
<LocationMatch "/\.(?!well-known/)">
    Require all denied
</LocationMatch>
```

Jeśli dało się pobrać plik z hasłami albo kluczami, zmień każde hasło i klucz, które w nim były. Usunięcie pliku nie cofa kopii, którą ktoś już zrobił. Dopuść `/server-status` tylko z własnych adresów i usuń `phpinfo.php` z serwera.
