---
translatedFrom: 57e44160490bc44e18e7f0f598320a813757e9b8
title: "Ujawnianie oprogramowania: Server i X-Powered-By"
linkTitle: Ujawnianie oprogramowania
seoTitle: "Sprawdzenie Server i X-Powered-By: ujawniona wersja"
description: "Sprawdź, czy nagłówki takie jak Server i X-Powered-By nazywają oprogramowanie serwera i jego wersję, i jak wyłączyć wersję w nginx, Apache i PHP."
check: disclosure
headers: ["Server", "X-Powered-By"]
lead: "Wiele serwerów i frameworków ogłasza swoją nazwę i wersję w każdej odpowiedzi. Wersja pomaga atakującemu wyszukać znane błędy, a nikomu innemu nie jest potrzebna."
sources:
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: Server](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Server)"
  - "[nginx: server_tokens](https://nginx.org/en/docs/http/ngx_http_core_module.html#server_tokens)"
  - "[Apache: ServerTokens](https://httpd.apache.org/docs/current/mod/core.html#servertokens)"
---

## Na co patrzy program

Na nagłówki, które nazywają oprogramowanie serwera, takie jak `Server`, `X-Powered-By`, `X-AspNet-Version` i `X-Generator`, z listy nagłówków do usunięcia, którą prowadzi [OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/). A także na znacznik `<meta name="generator">`, który wiele systemów zarządzania treścią wstawia do strony, na przykład `WordPress 6.1`.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "review" >}} | Nagłówek albo znacznik generator pokazuje wersję oprogramowania, na przykład `nginx/1.18.0`. To nie dowodzi błędu, bo aktualizacje często zachowują numer. |
| {{< status "info" >}} | Nagłówek albo znacznik generator nazywa oprogramowanie, na przykład serwer WWW, CDN albo CMS, bez wersji. To częste i niewiele zdradza. |
| {{< status "pass" >}} | Żaden nagłówek ani znacznik generator nie nazywa oprogramowania ani jego wersji. |

Ta kontrola nigdy nie mówi {{< program "status.warning" >}}. Ukrycie wersji nie naprawia przestarzałego serwera, tylko utrudnia dostrzeżenie tego z zewnątrz. Tak czy inaczej aktualizuj oprogramowanie.

## Co zrobić

Wyłącz szczegóły wersji tam, gdzie nagłówek jest dodawany:

```
# nginx
server_tokens off;

# Apache
ServerTokens Prod
ServerSignature Off

# PHP, in php.ini
expose_php = Off
```

Znacznik generator pochodzi z systemu zarządzania treścią albo z jego motywu, który zwykle ma ustawienie, żeby go pominąć. W WordPressie robi to `remove_action('wp_head', 'wp_generator');` w motywie.

Nagłówek może też usunąć proxy albo CDN. Strony błędów często pochodzą z innej części serwera, więc sprawdź adres, który zwraca błąd, na przykład stronę, która nie istnieje.
