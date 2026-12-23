---
translatedFrom: cb5d4cb33c9fb47295ebc1156b2d94d6d9d7da5a
title: Przekierowanie z HTTP na HTTPS
linkTitle: Przekierowanie z HTTP na HTTPS
seoTitle: "Przekierowanie z HTTP na HTTPS: port 80 i pierwszy krok"
description: "Sprawdź, co robi http:// Twojej strony: czy port 80 od razu przenosi odwiedzających na HTTPS na tym samym hoście, czy podaje stronę bez szyfrowania."
check: redirect
headers: ["Location"]
lead: "Ludzie wciąż wpisują adresy bez https://, a stare linki wciąż prowadzą na http://. To, co Twoja strona tam odpowie, decyduje, czy ta pierwsza wizyta zostanie bez szyfrowania."
sources:
  - "[RFC 6797: HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)"
  - "[Lista preload HSTS: wymagania](https://hstspreload.org/)"
  - "[MDN: Redirections in HTTP](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Redirections)"
---

## Przed czym chroni

Żądanie do `http://` idzie bez szyfrowania, więc każdy w tej samej sieci może je przeczytać i odpowiedzieć zamiast strony. Przekierowanie nie zabezpieczy tego pierwszego żądania, ale ogranicza je do jednego: przeglądarka od razu przechodzi na HTTPS, a od tej pory trzyma ją tam HSTS.

## Co sprawdza program

Dla adresu `https://` program wysyła jedno żądanie do `http://` tego samego hosta, na port 80 i ścieżkę `/`, raz na host w badaniu i nigdy z tokenem. Idzie za przekierowaniami tylko na tym hoście i zapisuje każdy adres po drodze bez części po `?`.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | `http://` odpowiada stroną i nie przenosi odwiedzających na HTTPS. |
| {{< status "review" >}} | HTTPS pojawia się dopiero po kolejnym nieszyfrowanym kroku, pierwszy krok prowadzi na inny host albo przekierowania nie dało się przejść do końca. |
| {{< status "review" >}} | `http://` odpowiada błędem, na przykład 403. Niektóre strony odmawiają programom, a przeglądarki przekierowują, więc otwórz adres w przeglądarce, żeby zobaczyć, co dostają odwiedzający. |
| {{< status "pass" >}} | Pierwsza odpowiedź przenosi na HTTPS na tym samym hoście albo na porcie 80 nic nie odpowiada. |
| {{< status "info" >}} | Port 80 nie odpowiedział na czas albo przyjmuje połączenie i zamyka je bez odpowiedzi. |
| {{< status "notApplicable" >}} | Wpisano adres `http://`, który ocenia transport HTTPS, albo to badanie nie sprawdzało `http://`. |

Lista preload HSTS wymaga tego samego: pierwsze przekierowanie z `http://` musi prowadzić na HTTPS na tym samym hoście. Kontrola HSTS korzysta z tego wyniku przy gotowości do listy preload.

## Co wysłać

Na każde żądanie na porcie 80 odpowiadaj stałym przekierowaniem na ten sam adres przez HTTPS:

```
# nginx
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

# Apache
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
```

`www.example.com` przekieruj najpierw na `https://www.example.com/`, a dopiero potem, już przez HTTPS, na `https://example.com/`, jeśli to jego używasz. Skok na inny host w pierwszym kroku pomija HSTS tego hosta.
