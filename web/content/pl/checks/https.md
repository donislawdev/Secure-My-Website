---
translatedFrom: 9054db4117c19662c3e7c0905ccaf8d295ae446e
title: HTTPS i certyfikat
linkTitle: HTTPS
seoTitle: "Sprawdzenie HTTPS i certyfikatu TLS"
description: "Sprawdź, czy strona ładuje się przez HTTPS z ważnym certyfikatem, której wersji TLS używa i dlaczego strona na zwykłym HTTP to pierwsza rzecz do poprawy."
check: https
headers: ["HTTPS", "TLS"]
lead: "HTTPS szyfruje wszystko między przeglądarką a serwerem. Każda inna ochrona na tej stronie od niego zależy."
sources:
  - "[MDN: Transport Layer Security](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Transport_Layer_Security)"
  - "[Let's Encrypt: Getting started](https://letsencrypt.org/getting-started/)"
  - "[OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)"
---

## Przed czym chroni

Na zwykłym HTTP każdy w tej samej sieci co odwiedzający, na przykład w publicznym Wi-Fi, może czytać i zmieniać to, co odwiedzający wysyła i dostaje: hasła, ciasteczka, samą stronę. HTTPS szyfruje połączenie i certyfikatem dowodzi, że odwiedzający rozmawia z twoim serwerem.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Strona ładuje się przez zwykłe HTTP. |
| {{< status "pass" >}} | Strona ładuje się przez HTTPS z ważnym certyfikatem. |
| {{< status "pass" >}} | Adres zaczyna się od `http://`, a witryna przenosi odwiedzającego na HTTPS na tym samym hoście. Wynik zaznacza, że pierwsze żądanie i tak poszło bez szyfrowania. |

Program zawsze sprawdza certyfikaty i nie ma przełącznika, który to wyłącza. Certyfikat, któremu system nie ufa, który wygasł albo został wydany dla innej nazwy, zatrzymuje żądanie: adres nie dostaje wyniku, a komunikat mówi dlaczego. Szczegóły techniczne pokazują wersję TLS, wersję HTTP oraz nazwy i daty certyfikatu.

## Co zrobić

Serwuj każdą stronę przez HTTPS z ważnym certyfikatem, na przykład darmowym z [Let's Encrypt](https://letsencrypt.org/), i przekierowuj każdy adres `http://` na `https://`. Potem wysyłaj [Strict-Transport-Security](/checks/strict-transport-security), żeby przeglądarki w ogóle przestały próbować zwykłego HTTP.

W nginx blok serwera, który tylko przekierowuje, wygląda tak:

```
server {
    listen 80;
    server_name example.com;
    return 301 https://example.com$request_uri;
}
```

Używaj `https://` także we własnych linkach, zakładkach i klientach API, żeby nawet pierwsze żądanie było szyfrowane.

## Witryna na localhost albo w sieci wewnętrznej

Witrynę na zwykłym HTTP też da się sprawdzić. Transport HTTPS jest wtedy {{< program "status.warning" >}}, co jest uczciwą odpowiedzią dla witryny, do której odwiedzający docierają przez sieć. Dla serwera deweloperskiego, którego używasz tylko ty, to oczekiwany wynik.
