---
translatedFrom: e7fc2cd326af5b51f43bf0f75bbdf4096712da71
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
  - "[RFC 8996: TLS 1.0 i TLS 1.1 nie wolno używać](https://www.rfc-editor.org/rfc/rfc8996)"
  - "[OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)"
---

## Przed czym chroni

Na zwykłym HTTP każdy w tej samej sieci co odwiedzający, na przykład w publicznym Wi-Fi, może czytać i zmieniać to, co odwiedzający wysyła i dostaje: hasła, ciasteczka, samą stronę. HTTPS szyfruje połączenie i certyfikatem dowodzi, że odwiedzający rozmawia z twoim serwerem.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Strona ładuje się przez zwykłe HTTP. |
| {{< status "warning" >}} | Certyfikat zaraz wygaśnie. |
| {{< status "warning" >}} | Serwer nie wysyła certyfikatu pośredniego, którym podpisano jego certyfikat. System Twojego komputera znalazł brakujący, ale Firefox, Android, curl i wiele programów może go nie znaleźć i wtedy nie otworzy strony. |
| {{< status "review" >}} | Certyfikat powinien być już odnowiony, więc automatyczne odnawianie mogło przestać działać. |
| {{< status "review" >}} | Serwer nadal przyjmuje TLS 1.1 albo TLS 1.0 obok nowszych wersji. |
| {{< status "pass" >}} | Strona ładuje się przez HTTPS z ważnym certyfikatem. |
| {{< status "pass" >}} | Adres zaczyna się od `http://`, a witryna przenosi odwiedzającego na HTTPS na tym samym hoście. Wynik zaznacza, że pierwsze żądanie i tak poszło bez szyfrowania. |

Żeby sprawdzić, czy serwer nadal przyjmuje stary TLS, program otwiera połączenie, w którym proponuje tylko TLS 1.1 i 1.0, raz na host w badaniu, patrzy, którą wersję wybrał serwer, i je zamyka. Nie idzie nim żadne żądanie, a sama strona zawsze ładuje się przez TLS 1.2 albo 1.3.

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

Wyłącz stare wersje TLS, których przeglądarki przestały używać w 2020 roku:

```
ssl_protocols TLSv1.2 TLSv1.3;
```

Jeśli brakuje certyfikatu pośredniego, użyj pliku, w którym jest razem z Twoim certyfikatem. Urzędy certyfikacji często nazywają go `fullchain.pem` albo CA bundle.

## Witryna na localhost albo w sieci wewnętrznej

Witrynę na zwykłym HTTP też da się sprawdzić. Transport HTTPS jest wtedy {{< program "status.warning" >}}, co jest uczciwą odpowiedzią dla witryny, do której odwiedzający docierają przez sieć. Dla serwera deweloperskiego, którego używasz tylko ty, to oczekiwany wynik.
