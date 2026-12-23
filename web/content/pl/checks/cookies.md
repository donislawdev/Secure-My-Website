---
translatedFrom: 5254ef8b7552411c41459e3271aac19673793ba9
title: "Ciasteczka: Secure, HttpOnly i SameSite"
linkTitle: Ciasteczka
seoTitle: "Bezpieczne ciasteczka: Secure, HttpOnly i SameSite"
description: "Sprawdź każde ciasteczko strony: Secure, HttpOnly, SameSite, Domain, czas życia i przedrostki __Host- oraz które ciasteczka odrzucają przeglądarki."
check: cookies
headers: ["Set-Cookie"]
lead: "Ciasteczko sesji to klucz do zalogowanego konta. Jego atrybuty decydują, czy może podróżować bez szyfrowania, czy może je odczytać skrypt i czy idzie razem z żądaniami z innych witryn."
sources:
  - "[RFC 6265: HTTP State Management Mechanism](https://www.rfc-editor.org/rfc/rfc6265)"
  - "[MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)"
  - "[OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)"
---

## Co robią atrybuty

- **Secure** wysyła ciasteczko tylko przez HTTPS, więc nikt w sieci nie może go odczytać.
- **HttpOnly** ukrywa je przed skryptami, więc wstrzyknięty skrypt nie może go ukraść.
- **SameSite** pomija je w większości żądań, które rozpoczynają inne witryny, co blokuje wiele ataków cross-site request forgery. Robią to `Lax` i `Strict`, a `None` wysyła je wszędzie i wymaga `Secure`.
- **Domain** dzieli je z każdą subdomeną. Bez niego ciasteczko zostaje na hoście, który je ustawił.
- Przedrostek **`__Host-`** sprawia, że przeglądarki wymagają `Secure`, `Path=/` i braku `Domain`. W Chrome i Firefoksie **`__Host-Http-`** wymaga także `HttpOnly`.

## Co mówi program

Kontrola czyta każde ciasteczko ustawiane przez odpowiedzi, także te z przekierowań po drodze do strony. Wartości ciasteczek nigdy nie są zapisywane, tylko nazwy, domeny i atrybuty.

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Przeglądarki odrzucają co najmniej jedno ciasteczko z powodu złego atrybutu, na przykład `SameSite=None` bez `Secure`, więc witryna nie dostaje ciasteczka, które ustawiła. |
| {{< status "warning" >}} | Co najmniej jedno ciasteczko nie ma `Secure`, więc może podróżować przez zwykłe HTTP. |
| {{< status "warning" >}} | Skrypty mogą odczytać ciasteczko, które utrzymuje zalogowanie, bo nie ma ono `HttpOnly`. Program poznaje takie ciasteczka po nazwach, które nadają im popularne frameworki, na przykład `PHPSESSID`, `JSESSIONID` albo `connect.sid`. |
| {{< status "review" >}} | Niektóre ciasteczka mogą odczytać skrypty (brak `HttpOnly`), idą z żądaniami z innych witryn (brak `SameSite`) albo są dzielone z subdomenami (`Domain`). To, czy ma to znaczenie, zależy od tego, do czego służy każde ciasteczko. |
| {{< status "pass" >}} | Każde ciasteczko ma `Secure`, `HttpOnly`, `SameSite` i zostaje na swoim hoście. |
| {{< status "info" >}} | Odpowiedzi tylko usuwają ciasteczka i nie ustawiają nowych. |
| {{< status "notApplicable" >}} | Strona nie ustawia ciasteczek. |

Szczegóły techniczne pokazują każde ciasteczko z atrybutami, czasem życia i powodem, dla którego przeglądarka je odrzuca.

## Co wysłać

Ciasteczko sesji:

```
Set-Cookie: __Host-session=…; Path=/; Secure; HttpOnly; SameSite=Lax
```

Ustawiaj `Secure`, `HttpOnly` i `SameSite` w nowych ciasteczkach. Pomijaj `HttpOnly` tylko w ciasteczku, którego naprawdę potrzebuje skrypt, a `Domain` tylko wtedy, gdy subdomeny muszą je dzielić. Używaj `SameSite=None` tylko wtedy, gdy inna witryna musi wysłać ciasteczko, i zawsze z `Secure`.

## Ciasteczka, których nie widzi

Program nie wysyła ciasteczek i nie uruchamia JavaScriptu, więc widzi tylko ciasteczka z odpowiedzi, które dostaje. Ciasteczko sesji często ustawia strona, na którą trafia się po zalogowaniu, a ciasteczko ustawiane przez skrypt nigdy nie pojawia się w nagłówku. Sprawdź też stronę logowania i strony za nią.
