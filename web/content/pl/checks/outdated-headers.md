---
translatedFrom: 75f10482839673cc402cc337e6d9524fe218273e
title: "Przestarzałe nagłówki: X-XSS-Protection, Expect-CT i inne"
linkTitle: Przestarzałe nagłówki
seoTitle: "X-XSS-Protection, Expect-CT, HPKP: przestarzałe nagłówki"
description: "Sprawdź nagłówki bezpieczeństwa, których przeglądarki już nie używają: X-XSS-Protection, Expect-CT, Public-Key-Pins i Feature-Policy, i co wysłać zamiast nich."
check: legacy
headers: ["X-XSS-Protection", "Expect-CT", "Public-Key-Pins", "Feature-Policy"]
lead: "Przeglądarki porzuciły niektóre nagłówki bezpieczeństwa lata temu. Dziś niczego nie chronią, a jeden z nich mógł nawet zostać obrócony przeciwko stronie w starszych przeglądarkach."
sources:
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: X-XSS-Protection](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-XSS-Protection)"
  - "[MDN: Expect-CT](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Expect-CT)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## Nagłówki

- **X-XSS-Protection** włączał w starych przeglądarkach filtr, który próbował wykrywać wstrzyknięte skrypty. Obecne przeglądarki go usunęły, a sam filtr dało się wykorzystać do ukrycia części strony albo wyprowadzenia danych.
- **Expect-CT** prosił przeglądarki o sprawdzanie Certificate Transparency. Przeglądarki robią to teraz dla każdego certyfikatu.
- **Public-Key-Pins** i **Public-Key-Pins-Report-Only** przypinały klucze witryny. Pomyłka mogła odciąć odwiedzających na miesiące, a przeglądarki go porzuciły.
- **Feature-Policy** zmienił nazwę na [Permissions-Policy](/checks/permissions-policy), z nową składnią.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "review" >}} | `X-XSS-Protection` włącza stary filtr, na przykład `1; mode=block`, albo nie da się go odczytać. |
| {{< status "info" >}} | Odpowiedź wysyła inne nagłówki, których przeglądarki już nie używają. Nie szkodzą i niczego nie chronią. Szczegóły techniczne je wymieniają. |
| {{< status "pass" >}} | Brak przestarzałego nagłówka bezpieczeństwa albo tylko `X-XSS-Protection: 0`, który wyłącza filtr, tak jak się zaleca. |

Ta kontrola nigdy nie mówi {{< program "status.warning" >}}. Wartości tych nagłówków nie są zapisywane w raportach.

## Co zrobić

Ustaw `X-XSS-Protection` na `0` albo go usuń, a stronę chroń zamiast tego przez [Content-Security-Policy](/checks/content-security-policy). Usuń `Expect-CT` i `Public-Key-Pins`. Jeśli odpowiedź wysyła `Feature-Policy`, najpierw przenieś jego reguły do `Permissions-Policy`, a potem go usuń.

Te nagłówki często dodaje stary szablon konfiguracji albo wtyczka bezpieczeństwa. Szukaj ich w serwerze, w proxy i w aplikacji, bo każde z nich może dodać nagłówek.
