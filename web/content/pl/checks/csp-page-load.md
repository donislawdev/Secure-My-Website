---
translatedFrom: 94b8fc8af02be764017520ff2e0c3752ec2fc53c
title: CSP a to, co ładuje strona
linkTitle: CSP a ładowanie strony
seoTitle: "Czy moje CSP zepsuje stronę? Porównanie ze skryptami strony"
description: "Sprawdź, czy Content-Security-Policy blokuje skrypty albo style, które ładuje sama strona, i czy polityka Report-Only zablokuje je po wymuszeniu."
check: cspload
headers: ["Content-Security-Policy", "Content-Security-Policy-Report-Only"]
lead: "Content-Security-Policy zbyt surowa dla strony psuje ją po cichu: przeglądarka pomija skrypt i zapisuje to w konsoli, której nikt nie otwiera. Ta kontrola zadaje to pytanie, zanim zrobią to odwiedzający."
sources:
  - "[W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)"
  - "[MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)"
  - "[MDN: Content-Security-Policy-Report-Only](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy-Report-Only)"
---

## Co sprawdza program

Każdy skrypt i arkusz stylów w HTML strony, z jego adresem albo kodem zapisanym w stronie, i z jego `nonce`. Każdy porównuje z każdą polityką tak, jak robi to przeglądarka przed pobraniem: `script-src-elem`, `script-src` albo `default-src` dla skryptów, tak samo dla stylów, z hostami, schematami, `'self'`, `nonce`, `'strict-dynamic'`, `'unsafe-inline'` i `upgrade-insecure-requests`. Polityka w znaczniku `<meta>` obejmuje tylko to, co jest za nią w stronie.

Nie sprawdza: atrybutów zdarzeń, takich jak `onclick`, atrybutów `style` i skryptów dodawanych przez inne skrypty. Hashy kodu zapisanego w stronie nie liczy, więc odpowiedź, która od nich zależy, nazywa niepewną, nigdy zablokowaną.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Wymuszana polityka blokuje skrypt albo arkusz stylów, który ładuje strona. |
| {{< status "review" >}} | Dziś nic nie jest blokowane, ale `Content-Security-Policy-Report-Only` zablokuje coś po wymuszeniu. |
| {{< status "info" >}} | Odpowiedź zależy od hasha, polityki nie dało się pewnie odczytać albo udało się przeczytać tylko część strony. |
| {{< status "pass" >}} | Polityka przepuszcza każdy skrypt i arkusz stylów z HTML strony. |
| {{< status "notApplicable" >}} | Strona nie ma CSP albo jej HTML nie dał się przeczytać. |

Szczegóły techniczne wymieniają pierwsze zablokowane adresy i każde źródło, z którego strona ładuje skrypty i style. Od tej listy zaczyna się nową politykę.

## Jak z tego korzystać

Napisz politykę najpierw jako `Content-Security-Policy-Report-Only` i uruchom kontrolę. Gdy powie, że nic nie byłoby blokowane, otwórz stronę w przeglądarce z narzędziami deweloperskimi, żeby złapać to, co skrypty dodają później, a potem wyślij tę samą wartość jako `Content-Security-Policy`.
