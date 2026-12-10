---
translatedFrom: f734470dcaf1865012f68625229c3997b33f17ea
title: Integralność zewnętrznego kodu (SRI)
linkTitle: Subresource Integrity
seoTitle: "Sprawdzenie Subresource Integrity: integrity, crossorigin i Integrity-Policy"
description: "Sprawdź, czy skrypty i style z innych hostów mają hash integrity z crossorigin oraz co zablokowałaby na stronie polityka Integrity-Policy."
check: integrity
headers: ["Integrity-Policy", "Integrity-Policy-Report-Only"]
lead: "Skrypt z CDN działa z tą samą mocą co Twój własny kod. Hash integrity sprawia, że przeglądarka go odrzuci, jeśli plik kiedykolwiek się zmieni."
sources:
  - "[W3C: Subresource Integrity](https://w3c.github.io/webappsec-subresource-integrity/)"
  - "[MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity)"
  - "[MDN: Integrity-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy)"
---

## Przed czym chroni

Jeśli ktoś włamie się na hosta biblioteki albo plik pod tym samym adresem się zmieni, każda strona, która go ładuje, uruchomi nowy kod. Z `integrity` przeglądarka porównuje plik z hashem zapisanym w stronie i odrzuca plik, który się różni. Nagłówek `Integrity-Policy` idzie dalej: przeglądarki, które go znają, odrzucają każdy skrypt albo arkusz stylów objętego rodzaju bez sprawdzanego hasha.

## Co sprawdza program

Skrypty i arkusze stylów w HTML strony, z ich atrybutami `integrity` i `crossorigin`, oraz nagłówki `Integrity-Policy` i `Integrity-Policy-Report-Only`. Samych plików program nie pobiera, więc nie wie, czy hash się zgadza.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | `Integrity-Policy` blokuje skrypt albo arkusz stylów strony albo plik z innego hosta ma `integrity` bez `crossorigin`, więc przeglądarki go odrzucają. |
| {{< status "review" >}} | `Integrity-Policy-Report-Only` zablokowałaby część strony albo pliki z innych hostów ładują się bez `integrity`. |
| {{< status "info" >}} | Udało się przeczytać tylko część strony. |
| {{< status "pass" >}} | Każdy skrypt i arkusz stylów z innego hosta ma `integrity`. |
| {{< status "notApplicable" >}} | Strona nie ładuje skryptów ani stylów z innych hostów albo jej HTML nie dał się przeczytać. |

Przy `Integrity-Policy` także pliki z Twojej własnej strony potrzebują `integrity` i `crossorigin`, bo przeglądarka sprawdza każde żądanie objętego rodzaju.

## Co wysłać

```html
<script src="https://cdn.example.net/lib-4.2.0.min.js"
        integrity="sha384-…"
        crossorigin="anonymous"></script>
```

Hash weź z dokumentacji biblioteki albo policz go poleceniem `openssl dgst -sha384 -binary lib.js | openssl base64 -A`. W adresie podaj dokładną wersję, bo plik, którego treść się zmienia, nie utrzyma hasha.

Żeby wymagać hashy, wypróbuj politykę najpierw w trybie tylko raportowania:

```
Integrity-Policy-Report-Only: blocked-destinations=(script), endpoints=(integrity)
Reporting-Endpoints: integrity="https://example.com/reports"
```
