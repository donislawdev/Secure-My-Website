---
translatedFrom: 0ddda7f2ce9644dd0602193d8bc391c01a46e958
title: Permissions-Policy
linkTitle: Permissions-Policy
seoTitle: "Sprawdzenie Permissions-Policy: kamera, mikrofon i inne"
description: "Sprawdź nagłówek Permissions-Policy: z których funkcji przeglądarki, takich jak kamera, mikrofon i lokalizacja, mogą korzystać strona i osadzone witryny."
check: permissions
headers: ["Permissions-Policy"]
lead: "Permissions-Policy wyłącza funkcje przeglądarki, których strona nie potrzebuje, takie jak kamera, mikrofon albo lokalizacja, dla strony i dla każdej witryny, którą osadza."
sources:
  - "[W3C: Permissions Policy](https://www.w3.org/TR/permissions-policy/)"
  - "[MDN: Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## Przed czym chroni

Przeglądarki pytają odwiedzającego, zanim strona użyje kamery albo mikrofonu, więc nagłówek to dodatkowa ochrona, a nie jedyna. Pomaga, gdy osadzony widżet, reklama albo wstrzyknięty skrypt próbuje użyć funkcji, której sama strona nigdy nie potrzebuje. Funkcje wyłączone w nagłówku nie są w ogóle dostępne, więc odwiedzający nigdy nie dostaje pytania.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "pass" >}} | Nagłówek ogranicza, które witryny mogą używać funkcji sprawdzanych przez program. |
| {{< status "review" >}} | Pozwala dowolnej osadzonej witrynie (`*`) używać co najmniej jednej funkcji. |
| {{< status "review" >}} | Niektóre funkcje są zapisane tak, że program nie umie ich odczytać, występują w więcej niż jednym nagłówku albo nagłówek ma błąd składni lub jest za długi. |
| {{< status "info" >}} | Nie ma Permissions-Policy. Przeglądarki używają ustawień domyślnych. Dodanie nagłówka jest opcjonalne. |
| {{< status "info" >}} | Nagłówek nie wymienia żadnej z funkcji sprawdzanych przez program albo jest tylko `Permissions-Policy-Report-Only`, który niczego nie ogranicza. |
| {{< status "notApplicable" >}} | Odpowiedź nie jest stroną, tylko na przykład JSON albo obrazem. |

Ta kontrola nigdy nie mówi {{< program "status.warning" >}}: strona bez tego nagłówka nie jest niebezpieczna. Szczegóły techniczne pokazują tabelę potężnych funkcji, którym przygląda się program, takich jak kamera, mikrofon i lokalizacja, z tym, kto może używać każdej z nich.

## Co wysłać

Wyłącz to, czego strona nie używa:

```
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

`()` nie pozwala nikomu, `self` pozwala twojej witrynie, a lista taka jak `(self "https://maps.example.com")` pozwala wymienionym witrynom. Wymieniaj tylko te osadzone witryny, które naprawdę potrzebują danej funkcji.

Składnia nie jest taka jak w starszym nagłówku `Feature-Policy`. Jeśli twoja witryna nadal wysyła `Feature-Policy`, przenieś jego reguły tutaj, a potem go usuń: wskazuje go [kontrola przestarzałych nagłówków](/checks/outdated-headers).
