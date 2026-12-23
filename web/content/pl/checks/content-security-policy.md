---
translatedFrom: ede6c5c08f7425bd1e4a355c170baf0d86cff570
title: Content-Security-Policy (CSP)
linkTitle: Content-Security-Policy
seoTitle: "Sprawdzenie CSP: czy Content-Security-Policy blokuje skrypt?"
description: "Sprawdź, czy Content-Security-Policy zatrzyma wstrzyknięty skrypt: script-src, default-src, unsafe-inline, unsafe-eval, nonce, hashe i Report-Only."
check: csp
headers: ["Content-Security-Policy"]
lead: "Content-Security-Policy mówi przeglądarce, które skrypty strona może uruchomić. Dobra polityka zatrzyma skrypt, który atakującemu uda się wstrzyknąć. Luźna tylko wygląda na ochronę."
sources:
  - "[W3C: Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)"
  - "[MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy)"
  - "[OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)"
  - "[web.dev: Mitigate cross-site scripting with a strict CSP](https://web.dev/articles/strict-csp)"
---

## Przed czym chroni

Cross-site scripting zdarza się, gdy atakujący umieści skrypt na twojej stronie, przez komentarz, pole wyszukiwania albo parametr, który strona wypisuje bez zabezpieczenia znaków. Bez CSP przeglądarka uruchamia go jak twój własny kod: może czytać, co wpisuje odwiedzający, i działać w jego imieniu. CSP, która ogranicza skrypty, sprawia, że przeglądarka odrzuca kod spoza miejsc, na które pozwalasz.

## Co mówi program

Kontrola ocenia, czy polityka zatrzyma wstrzyknięty skrypt. Inne dyrektywy, takie jak `img-src` albo `style-src`, są pokazane w szczegółach technicznych, ale nie zmieniają wyniku.

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Nie ma Content-Security-Policy albo jest tylko `Content-Security-Policy-Report-Only`, która zgłasza i niczego nie blokuje. |
| {{< status "warning" >}} | Polityka jest pusta albo nie ma `script-src` ani `default-src`, więc nie ogranicza skryptów. |
| {{< status "warning" >}} | Pozwala na `'unsafe-inline'` bez nonce ani hasha, samo albo z `'unsafe-eval'`. |
| {{< status "warning" >}} | Pozwala ładować skrypty skądkolwiek: `*`, `http:`, `https:` albo `data:`. |
| {{< status "warning" >}} | Strona wysłała ten sam nonce w więcej niż jednej odpowiedzi. Kto raz go odczyta, może dopisać go do wstrzykniętego skryptu. |
| {{< status "review" >}} | Pozwala na `'unsafe-eval'`, więc skrypty mogą zamieniać tekst w kod. |
| {{< status "review" >}} | Ogranicza tylko niektóre rodzaje skryptów, na przykład `script-src-elem`, i nie ma `script-src` ani `default-src` dla reszty. |
| {{< status "review" >}} | Ufa skryptom po nonce albo po hashu z `'strict-dynamic'` i nie ma `base-uri`, więc wstrzyknięty znacznik `<base>` może sprawić, że strona załaduje własne skrypty z innej witryny. |
| {{< status "review" >}} | Polityka używa składni, której program nie umie odczytać, albo jest za długa, żeby ją odczytać. |
| {{< status "pass" >}} | Ogranicza, skąd pochodzą skrypty, i nie pozwala ani na skrypty wbudowane, ani na `'unsafe-eval'`. |
| {{< status "notApplicable" >}} | Odpowiedź nie jest stroną, tylko na przykład JSON albo obrazem. |

Gdy strona wysyła więcej niż jedną politykę, przeglądarki stosują wszystkie, więc skrypt musi przejść każdą z nich. Program ocenia, na co pozwalają one razem.

Szczegóły techniczne pokazują każdą politykę w osobnej tabeli: każdą dyrektywę, jej źródła i objaśnienia słów kluczowych, takich jak `'strict-dynamic'`, `'unsafe-hashes'`, `'wasm-unsafe-eval'`, nonce i hashe. Polityka Report-Only jest pokazana osobno od egzekwowanej.

Program dostaje stronę więcej niż raz, gdy [pyta tak jak inne witryny](/checks/cors), i porównuje nonce z tych odpowiedzi. Powtórzony nonce często oznacza, że stronę przechowuje pamięć podręczna albo CDN. Tych wartości program nigdy nie zapisuje.

## Co wysłać

Polityka, która ogranicza skrypty do twojej witryny:

```
Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'none'
```

Jeśli strona ma skrypty wbudowane, przenieś je do plików albo oznacz każdy nonce, który zmienia się w każdej odpowiedzi, i pozwól tym skryptom ładować resztę:

```
Content-Security-Policy: script-src 'nonce-R4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

`object-src 'none'` zatrzymuje wtyczki, a `base-uri 'none'` nie pozwala wstrzykniętemu znacznikowi `<base>` przenieść każdego skryptu o adresie względnym na inną witrynę.

## Zmiana bez psucia strony

Ścisła polityka może zablokować skrypty, których strona potrzebuje. Najpierw wyślij nową politykę jako `Content-Security-Policy-Report-Only`, obserwuj konsolę przeglądarki albo zgłoszenia i przejdź na `Content-Security-Policy`, gdy nic, czego strona potrzebuje, nie jest już zgłaszane. Program pokazuje też politykę Report-Only i mówi, że niczego ona nie blokuje.

## Częste błędy

- `'unsafe-inline'` w `script-src`. Pozwala uruchomić każdy skrypt wbudowany, także wstrzyknięty. Nonce albo hash na tej samej liście sprawia, że przeglądarki pomijają `'unsafe-inline'`.
- `https:` albo `*` w `script-src`. Wstrzyknięty znacznik skryptu nadal może załadować kod z dowolnej witryny.
- Dwie polityki z dwóch miejsc, na przykład z serwera i z aplikacji. Przeglądarki egzekwują obie, więc skrypt musi przejść każdą z nich.
- `frame-ancestors`, `report-uri` albo `sandbox` w polityce w znaczniku `<meta>`. Przeglądarki pomijają tam wszystkie trzy, więc wysyłaj je w nagłówku. Program czyta oba miejsca.
