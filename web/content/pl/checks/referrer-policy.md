---
translatedFrom: bd278eea814901d2db487bbf1a4d645a6b15e928
title: Referrer-Policy
linkTitle: Referrer-Policy
seoTitle: "Sprawdzenie Referrer-Policy: co inne witryny widzą z adresów"
description: "Sprawdź nagłówek Referrer-Policy: ile z adresu strony widzą inne witryny, dlaczego unsafe-url ujawnia dane i jaką wartość wysłać."
check: referrer
headers: ["Referrer-Policy"]
lead: "Gdy odwiedzający klika link albo strona ładuje plik z innej witryny, przeglądarka mówi tej witrynie, skąd przyszedł odwiedzający. Referrer-Policy decyduje, ile powie."
sources:
  - "[W3C: Referrer Policy](https://www.w3.org/TR/referrer-policy/)"
  - "[MDN: Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## Przed czym chroni

Adres strony może zawierać więcej niż ścieżkę: wyszukiwaną frazę, numer zamówienia, token do resetu hasła albo adres e-mail po `?`. Wysłany do innych witryn trafia do ich logów i statystyk. Ścisła Referrer-Policy wysyła innym witrynom tylko twoją domenę.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | `unsafe-url`: pełny adres trafia do każdej innej witryny, nawet przez zwykłe HTTP. |
| {{< status "warning" >}} | `no-referrer-when-downgrade`: pełny adres trafia do każdej innej witryny na HTTPS. |
| {{< status "review" >}} | `origin` albo `origin-when-cross-origin`: twoja domena trafia nawet do witryn na zwykłym HTTP. |
| {{< status "review" >}} | Nagłówek jest wysłany więcej niż raz, nie ma wartości, którą rozpoznają przeglądarki, ma cudzysłowy albo wielkie litery, albo wymienia więcej niż 32 wartości. |
| {{< status "pass" >}} | `no-referrer`, `same-origin`, `strict-origin` albo `strict-origin-when-cross-origin`. |
| {{< status "info" >}} | Nie ma Referrer-Policy. Przeglądarki używają wtedy własnej wartości domyślnej, która wysyła innym witrynom tylko twoją domenę. |
| {{< status "notApplicable" >}} | Odpowiedź nie jest stroną, tylko na przykład JSON albo obrazem. |

Lista rozdzielona przecinkami jest dozwolona, więc wartość dla starszych przeglądarek może stać na początku. Przeglądarki używają ostatniej wartości, którą rozpoznają, i program też.

Strona może też ustawić politykę znacznikiem `<meta name="referrer" content="…">`. Przeglądarki używają go wtedy dla tej strony zamiast nagłówka, i program też, gdy może przeczytać HTML strony. Szczegóły techniczne pokazują politykę ustawioną znacznikiem.

## Co wysłać

```
Referrer-Policy: strict-origin-when-cross-origin
```

Twoja witryna nadal dostaje pełny adres, którego potrzebują statystyki na twoich stronach, a inne witryny widzą tylko `https://example.com/`. Jeśli inne witryny nie potrzebują niczego, wysyłaj `no-referrer`.

```
# nginx
add_header Referrer-Policy "strict-origin-when-cross-origin" always;

# Apache
Header always set Referrer-Policy "strict-origin-when-cross-origin"
```

Tak czy inaczej, nie umieszczaj danych osobowych w adresach. Polityka ogranicza to, co trafia do innych witryn, a nie to, co zostaje w twoich logach i w historii przeglądarki.
