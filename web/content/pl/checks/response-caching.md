---
translatedFrom: dcdaa807c1af74beffeeeaeaa18ff18312ea0758
title: "Pamięć podręczna odpowiedzi: Cache-Control dla danych prywatnych"
linkTitle: Pamięć podręczna odpowiedzi
seoTitle: "Cache-Control dla odpowiedzi prywatnych i ciasteczek"
description: "Sprawdź, czy CDN albo przeglądarka mogą zachować prywatną odpowiedź albo odpowiedź ustawiającą ciasteczko, i kiedy wysłać Cache-Control: no-store albo private."
check: cache
headers: ["Cache-Control"]
lead: "Pamięć współdzielona, na przykład CDN, może oddać odpowiedź jednego użytkownika następnemu. Dla strony publicznej to w porządku, dla strony po zalogowaniu to wyciek."
sources:
  - "[RFC 9111: HTTP Caching](https://www.rfc-editor.org/rfc/rfc9111)"
  - "[MDN: Cache-Control](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)"
  - "[OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)"
---

## Przed czym chroni

`Cache-Control` i nagłówki wokół niego decydują, kto może zachować kopię odpowiedzi: nikt, tylko przeglądarka odwiedzającego albo pamięć współdzielona między witryną a jej odwiedzającymi. Gdy pamięć współdzielona zachowa odpowiedź przeznaczoną dla jednego użytkownika, może oddać ją, albo ciasteczko, które ustawia, komuś innemu.

## Kiedy program ją ocenia

Tylko wtedy, gdy coś pokazuje, że odpowiedź należy do jednego użytkownika:

- żądanie użyło [tokenu Bearer](/docs/bearer-token) albo
- odpowiedź ustawia ciasteczko, które przeglądarka zachowuje.

W przeciwnym razie wynik to {{< program "status.notApplicable" >}}, a szczegóły techniczne i tak pokazują, co pamięci podręczne mogą zrobić z odpowiedzią.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Żądanie użyło tokenu, a pamięci współdzielone mogą zachować odpowiedź i oddać ją innym użytkownikom bez pytania serwera. |
| {{< status "review" >}} | Żądanie użyło tokenu. Pamięci współdzielone mogą zachować kopię, ale użyć jej tylko dla tego samego tokenu albo po zgodzie serwera. |
| {{< status "review" >}} | Żądanie użyło tokenu, a odpowiedź nie mówi `no-store`, więc może zostać na dysku odwiedzającego po wylogowaniu. |
| {{< status "review" >}} | Odpowiedź ustawia ciasteczko, a pamięci współdzielone mogą zachować ją razem z ciasteczkiem i oddać oba innym użytkownikom albo przekazać ciasteczko dalej, gdy serwer potwierdzi kopię. |
| {{< status "review" >}} | Serwer odpowiedział `304 Not Modified`, co pamięć podręczna łączy z kopią, którą już ma, więc odpowiedzi nie da się ocenić samej. |
| {{< status "pass" >}} | Żądanie użyło tokenu, a odpowiedź mówi `no-store`, albo pamięci podręczne nie zachowują tego rodzaju odpowiedzi. |
| {{< status "pass" >}} | Odpowiedź ustawia ciasteczko, a pamięci współdzielone nie mogą jej zachować. |
| {{< status "notApplicable" >}} | Nie wysłano tokenu i nie jest ustawiane ciasteczko albo serwer odrzucił token (`401` albo `403`). |

Ta kontrola nigdy nie ostrzega o samym ciasteczku: ciasteczko może być nieszkodliwe albo dodawane do każdej odpowiedzi przez CDN.

## Co wysłać

Dla odpowiedzi z danymi osobowymi:

```
Cache-Control: no-store
```

Nie zachowa jej ani przeglądarka, ani pamięć współdzielona. Gdy może ją zachować tylko przeglądarka odwiedzającego, użyj `private`. Usuń `public`, `s-maxage` i `must-revalidate` z odpowiedzi z danymi osobowymi, bo zachęcają pamięci współdzielone do ich zachowania.

Dla odpowiedzi, która ustawia ciasteczko należące do jednego użytkownika, dodaj `private` albo `no-store`. `Cache-Control: private="Set-Cookie"` też trzyma ciasteczko z dala od pamięci współdzielonych.
