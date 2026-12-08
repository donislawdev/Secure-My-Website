---
translatedFrom: 9cb2ceec7353c7ffab3e17b9506113bb4a2c5121
title: "Ochrona przed ramkami: X-Frame-Options i frame-ancestors"
linkTitle: Ochrona przed ramkami
seoTitle: "Sprawdzenie clickjackingu: X-Frame-Options i frame-ancestors"
description: "Sprawdź, czy inne witryny mogą pokazać twoją stronę w ramce: X-Frame-Options DENY albo SAMEORIGIN, frame-ancestors w CSP i ochrona przed clickjackingiem."
check: framing
headers: ["X-Frame-Options", "frame-ancestors"]
lead: "Jeśli dowolna witryna może pokazać twoją stronę w ramce, może ukryć ją pod fałszywą stroną i nakłonić odwiedzających do klikania twoich przycisków. To clickjacking."
sources:
  - "[MDN: X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options)"
  - "[MDN: CSP frame-ancestors](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors)"
  - "[OWASP Clickjacking Defense Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html)"
---

## Przed czym chroni

Stronę, którą dowolna witryna może osadzić w ramce, da się położyć, niewidoczną, na stronie kontrolowanej przez atakującego. Odwiedzający myśli, że klika niewinny przycisk, a klika twój: płatność, ustawienie, usunięcie. Zatrzymują to dwa nagłówki. Nowszy to `frame-ancestors` w Content-Security-Policy, starszy to `X-Frame-Options`.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Nic nie powstrzymuje innych witryn przed osadzeniem strony w ramce. |
| {{< status "warning" >}} | `frame-ancestors` pozwala każdej witrynie: `*`, `http:` albo `https:`. Przeglądarki pomijają wtedy `X-Frame-Options`. |
| {{< status "review" >}} | Content-Security-Policy nie da się odczytać albo jest za długa, żeby ją odczytać, więc program nie może tego stwierdzić, nawet gdy jest `X-Frame-Options`. |
| {{< status "pass" >}} | `X-Frame-Options` ma wartość `DENY` albo `SAMEORIGIN`. |
| {{< status "pass" >}} | `frame-ancestors 'none'`, `'self'` albo lista wymienionych witryn. Sprawdź, czy ufasz każdej witrynie z listy. |
| {{< status "notApplicable" >}} | Odpowiedź nie jest stroną, tylko na przykład JSON albo obrazem. |

Gdy polityka ma `frame-ancestors`, przeglądarki stosują ją i pomijają `X-Frame-Options`, więc program najpierw ocenia `frame-ancestors`.

## Co wysłać

Jeśli żadna witryna nie powinna osadzać strony w ramce:

```
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```

Jeśli tylko twoja witryna:

```
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
```

Dodaj `frame-ancestors` do polityki, którą już wysyłasz, zamiast drugiego nagłówka `Content-Security-Policy`. Zostaw `X-Frame-Options` z tym samym znaczeniem dla starszych przeglądarek. `ALLOW-FROM` nie działa w obecnych przeglądarkach: żeby pozwolić wymienionym witrynom, wypisz je w `frame-ancestors`.

`frame-ancestors` działa tylko w nagłówku. W znaczniku `<meta>` przeglądarki je pomijają.
