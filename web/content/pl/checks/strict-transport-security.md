---
translatedFrom: 4bee49edc145692b36518181a23605b79e369134
title: Strict-Transport-Security (HSTS)
linkTitle: HSTS
seoTitle: "Sprawdzenie HSTS: max-age, includeSubDomains i preload"
description: "Sprawdź nagłówek Strict-Transport-Security (HSTS): czy jest ustawiony, jego max-age, includeSubDomains i preload oraz co robi max-age=0."
check: hsts
headers: ["Strict-Transport-Security"]
lead: "HSTS każe przeglądarkom używać dla twojej witryny tylko HTTPS, nawet gdy ktoś wpisze `http://` albo wejdzie przez stary link."
sources:
  - "[RFC 6797: HTTP Strict Transport Security](https://www.rfc-editor.org/rfc/rfc6797)"
  - "[MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security)"
  - "[hstspreload.org](https://hstspreload.org/)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## Przed czym chroni

Odwiedzający, który wpisze `example.com` albo wejdzie przez stary link `http://`, zaczyna od nieszyfrowanego żądania, nawet gdy witryna od razu przekierowuje na HTTPS. Atakujący w sieci może przejąć to pierwsze żądanie i nigdy nie dopuścić odwiedzającego do HTTPS. Z HSTS przeglądarka pamięta witrynę i od razu idzie na HTTPS przez czas, który podaje `max-age`, w sekundach.

```
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Nie ma nagłówka Strict-Transport-Security. |
| {{< status "warning" >}} | Nagłówek ma błąd, na przykład brakujące albo złe `max-age`, więc przeglądarki go pomijają. |
| {{< status "warning" >}} | `max-age=0`, co każe przeglądarkom zapomnieć ochronę. |
| {{< status "review" >}} | `max-age` jest krótsze niż sześć miesięcy. To normalne, gdy dopiero próbujesz HSTS. |
| {{< status "review" >}} | Nagłówek prosi o `preload`, ale lista preload wymaga `max-age` co najmniej roku i `includeSubDomains`. |
| {{< status "review" >}} | Nagłówek jest wysłany dwa razy albo nie da się go odczytać, więc program nie może stwierdzić, którą politykę stosują przeglądarki. |
| {{< status "pass" >}} | HSTS jest włączone na co najmniej sześć miesięcy. |
| {{< status "notApplicable" >}} | Strona jest na zwykłym HTTP, gdzie przeglądarki pomijają HSTS, albo adres jest numerem IP, którego HSTS nie chroni. |

Kontrola czyta końcową odpowiedź HTTPS. Gdy adres przekierowuje, sprawdź też stronę, na której kończy się przekierowanie: HSTS tylko na stronie głównej zostawia otwarte inne wejścia.

## Co wysłać

Wysyłaj nagłówek w każdej odpowiedzi HTTPS:

```
# nginx
add_header Strict-Transport-Security "max-age=31536000" always;

# Apache
Header always set Strict-Transport-Security "max-age=31536000"
```

`31536000` sekund to jeden rok. Jeśli nie masz pewności, że każda strona działa przez HTTPS, zacznij od krótszego czasu, na przykład jednego dnia (`86400`), i wydłuż go, gdy nic się nie zepsuje. Przeglądarka, która zobaczyła długie `max-age`, trzyma je tak długo, nawet jeśli później usuniesz nagłówek.

## includeSubDomains i preload

`includeSubDomains` rozszerza ochronę na każdą subdomenę. Dodaj je tylko wtedy, gdy każda subdomena działa przez HTTPS, także wewnętrzne, takie jak `intranet.example.com`.

`preload` prosi o wbudowanie witryny w przeglądarki, żeby nawet pierwsza wizyta używała HTTPS. Sam nagłówek tego nie robi: trzeba też zgłosić domenę na [hstspreload.org](https://hstspreload.org/), co wymaga `max-age` co najmniej `31536000`, `includeSubDomains` i `preload`. Wypisanie się z listy trwa miesiące, więc traktuj to jako zobowiązanie.

## Wyłączenie HSTS

`max-age=0` każe przeglądarkom zapomnieć HSTS dla witryny. Używaj go tylko wtedy, gdy naprawdę przestajesz serwować HTTPS, i pamiętaj, że przeglądarki dowiedzą się o tym dopiero, gdy znów wejdą na witrynę przez HTTPS.
