---
translatedFrom: d49847d90770349ea1c4d246d1216390a1e2e049
title: "X-Content-Type-Options: nosniff"
linkTitle: X-Content-Type-Options
seoTitle: "Sprawdzenie X-Content-Type-Options nosniff"
description: "Sprawdź X-Content-Type-Options: nosniff, który nie pozwala przeglądarce zgadywać typu pliku i uruchomić jako skryptu pliku, który skryptem nie jest."
check: nosniff
headers: ["X-Content-Type-Options"]
lead: "`nosniff` każe przeglądarce ufać typowi, który deklaruje serwer, zamiast zgadywać go z treści. Jedna linia, a zamyka całą klasę sztuczek."
sources:
  - "[MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options)"
  - "[WHATWG Fetch: X-Content-Type-Options](https://fetch.spec.whatwg.org/#x-content-type-options-header)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
---

## Przed czym chroni

Bez `nosniff` przeglądarka może przyjrzeć się treści pliku i uznać, że to coś innego, niż powiedział serwer. Plik wgrany jako obraz albo serwowany jako tekst może wtedy zadziałać jako skrypt albo arkusz stylów. Z `nosniff` skrypt albo arkusz stylów ze złym `Content-Type` jest odrzucany.

```
X-Content-Type-Options: nosniff
```

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Nie ma poprawnego `X-Content-Type-Options: nosniff`, nagłówek jest wysłany dwa razy albo ma inną wartość. |
| {{< status "review" >}} | `nosniff` jest, ale `Content-Type` odpowiedzi brakuje albo jest niejasny, więc program nie może stwierdzić, jak potraktują ją przeglądarki. |
| {{< status "pass" >}} | `nosniff` jest, a odpowiedź deklaruje swój typ. |

Ta kontrola czyta każdy rodzaj odpowiedzi, nie tylko strony. Szczegóły techniczne pokazują `Content-Type` zadeklarowany przez odpowiedź.

## Co wysłać

Wysyłaj nagłówek w każdej odpowiedzi, a każdy plik z właściwym `Content-Type`, na przykład `text/html` dla strony, `text/javascript` dla skryptu i `application/json` dla JSON.

```
# nginx
add_header X-Content-Type-Options "nosniff" always;

# Apache
Header always set X-Content-Type-Options "nosniff"
```

`nosniff` to jedyna wartość tego nagłówka. Program liczy go tylko wtedy, gdy odpowiedź wysyła jeden nagłówek z dokładnie tą wartością, więc wysyłaj go raz, z jednego miejsca: z serwera albo z proxy, nie z obu.
