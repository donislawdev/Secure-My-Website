---
translatedFrom: 98bf4ffb02b6ff54c05716696a7910ac15cad9cd
title: Dostęp między originami (CORS)
linkTitle: CORS
seoTitle: "Sprawdzenie CORS: Access-Control-Allow-Origin wyjaśniony"
description: "Sprawdź, które inne witryny mogą odczytać odpowiedź w przeglądarce: Access-Control-Allow-Origin, *, null i Access-Control-Allow-Credentials wyjaśnione."
check: cors
headers: ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"]
lead: "Domyślnie strona jednej witryny nie może odczytać odpowiedzi innej. Nagłówki CORS luzują tę regułę dla witryn, które wymienisz. Poluzowane za bardzo pozwalają dowolnej witrynie odczytać dane zalogowanego odwiedzającego."
sources:
  - "[WHATWG Fetch: CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)"
  - "[MDN: Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)"
  - "[PortSwigger: CORS vulnerabilities](https://portswigger.net/web-security/cors)"
---

## Przed czym chroni

Odwiedzający zalogowany na twojej witrynie ma jej ciasteczka. Jeśli twoje API odpowiada `Access-Control-Allow-Origin` z witryną kontrolowaną przez atakującego i pozwala na poświadczenia, strona tej witryny może wywołać twoje API z ciasteczkami odwiedzającego i odczytać odpowiedź: jego profil, zamówienia, tokeny.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | `Access-Control-Allow-Origin: null` razem z `Access-Control-Allow-Credentials: true`. Każda witryna może otworzyć ramkę w piaskownicy z originem `null` i odczytać odpowiedź z ciasteczkami odwiedzającego. |
| {{< status "review" >}} | `*`: każda witryna może odczytać odpowiedź, bez ciasteczek. W porządku dla danych publicznych, nie dla prywatnych. |
| {{< status "review" >}} | `*` razem z poświadczeniami. Przeglądarki odrzucają to połączenie, więc ustawienie to najpewniej pomyłka. |
| {{< status "review" >}} | `null` bez poświadczeń. Tę wartość dzieli wiele niepowiązanych stron. |
| {{< status "review" >}} | Jedna wymieniona witryna, z poświadczeniami. Upewnij się, że ufasz tej witrynie. |
| {{< status "review" >}} | Nagłówek CORS jest powtórzony albo nie da się go odczytać, `Access-Control-Allow-Origin` zawiera listę albo `Access-Control-Allow-Credentials` nie ma dokładnie wartości `true`. |
| {{< status "info" >}} | Nie ma `Access-Control-Allow-Origin`, więc żadna inna witryna nie może odczytać odpowiedzi. Bezpieczne ustawienie domyślne dla większości stron. |
| {{< status "info" >}} | Jedna wymieniona witryna może odczytać odpowiedź, bez ciasteczek. |

Szczegóły techniczne pokazują też `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers` i `Access-Control-Max-Age`, gdy odpowiedź je wysyła.

## Granica, którą warto znać

Program wysyła zwykłe żądanie, bez nagłówka `Origin` i bez żądania wstępnego. Serwer, który odpowiada nagłówkami CORS tylko wtedy, gdy żądanie niesie `Origin`, albo który odsyła z powrotem `Origin` odwiedzającego, wygląda tu jak witryna bez CORS. Żeby sprawdzić ten przypadek, wyślij samodzielnie żądanie z `Origin: https://attacker.example` i przyjrzyj się odpowiedzi.

## Co wysłać

Pozwól innym witrynom czytać odpowiedź tylko wtedy, gdy muszą, i wymień każdą z nich:

```
Access-Control-Allow-Origin: https://app.example.com
Vary: Origin
```

Dodaj `Access-Control-Allow-Credentials: true` tylko wtedy, gdy ta witryna musi odczytać odpowiedź z ciasteczkami odwiedzającego. Nigdy nie odsyłaj `Origin` z żądania bez sprawdzenia go na liście, nigdy nie pozwalaj na `null` i zostaw `*` dla danych publicznych, takich jak czcionki albo otwarte API.
