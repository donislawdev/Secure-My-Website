---
translatedFrom: 9c09ca1fb74055256b89d555981909544acc38e2
title: Dostęp między originami (CORS)
linkTitle: CORS
seoTitle: "Sprawdzenie CORS: Access-Control-Allow-Origin wyjaśniony"
description: "Sprawdź, które inne witryny mogą odczytać odpowiedź w przeglądarce: Access-Control-Allow-Origin, odsyłany Origin, null i poświadczenia wyjaśnione."
check: cors
headers: ["Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"]
lead: "Domyślnie strona jednej witryny nie może odczytać odpowiedzi innej. Nagłówki CORS luzują tę regułę dla witryn, które wymienisz. Poluzowane za bardzo pozwalają dowolnej witrynie odczytać dane zalogowanego odwiedzającego."
sources:
  - "[WHATWG Fetch: CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)"
  - "[MDN: Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)"
  - "[MDN: żądanie wstępne](https://developer.mozilla.org/en-US/docs/Glossary/Preflight_request)"
  - "[PortSwigger: CORS vulnerabilities](https://portswigger.net/web-security/cors)"
---

## Przed czym chroni

Odwiedzający zalogowany na twojej witrynie ma jej ciasteczka. Jeśli twoje API odpowiada `Access-Control-Allow-Origin` z witryną kontrolowaną przez atakującego i pozwala na poświadczenia, strona tej witryny może wywołać twoje API z ciasteczkami odwiedzającego i odczytać odpowiedź: jego profil, zamówienia, tokeny.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | `Access-Control-Allow-Origin: null` razem z `Access-Control-Allow-Credentials: true`. Każda witryna może otworzyć ramkę w piaskownicy z originem `null` i odczytać odpowiedź z ciasteczkami odwiedzającego. |
| {{< status "warning" >}} | Witryna odsyła każdy `Origin` albo wpuszcza podobną nazwę, taką jak `https://example.com.other.test`, i pozwala na poświadczenia. Każda witryna albo każdy, kto utworzy taką nazwę, może odczytać odpowiedź z ciasteczkami odwiedzającego. |
| {{< status "warning" >}} | Witryna pozwala każdej innej witrynie wysyłać do niej dane, których formularz nie wyśle, na przykład JSON, razem z ciasteczkami odwiedzającego. Taka witryna może wtedy wprowadzać zmiany jako zalogowany odwiedzający. |
| {{< status "review" >}} | Witryna odsyła każdy `Origin` albo wpuszcza podobną nazwę, bez poświadczeń. |
| {{< status "review" >}} | Witryna pozwala każdej innej witrynie wysyłać do niej takie dane, bez ciasteczek. W porządku dla publicznego API. |
| {{< status "review" >}} | `http://` tego samego hosta może odczytać odpowiedź z poświadczeniami. Może to wykorzystać ktoś, kto potrafi zmieniać nieszyfrowany ruch. |
| {{< status "review" >}} | `*`: każda witryna może odczytać odpowiedź, bez ciasteczek. W porządku dla danych publicznych, nie dla prywatnych. |
| {{< status "review" >}} | `*` razem z poświadczeniami. Przeglądarki odrzucają to połączenie, więc ustawienie to najpewniej pomyłka. |
| {{< status "review" >}} | `null` bez poświadczeń. Tę wartość dzieli wiele niepowiązanych stron. |
| {{< status "review" >}} | Jedna wymieniona witryna, z poświadczeniami. Upewnij się, że ufasz tej witrynie. |
| {{< status "review" >}} | Nagłówek CORS jest powtórzony albo nie da się go odczytać, `Access-Control-Allow-Origin` zawiera listę albo `Access-Control-Allow-Credentials` nie ma dokładnie wartości `true`. |
| {{< status "info" >}} | Nie ma `Access-Control-Allow-Origin`, więc żadna inna witryna nie może odczytać odpowiedzi. Bezpieczne ustawienie domyślne dla większości stron. |
| {{< status "info" >}} | Jedna wymieniona witryna może odczytać odpowiedź, bez ciasteczek. |
| {{< status "info" >}} | `http://` tego samego hosta może odczytać odpowiedź, bez ciasteczek. |

Szczegóły techniczne pokazują też `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Expose-Headers` i `Access-Control-Max-Age`, gdy odpowiedź je wysyła.

## Jak pyta

Dla adresu https:// program wysyła do czterech dodatkowych żądań na adres, na którym skończyło się sprawdzenie, każde z innym nagłówkiem `Origin`:

| Origin | Co wykrywa |
|---|---|
| `https://secure-my-website.invalid` | serwer, który odsyła każdy `Origin`. Ta nazwa nie może istnieć, więc nie wpuszcza to żadnej prawdziwej witryny. |
| `null` | serwer, który ufa ramkom w piaskownicy i plikom lokalnym. |
| `https://<twój host>.secure-my-website.invalid` | sprawdzenie, które porównuje tylko początek nazwy. |
| `http://<twój host>` | serwer, który ufa własnemu nieszyfrowanemu adresowi. |

Nie niosą tokenu ani ciasteczek i nie idą za przekierowaniami. Gdy pierwsze może odczytać odpowiedź albo witryna odpowie 429 (za dużo żądań), pozostałych program nie wysyła.

Potem wysyła jedno żądanie `OPTIONS` jako `https://secure-my-website.invalid`. To pytanie, które przeglądarka zadaje najpierw (żądanie wstępne, preflight), gdy strona innej witryny chce wysłać coś, czego formularz nie wyśle, na przykład JSON albo żądanie `DELETE`. Tylko pyta i niczego na stronie nie zmienia. Szczegóły techniczne pokazują każdą odpowiedź z jej kodem HTTP i to, na co z `POST` z JSON, `PUT`, `PATCH` i `DELETE` witryna by pozwoliła.

## Granica, którą warto znać

Program pyta wpisany adres, jako jedna inna witryna, i nie uruchamia jej skryptu. Inny adres twojego API może odpowiadać inaczej, a serwer może sprawdzać nazwy w sposób, do którego te żądania nie sięgają, na przykład nazwę, która tylko kończy się twoją domeną. Wypróbuj zmianę w przeglądarce, zanim na niej polegasz.

## Co wysłać

Pozwól innym witrynom czytać odpowiedź tylko wtedy, gdy muszą, i wymień każdą z nich:

```
Access-Control-Allow-Origin: https://app.example.com
Vary: Origin
```

Dodaj `Access-Control-Allow-Credentials: true` tylko wtedy, gdy ta witryna musi odczytać odpowiedź z ciasteczkami odwiedzającego. Nigdy nie odsyłaj `Origin` z żądania bez sprawdzenia go na liście, nigdy nie pozwalaj na `null` i zostaw `*` dla danych publicznych, takich jak czcionki albo otwarte API.
