---
translatedFrom: 9ba7d18673cf21740c34400e020897f983f38d3a
title: Jak sprawdzić nagłówki bezpieczeństwa witryny
seoTitle: "Jak sprawdzić nagłówki bezpieczeństwa witryny"
description: "Trzy sposoby na sprawdzenie nagłówków bezpieczeństwa witryny: narzędzia deweloperskie przeglądarki, curl i program, który objaśnia każdy nagłówek i co poprawić."
lead: "Nagłówki bezpieczeństwa są częścią każdej odpowiedzi, którą wysyła twoja witryna. Możesz je odczytać w przeglądarce, w terminalu albo narzędziem, które powie też, co znaczą."
sources:
  - "[MDN: HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)"
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
  - "[curl manual](https://curl.se/docs/manpage.html)"
---

## Czego szukasz

Nagłówki bezpieczeństwa mówią przeglądarce, jak chronić odwiedzających stronę. Najważniejsze z nich:

| Nagłówek | Co robi |
|---|---|
| `Strict-Transport-Security` | Trzyma przeglądarki przy HTTPS dla witryny. |
| `Content-Security-Policy` | Ogranicza, które skrypty strona może uruchomić. |
| `X-Content-Type-Options` | Nie pozwala przeglądarkom zgadywać typu pliku. |
| `X-Frame-Options` albo `frame-ancestors` | Nie pozwala innym witrynom pokazać strony w ramce. |
| `Referrer-Policy` | Ogranicza, ile z adresu strony widzą inne witryny. |
| Atrybuty `Set-Cookie` | `Secure`, `HttpOnly` i `SameSite` chronią sesję. |

[Ściąga](/guides/security-headers-cheat-sheet) podaje dla każdego z nich wartość, od której można zacząć.

## W przeglądarce

1. Otwórz stronę, a potem narzędzia deweloperskie: F12 albo Ctrl+Shift+I (Cmd+Option+I na Macu).
2. Wybierz kartę **Network** (Sieć) i przeładuj stronę.
3. Wybierz pierwsze żądanie, czyli samą stronę, i przeczytaj **Response Headers** (Nagłówki odpowiedzi).

To pokazuje, co dostała przeglądarka, po każdym przekierowaniu, z twoimi ciasteczkami i twoim zalogowaniem. Nie mówi, czy wartość jest dobra, a lista jest długa: musisz wiedzieć, czego szukać.

## W terminalu

```
curl -sI https://example.com/
```

`-I` prosi tylko o nagłówki, żądaniem `HEAD`. Niektóre serwery odpowiadają na `HEAD` inaczej niż na `GET`, więc żeby zobaczyć nagłówki prawdziwego `GET`:

```
curl -s -D - -o /dev/null https://example.com/
```

Dodaj `-L`, żeby iść za przekierowaniami i zobaczyć nagłówki każdego kroku. Na Windows `curl.exe` jest częścią systemu, a `-o NUL` zastępuje `-o /dev/null`.

## Programem

Program czyta te same nagłówki i mówi, co znaczy każdy z nich. Secure My Website, o którym jest ta strona, robi to na twoim komputerze:

```
secure-my-website https://example.com/
```

Odpowiada jednym zdaniem, problemami do poprawy najpierw i wynikiem każdej z [dwudziestu czterech kontroli](/checks), każdy z nagłówkiem do wysłania. Ponieważ działa lokalnie, sięga do serwera testowego, do `localhost` albo do witryny w sieci firmowej, a adres nie trafia nigdzie indziej, chyba że włączysz pytanie o listę HSTS preload. Sprawdza też [kilka stron naraz](/docs/several-pages) i [działa w CI](/docs/ci).

## Sprawdź więcej niż stronę główną

Różne strony mogą wysyłać różne nagłówki. Sprawdź co najmniej:

- stronę, na którą trafia odwiedzający po przekierowaniu z adresu `http://`,
- stronę logowania i stronę za nią, gdzie są ustawiane ciasteczka sesji,
- stronę błędu, na przykład adres, który nie istnieje,
- odpowiedź API, jeśli witryna ma API.

## Po zmianie

Sprawdzaj ponownie po każdej zmianie serwera, proxy albo CDN. Nagłówek dodany w jednym miejscu może zostać usunięty w innym, a reguła CDN może dotyczyć tylko niektórych stron. W CI [raport odniesienia](/docs/ci) sprawia, że build pada, gdy nagłówek się pogorszy.
