---
translatedFrom: 4a9b448d8048efacdf52fb8b816911b89b637307
title: "Ściąga nagłówków bezpieczeństwa: wartości na start"
linkTitle: Ściąga nagłówków bezpieczeństwa
seoTitle: "Ściąga nagłówków bezpieczeństwa z przykładami nginx i Apache"
description: "Zalecane wartości HSTS, Content-Security-Policy, nosniff, Referrer-Policy, ochrony przed ramkami, ciasteczek i innych, z przykładami dla nginx i Apache."
lead: "Jedna wartość na start dla każdego nagłówka bezpieczeństwa, ta sama rada, którą daje Secure My Website. Dopasuj każdą do swojej witryny, a Content-Security-Policy najpierw wypróbuj w trybie Report-Only."
sources:
  - "[OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)"
  - "[OWASP Secure Headers Project](https://owasp.org/www-project-secure-headers/)"
  - "[MDN: HTTP headers](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers)"
---

## Wartości

| Nagłówek | Zacznij od | Więcej |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000` | [HSTS](/checks/strict-transport-security) |
| `Content-Security-Policy` | `script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` | [CSP](/checks/content-security-policy) |
| `X-Content-Type-Options` | `nosniff` | [nosniff](/checks/x-content-type-options) |
| `X-Frame-Options` | `DENY` | [Ochrona przed ramkami](/checks/frame-protection) |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | [Referrer-Policy](/checks/referrer-policy) |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=()` | [Permissions-Policy](/checks/permissions-policy) |
| `Cross-Origin-Opener-Policy` | `same-origin` | [Izolacja między originami](/checks/cross-origin-isolation) |
| `Set-Cookie` | `Secure; HttpOnly; SameSite=Lax` w każdym ciasteczku sesji | [Ciasteczka](/checks/cookies) |
| `Cache-Control` | `no-store` w odpowiedziach z danymi osobowymi | [Pamięć podręczna odpowiedzi](/checks/response-caching) |

I nagłówki, które lepiej pominąć:

| Nagłówek | Dlaczego | Więcej |
|---|---|---|
| `X-XSS-Protection` | Przeglądarki porzuciły filtr. Wysyłaj `0` albo nic. | [Przestarzałe nagłówki](/checks/outdated-headers) |
| `Expect-CT`, `Public-Key-Pins`, `Feature-Policy` | Przeglądarki już ich nie używają. | [Przestarzałe nagłówki](/checks/outdated-headers) |
| `Server` i `X-Powered-By` z wersją | Pomagają atakującym wyszukać znane błędy. | [Ujawnianie oprogramowania](/checks/software-disclosure) |
| `Access-Control-Allow-Origin: null` | Tę wartość dzieli wiele niepowiązanych stron. | [CORS](/checks/cors) |

## Zanim je skopiujesz

- **HSTS** przeglądarki pamiętają przez całe `max-age`. Zacznij od krótkiego czasu, jeśli nie masz pewności, że każda strona działa przez HTTPS, a `includeSubDomains` dodaj tylko wtedy, gdy działa każda subdomena.
- **Content-Security-Policy** może zablokować skrypty, których potrzebuje strona. Najpierw wyślij ją jako `Content-Security-Policy-Report-Only` i przełącz, gdy nic, czego strona potrzebuje, nie jest już zgłaszane. Strona ze skryptami wbudowanymi potrzebuje nonce albo hashy.
- **frame-ancestors 'none'** i **DENY** nie pozwalają żadnej witrynie osadzić strony w ramce, także twojej. Użyj `'self'` i `SAMEORIGIN`, jeśli osadzają ją twoje własne strony.
- **Permissions-Policy** wyłącza funkcje. Zostaw włączone te, których strona używa.
- **Cross-Origin-Opener-Policy: same-origin** zrywa połączenie z oknami logowania albo płatności innych witryn. Użyj `same-origin-allow-popups`, jeśli strona je otwiera.

## nginx

```
add_header Strict-Transport-Security "max-age=31536000" always;
add_header Content-Security-Policy "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
server_tokens off;
```

`always` dodaje nagłówki także do odpowiedzi z błędem. `add_header` w bloku `location` zastępuje każde `add_header` z poziomów nad nim, więc powtórz tam cały zestaw albo trzymaj go w jednym dołączanym pliku.

## Apache

```
Header always set Strict-Transport-Security "max-age=31536000"
Header always set Content-Security-Policy "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
ServerTokens Prod
```

To wymaga `mod_headers`. Wysyłaj `Strict-Transport-Security` tylko z wirtualnego hosta HTTPS.

## Potem sprawdź

Sprawdź witrynę po zmianie, narzędziami deweloperskimi przeglądarki albo [Secure My Website](/docs/getting-started), który dla każdego nagłówka mówi, czy przeglądarki będą go stosować i czego jeszcze brakuje.
