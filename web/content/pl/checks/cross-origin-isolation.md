---
translatedFrom: 1a19e14a1adae30fed43f04ebb694a5c639d57e5
title: "Izolacja między originami: COOP, COEP i CORP"
linkTitle: Izolacja między originami
seoTitle: "Sprawdzenie COOP, COEP i CORP: izolacja między originami"
description: "Sprawdź Cross-Origin-Opener-Policy, Cross-Origin-Embedder-Policy i Cross-Origin-Resource-Policy: co izoluje każdy z nich i kiedy strona ich potrzebuje."
check: isolation
headers: ["Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy"]
lead: "Trzy nagłówki trzymają strony innych witryn z dala od twojej: od jej okna, od jej procesu w przeglądarce i od jej plików. To, czy strona ich potrzebuje, zależy od tego, co robi."
sources:
  - "[MDN: Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)"
  - "[MDN: Cross-Origin-Embedder-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)"
  - "[MDN: Cross-Origin-Resource-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy)"
  - "[web.dev: Making your website cross-origin isolated](https://web.dev/articles/coop-coep)"
---

## Przed czym chronią

- **Cross-Origin-Opener-Policy (COOP)** zrywa połączenie między twoją stroną a stroną innej witryny, która ją otworzyła albo którą ona otworzyła. Bez niego tamta strona może sięgnąć do twojego okna, na przykład żeby przenieść je pod inny adres.
- **Cross-Origin-Embedder-Policy (COEP)** sprawia, że twoja strona ładuje pliki z innych witryn tylko wtedy, gdy one się na to zgadzają. Razem z `COOP: same-origin` w pełni izoluje stronę i odblokowuje funkcje takie jak `SharedArrayBuffer`.
- **Cross-Origin-Resource-Policy (CORP)** decyduje, które witryny mogą osadzić tę odpowiedź, jako obraz, skrypt albo inny plik. Chroni prywatne pliki zalogowanego użytkownika przed załadowaniem przez inną witrynę.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "pass" >}} | Strona jest odizolowana: `Cross-Origin-Opener-Policy: same-origin` razem z `Cross-Origin-Embedder-Policy`. |
| {{< status "pass" >}} | COOP nie pozwala stronom innych witryn sięgnąć do tego okna. |
| {{< status "pass" >}} | CORP pozwala ładować tę odpowiedź tylko twojej witrynie. |
| {{< status "review" >}} | Przeglądarki pomijają co najmniej jeden z tych nagłówków, bo ma złą wartość, jest wysłany dwa razy albo strona nie używa HTTPS. |
| {{< status "review" >}} | Odpowiedź nie mówi jasno, jakim jest plikiem, więc program nie może stwierdzić, które polityki jej dotyczą. |
| {{< status "info" >}} | Nie ma COOP. Wiele witryn działa tak celowo. |
| {{< status "info" >}} | Każda witryna może osadzić tę odpowiedź. To normalne dla plików publicznych. |
| {{< status "notApplicable" >}} | Odpowiedź nie ma treści z powodu swojego statusu HTTP. |

Ta kontrola nigdy nie mówi {{< program "status.warning" >}}: tylko zespół witryny wie, czy strona potrzebuje izolacji. Szczegóły techniczne pokazują każdy nagłówek i jego wariant Report-Only oraz to, czy strona jest w bezpiecznym kontekście.

## Co wysłać

Stronie, która obsługuje konta albo płatności, COOP się przyda:

```
Cross-Origin-Opener-Policy: same-origin
```

Jeśli strona otwiera okna logowania albo płatności innych witryn, które muszą się z nią komunikować, użyj zamiast tego `same-origin-allow-popups`. Po zmianie sprawdź, czy logowanie, płatność i inne okna nadal działają.

Odpowiedź z prywatnymi danymi, na przykład plik albo obraz zalogowanego użytkownika, może nie pozwalać innym witrynom na osadzanie:

```
Cross-Origin-Resource-Policy: same-origin
```

Użyj `same-site`, gdy ładują ją twoje własne subdomeny, a `cross-origin` dla plików, które muszą ładować strony innych witryn, na przykład plików na wspólnym CDN.

Pełna izolacja z COEP opłaca się tylko wtedy, gdy strona potrzebuje funkcji, które odblokowuje. Każdy plik, który strona ładuje z innej witryny, musi wtedy na to pozwalać, więc najpierw wypróbuj ją jako `Cross-Origin-Embedder-Policy-Report-Only`.
