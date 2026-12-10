---
translatedFrom: e78c3c2aaeb50931d932cb07eb868698d9401b49
title: Treść mieszana
linkTitle: Treść mieszana
seoTitle: "Sprawdzenie treści mieszanej: skrypty, obrazy i formularze przez http://"
description: "Sprawdź, czy strona HTTPS ładuje skrypty, style, ramki albo obrazy lub wysyła formularze przez zwykłe http://, co przeglądarka blokuje albo co zdradza wpisane dane."
check: mixed
headers: []
lead: "Strona HTTPS jest tak prywatna, jak najsłabiej chroniona rzecz, którą ładuje. Jeden skrypt albo formularz przez http:// przekreśla szyfrowanie całej reszty."
sources:
  - "[W3C: Mixed Content](https://www.w3.org/TR/mixed-content/)"
  - "[MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content)"
  - "[MDN: upgrade-insecure-requests](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/upgrade-insecure-requests)"
---

## Przed czym chroni

Skrypt albo arkusz stylów pobrany przez `http://` można po drodze podmienić, a potem działa wewnątrz Twojej strony. Przeglądarki go blokują, więc ta część strony przestaje działać. Obrazy i filmy przez `http://` są podnoszone do HTTPS albo blokowane. Formularz, który wysyła dane na `http://`, oddaje to, co wpisują odwiedzający, na przykład hasło, każdemu w sieci.

## Co sprawdza program

HTML strony, czytany bezpiecznie i w ograniczonym rozmiarze: adresy skryptów, arkuszy stylów, ramek, osadzonych obiektów, obrazów, dźwięku, filmów i formularzy, rozwiązane tak, jak robi to przeglądarka. Adresy na Twoim komputerze, takie jak `localhost`, są pomijane, bo przeglądarki im ufają. Skryptów dodawanych przez inne skrypty program nie widzi.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Formularz wysyła dane na `http://` albo skrypt, arkusz stylów, ramka lub obiekt ładuje się przez `http://`. |
| {{< status "review" >}} | Obrazy, dźwięk albo filmy ładują się przez `http://`. |
| {{< status "info" >}} | Strona odwołuje się do `http://`, ale jej `upgrade-insecure-requests` każe przeglądarkom użyć HTTPS. Albo udało się przeczytać tylko część strony. |
| {{< status "pass" >}} | Nic na stronie nie używa adresu `http://`. |
| {{< status "notApplicable" >}} | Sama strona działa przez zwykłe HTTP albo jej HTML nie dał się przeczytać. |

Szczegóły techniczne wymieniają pierwsze adresy każdego rodzaju, bez części po `?`.

## Co zrobić

Zmień adresy na `https://` albo na adresy względne w obrębie Twojej strony, na przykład `/img/logo.png`. Jeśli nie da się zmienić wszystkich naraz, poniższa dyrektywa CSP każe przeglądarkom pobierać je przez HTTPS:

```
Content-Security-Policy: upgrade-insecure-requests
```

Działa tylko tam, gdzie plik jest dostępny także przez HTTPS, więc po jej dodaniu sprawdź stronę.
