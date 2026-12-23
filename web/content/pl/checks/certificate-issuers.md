---
translatedFrom: 283cef84666508088786ddbf6ef9dd3e39c49d15
title: Wystawcy certyfikatów (CAA)
linkTitle: Wystawcy certyfikatów (CAA)
seoTitle: "Sprawdzenie CAA: kto może wystawić certyfikat strony"
description: "Sprawdź, którym urzędom certyfikacji DNS Twojej strony pozwala wystawiać certyfikaty, i znajdź rekordy CAA, które są nieczytelne albo blokują wszystkich."
check: caa
headers: ["CAA"]
lead: "Certyfikat dla Twojej strony może wystawić każdy urząd certyfikacji, chyba że jej DNS mówi, które mogą."
sources:
  - "[RFC 8659: rekordy CAA w DNS](https://www.rfc-editor.org/rfc/rfc8659)"
  - "[Let's Encrypt: Certificate Authority Authorization](https://letsencrypt.org/docs/caa/)"
---

## Co to jest

Rekord CAA w DNS domeny wymienia urzędy certyfikacji, które mogą wystawiać dla niej certyfikaty. Każdy publiczny urząd musi go sprawdzić przed wystawieniem certyfikatu i odmówić, gdy nie ma go na liście. Dzięki temu trudniej dostać certyfikat dla Twojej strony z urzędu, z którego nigdy nie korzystasz.

## Co sprawdza program

Dla adresu `https://` program pyta serwery DNS ustawione na Twoim komputerze, a nie stronę, raz na host w badaniu. Pyta o host i każdą domenę nad nim, czyli o `www.example.com`, `example.com` i `com`. Decyduje najbliższa nazwa, która ma jakikolwiek rekord CAA, tak samo jak czyta je urząd.

Raport zachowuje nazwę, przy której znaleziono rekordy, i do dziesięciu urzędów dla każdego rodzaju certyfikatu. Resztę pomija, na przykład numer Twojego konta w urzędzie. Program porównuje też rekordy z urzędem, który wystawił obecny certyfikat, na podstawie dołączonej do niego [publicznej listy urzędów](https://www.ccadb.org/resources). Urzędu, którego na niej nie ma, nie porównuje. O adres IP i o nazwę, która działa tylko wewnątrz sieci, program nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Rekord ma wartość, której urzędy nie odczytają, na przykład adres z `https://` albo nazwę z kropką na końcu. Nie pozwala ona nikomu, więc urząd może odmówić następnego certyfikatu. |
| {{< status "review" >}} | Rekordy wymieniają urzędy, ale nie ma wśród nich tego, który wystawił obecny certyfikat, więc musi on odmówić odnowienia. |
| {{< status "review" >}} | Nie ma rekordu CAA, rekordy nikogo nie ograniczają albo nie pozwalają nikomu. |
| {{< status "info" >}} | Serwery DNS nie odpowiedziały. |
| {{< status "pass" >}} | Rekordy wymieniają urzędy, które mogą wystawiać certyfikaty. |
| {{< status "notApplicable" >}} | Wpisano adres `http://`, adres IP albo nazwę prywatną, albo to badanie nie sprawdzało rekordów. |

## Co opublikować

```
example.com.  CAA  0 issue "letsencrypt.org"
example.com.  CAA  0 issuewild ";"
```

Pierwszy rekord pozwala tylko Let's Encrypt wystawiać certyfikaty dla `example.com` i nazw pod nią. Drugi nie pozwala nikomu wystawić certyfikatu wieloznacznego, na przykład dla `*.example.com`. Pomiń go, jeśli z takiego korzystasz.

Nazwę do wpisania podaje Twój urząd certyfikacji. Dodaj rekord dla każdego urzędu, z którego korzystasz, także tego, z którego korzysta za Ciebie CDN albo hosting, zanim przyjdzie czas na następny certyfikat.
