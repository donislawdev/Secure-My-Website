---
translatedFrom: 81c23c515f17dddbfd3d2f8fee0919a6d9e1d24c
title: security.txt
linkTitle: security.txt
seoTitle: "Sprawdzenie security.txt: Contact i Expires według RFC 9116"
description: "Sprawdź /.well-known/security.txt swojej strony: czy ma Contact, jedno ważne Expires, które nie minęło, i adres Canonical, jak wymaga RFC 9116."
check: securitytxt
headers: ["/.well-known/security.txt"]
lead: "Ktoś, kto znajdzie błąd w Twojej stronie, chce Ci o nim powiedzieć. security.txt to jedyne miejsce, w którym szuka, jak to zrobić."
sources:
  - "[RFC 9116: security.txt](https://www.rfc-editor.org/rfc/rfc9116)"
  - "[securitytxt.org](https://securitytxt.org/)"
---

## Co to jest

Krótki plik tekstowy pod `/.well-known/security.txt`, który mówi, jak zgłosić problem bezpieczeństwa. Bez niego badacz musi zgadywać adres, a zgłoszenie może trafić do ogólnej skrzynki albo nigdzie.

## Co sprawdza program

Dla adresu `https://` program czyta `https://<Twoja strona>/.well-known/security.txt` raz na host w badaniu, bez Twojego tokena i do 32 KB. Za przekierowaniami idzie tylko w obrębie tej samej strony. Raport zachowuje pierwsze pięć kontaktów i datę ważności, nic więcej z pliku. Podpis OpenPGP jest rozpoznawany, ale nie sprawdzany.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Plik nie ma `Contact` albo jego `Expires` minęło. |
| {{< status "review" >}} | Pliku nie ma, odpowiedź jest stroną WWW zamiast tekstu, plik jest za duży albo nie ma jednego poprawnego `Expires`, przekierowuje na inną stronę, jego `Canonical` wskazuje inne adresy albo kontakt używa `http://`. |
| {{< status "info" >}} | `Expires` jest za ponad rok albo adres nie odpowiedział. |
| {{< status "pass" >}} | Plik ma kontakt i datę ważności, która jeszcze nie minęła. |
| {{< status "notApplicable" >}} | Wpisano adres `http://` albo to badanie nie sprawdzało pliku. |

## Co opublikować

```
Contact: mailto:security@example.com
Expires: 2027-12-31T23:00:00Z
Canonical: https://example.com/.well-known/security.txt
Preferred-Languages: en, pl
```

Podawaj go jako `text/plain`. Ustaw `Expires` mniej niż rok naprzód i odnawiaj, gdy sprawdzasz, czy kontakt nadal działa.
