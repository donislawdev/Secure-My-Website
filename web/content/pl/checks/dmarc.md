---
translatedFrom: 4fa79fb7e991f68aa0d5fc033bbb278d1b912707
title: Podrobiona poczta (DMARC)
linkTitle: Podrobiona poczta (DMARC)
seoTitle: "Sprawdzenie DMARC: czy łatwo podrobić Twoją domenę"
description: "Sprawdź rekord DMARC swojej domeny: czy istnieje, jaką ma zasadę (none, quarantine, reject), co z subdomenami, trybem testowym i błędami w rekordzie."
check: dmarc
headers: ["DMARC"]
lead: "DMARC mówi serwerom poczty, co robić z listem, który tylko udaje, że pochodzi z Twojej domeny."
sources:
  - "[RFC 9989: DMARC](https://www.rfc-editor.org/rfc/rfc9989)"
  - "[Google: konfigurowanie DMARC](https://knowledge.workspace.google.com/admin/security/set-up-dmarc)"
---

## Co to jest

List może pokazywać Twoją domenę jako nadawcę, choć nikt od Ciebie go nie wysłał. DMARC to rekord TXT pod nazwą `_dmarc.example.com`, który prosi odbiorców o sprawdzenie: list musi przejść SPF albo mieć podpis DKIM, dla tej samej domeny, którą ludzie widzą jako nadawcę. Dla listu, który nie spełnia żadnego z tych warunków, rekord podaje zasadę:

- `none` - dostarcz jak zwykle i tylko wysyłaj raporty,
- `quarantine` - traktuj jako podejrzany, co zwykle oznacza folder ze spamem,
- `reject` - odrzuć.

## Co sprawdza program

Program bierze zarejestrowaną domenę adresu, czyli `example.com` dla `www.example.com`, i pyta serwery DNS ustawione na Twoim komputerze, raz na domenę w badaniu. Gdy domena nie ma rekordu, liczy się rekord końcówki nad nią, na przykład `_dmarc.bank` dla `example.bank`, bo tam też zaglądają odbiorcy.

Raport zachowuje zasadę i to, czy rekord prosi o raporty, bez adresów, na które idą. Podpisów DKIM program nie sprawdza, bo są w samych listach. O adres IP i o nazwę, która działa tylko wewnątrz sieci, nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Są dwa rekordy, rekord nie zaczyna się od `v=DMARC1` albo nie da się odczytać jego zasady. Odbiorcy nic wtedy nie robią z podrobionymi listami. |
| {{< status "review" >}} | Nie ma rekordu DMARC albo jego zasada to `none`. |
| {{< status "review" >}} | Rekord działa w trybie testowym (`t=y`) albo zostawia bez ochrony subdomeny, na przykład `news.example.com`. |
| {{< status "info" >}} | Serwery DNS nie odpowiedziały. |
| {{< status "pass" >}} | Zasada to `quarantine` albo `reject`, także dla subdomen. |
| {{< status "notApplicable" >}} | Strona używa nazwy wspólnej dla wielu stron, na przykład pod `github.io`, adresu IP albo nazwy prywatnej, albo to badanie nie sprawdzało poczty. |

## Co opublikować

Zacznij od zasady, która niczego nie zmienia, a wysyła Ci raporty:

```
_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"
```

Czytaj raporty przez kilka tygodni. Wymieniają każdą usługę, która wysyła pocztę Twojej domeny, i mówią, czy jej listy przechodzą. Gdy przechodzą wszystkie Twoje, zmień `none` na `quarantine`, a później na `reject`.

Domena, która nie wysyła poczty, może od razu mieć najostrzejszą zasadę:

```
_dmarc.example.com.  TXT  "v=DMARC1; p=reject"
```

DMARC wymaga wcześniejszego ustawienia [SPF](/checks/spf) albo DKIM. Bez żadnego z nich nie przejdzie Twoja własna poczta.
