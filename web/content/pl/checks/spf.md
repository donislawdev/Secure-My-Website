---
translatedFrom: 0e604fc122f13144235ccf7f6b6834ed170a26d7
title: Nadawcy poczty (SPF)
linkTitle: Nadawcy poczty (SPF)
seoTitle: "Sprawdzenie SPF: kto może wysyłać pocztę domeny"
description: "Sprawdź rekord SPF swojej domeny: czy istnieje, czy nie ma błędu albo za dużo zapytań DNS i co dzieje się z pocztą wysłaną z innych serwerów."
check: spf
headers: ["SPF"]
lead: "SPF to wiersz w DNS Twojej domeny, który wymienia serwery uprawnione do wysyłania jej poczty."
sources:
  - "[RFC 7208: Sender Policy Framework](https://www.rfc-editor.org/rfc/rfc7208)"
  - "[Google: konfigurowanie SPF](https://knowledge.workspace.google.com/admin/security/set-up-spf)"
---

## Co to jest

Każdy może wpisać Twoją domenę jako nadawcę listu. Rekord SPF, czyli rekord TXT w DNS domeny, który zaczyna się od `v=spf1`, wymienia serwery, które mogą z niej wysyłać. Serwer, który odbiera list, porównuje i mniej ufa listom z każdego innego serwera.

## Co sprawdza program

Program bierze zarejestrowaną domenę adresu, czyli `example.com` dla `www.example.com`, i pyta serwery DNS ustawione na Twoim komputerze, raz na domenę w badaniu. Czyta rekord tak jak serwer poczty i idzie za każdym dołączonym rekordem, na przykład Twojego dostawcy poczty. Błąd w dołączonym rekordzie psuje też Twój.

Jeśli Twoja poczta używa innej domeny niż strona, sprawdź stronę pod tamtą domeną. Raport zachowuje to, co rekord mówi o innych serwerach, i część, która jest błędna. Pomija serwery wymienione w rekordzie. O adres IP i o nazwę, która działa tylko wewnątrz sieci, program nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Wysyłać może każdy serwer w internecie, na przykład dlatego, że rekord kończy się na `+all`. |
| {{< status "warning" >}} | Są dwa rekordy, rekord ma błąd albo wymaga więcej niż 10 zapytań DNS. Serwery poczty wtedy z niego rezygnują, więc nic nie chroni, a Twoja własna poczta może być odrzucana. |
| {{< status "review" >}} | Nie ma rekordu SPF albo rekord nie mówi, co sądzić o serwerach, których nie wymienia. |
| {{< status "info" >}} | Serwer DNS nie odpowiedział, więc nie dało się przeczytać rekordu do końca. |
| {{< status "pass" >}} | Rekord wymienia Twoje serwery i kończy się na `~all` albo `-all`. |
| {{< status "notApplicable" >}} | Strona używa nazwy wspólnej dla wielu stron, na przykład pod `github.io`, adresu IP albo nazwy prywatnej, albo to badanie nie sprawdzało poczty. |

## Co opublikować

```
example.com.  TXT  "v=spf1 include:_spf.google.com ~all"
```

Jakie `include` wpisać, mówi Twój dostawca poczty. Trzymaj jeden rekord dla domeny, z jednym `include` dla każdej usługi, która wysyła za Ciebie pocztę, na przykład newslettera albo sklepu. `~all` prosi odbiorców, żeby pocztę z każdego innego serwera traktowali jako podejrzaną, a `-all`, żeby ją odrzucali.

Domenę, która nie wysyła poczty, łatwo ochronić:

```
example.com.  TXT  "v=spf1 -all"
```

Samo SPF nie zatrzyma podrobionego nadawcy, bo sprawdza adres, którego ludzie nie widzą. Z tym, który widzą, łączy je [DMARC](/checks/dmarc).
