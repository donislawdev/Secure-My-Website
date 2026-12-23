---
translatedFrom: 6e790f9920773d5e6030148c6c4cf219d60c299c
title: Szyfrowanie poczty (MTA-STS)
linkTitle: Szyfrowanie poczty (MTA-STS)
seoTitle: "Sprawdzenie MTA-STS: czy poczta domeny jest szyfrowana"
description: "Sprawdź zasadę MTA-STS swojej domeny: rekord DNS, plik z zasadą, jego tryb i czas oraz pominięte serwery poczty, do których listy nie dochodzą."
check: mtasts
headers: ["MTA-STS"]
lead: "MTA-STS każe innym serwerom poczty dostarczać listy do Twojej domeny tylko szyfrowanym połączeniem."
sources:
  - "[RFC 8461: MTA-STS](https://www.rfc-editor.org/rfc/rfc8461)"
  - "[RFC 8460: raporty o nieudanym szyfrowaniu](https://www.rfc-editor.org/rfc/rfc8460)"
  - "[Google: MTA-STS i raporty TLS](https://support.google.com/a/answer/9261504)"
  - "[Microsoft: MTA-STS w przepływie poczty](https://learn.microsoft.com/en-us/purview/enhancing-mail-flow-with-mta-sts)"
---

## Co to jest

Serwery poczty szyfrują listy między sobą, gdy oba to potrafią. Jeśli ktoś po drodze ukryje, że odbiorca potrafi, nadawca dostarczy list bez szyfrowania i nikt tego nie zauważy.

Z MTA-STS domena publikuje przez HTTPS mały plik, który wymienia jej serwery poczty i prosi nadawców, żeby dostarczali listy tylko do nich, z szyfrowaniem, albo wcale. Rekord TXT w DNS mówi, że plik istnieje. Nadawcy pamiętają zasadę przez czas podany w pliku.

## Co sprawdza program

Program bierze zarejestrowaną domenę adresu, czyli `example.com` dla `www.example.com`, i pyta serwery DNS ustawione na Twoim komputerze, raz na domenę w badaniu, o jej serwery poczty, rekord MTA-STS i rekord TLS-RPT, który prosi o raporty o nieudanym szyfrowaniu. Gdy jest rekord MTA-STS, pobiera plik z zasadą tak, jak robi to serwer poczty: jednym żądaniem `GET` bez przekierowań, z ważnym certyfikatem. Potem porównuje nazwy z pliku z serwerami poczty domeny.

Z serwerami poczty się nie łączy, więc nie sprawdza, czy oferują szyfrowanie. Raport zachowuje tryb, czas i nazwy do pięciu serwerów poczty pominiętych w zasadzie, bez adresów, na które idą raporty. O adres IP i o nazwę, która działa tylko wewnątrz sieci, program nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Zasada obowiązuje i pomija serwer poczty domeny. Nadawcy, którzy ją stosują, nie dostarczają tam poczty. |
| {{< status "warning" >}} | Nadawcy nie mogą użyć rekordu DNS albo pobrać lub odczytać pliku z zasadą. |
| {{< status "review" >}} | Zasada jest w trybie testowym albo nadawcy pamiętają ją krócej niż dobę lub dłużej niż rok. |
| {{< status "info" >}} | Nie ma zasady MTA-STS, jest wyłączona albo serwery DNS nie odpowiedziały. |
| {{< status "pass" >}} | Zasada obowiązuje i wymienia każdy serwer poczty. |
| {{< status "notApplicable" >}} | Domena nie przyjmuje poczty, strona używa nazwy wspólnej dla wielu stron, adresu IP albo nazwy prywatnej, albo to badanie nie sprawdzało poczty. |

## Co opublikować

Zacznij od trybu testowego, z linią dla każdego serwera poczty domeny. Plik trafia pod adres `https://mta-sts.example.com/.well-known/mta-sts.txt`:

```
version: STSv1
mode: testing
mx: mail.example.com
mx: *.backup.example.net
max_age: 604800
```

Potem dodaj rekord, który mówi, że plik istnieje, i drugi, który prosi o raporty:

```
_mta-sts.example.com.   TXT  "v=STSv1; id=20260101"
_smtp._tls.example.com. TXT  "v=TLSRPTv1; rua=mailto:tls@example.com"
```

Gdy raporty nie pokazują problemów, zmień tryb na `enforce`. Przy każdej zmianie pliku zmień też `id`, żeby nadawcy pobrali go ponownie. Nowy serwer poczty dopisz do pliku, zanim dodasz go do DNS.

[SPF](/checks/spf) i [DMARC](/checks/dmarc) chronią pocztę, którą domena wysyła. MTA-STS chroni tę, którą dostaje.
