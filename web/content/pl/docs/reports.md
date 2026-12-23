---
translatedFrom: b80e6f778b99ac2d972f2d7bc15f6b716892b8b8
title: Raporty
seoTitle: "Raport nagłówków bezpieczeństwa w HTML, Markdown albo JSON"
description: "Zapisz raport nagłówków bezpieczeństwa jako HTML, Markdown albo JSON, otwórz go ponownie bez sieci, porównaj dwa raporty i zobacz każde nowe ostrzeżenie."
lead: "Raport zachowuje wynik, żeby się nim podzielić, dołączyć go do zgłoszenia albo porównać później. Zapis nie wysyła nowego żądania."
---

## Zapisz raport

Po badaniu **{{< program "export.title" >}}** w nagłówku wyniku zapisuje go jako HTML, Markdown albo JSON. W wierszu poleceń dodaj `--html`, `--markdown` albo `--json` z `--output FILE` albo pomiń `--output`, żeby go wypisać.

- **HTML** to jeden plik do otwarcia w dowolnej przeglądarce, wydruku albo dołączenia do zgłoszenia. Dopasowuje się do jasnego albo ciemnego motywu czytelnika, a drukuje się jasno. Nie uruchamia skryptów i nic nie wczytuje po otwarciu, a jego własny Content-Security-Policy blokuje każde żądanie.
- **Markdown** pasuje do zgłoszeń, pull requestów i wiki. Wartości z odpowiedzi są zapisane jako kod, więc nigdy nie stają się linkami.
- **JSON** służy automatyzacji i ponownemu otwarciu raportu później.

Raporty zapisane z okna są w języku okna. Wiersz poleceń pisze po angielsku. Istniejący plik nigdy nie jest zastępowany. Raport trafia najpierw do pliku tymczasowego w tym samym folderze i dostaje swoją nazwę dopiero wtedy, gdy jest kompletny.

## Co ujawnia raport

Raport zachowuje każdy adres ze ścieżką, adres, z którego przyszła odpowiedź, nazwy z certyfikatu, hosty dozwolone przez Content-Security-Policy albo CORS, nazwy i domeny ciasteczek oraz nazwy oprogramowania z nagłówków. Razem mogą wskazać wewnętrzne hosty. Pomija część adresu po `?` albo `#`, wartości ciasteczek i wartości innych nagłówków. Przejrzyj raport, zanim się nim podzielisz.

## Zgłoś jeden problem

Żeby przekazać jeden problem komuś, kto może go naprawić, otwórz jego wiersz w wyniku i wybierz **{{< program "bugReport.copy" >}}**. Skopiuje to tekst do wklejenia w systemie zgłoszeń, który wyświetla Markdown. W wierszu poleceń podaj nazwę kontroli, także przy zapisanym raporcie:

```
secure-my-website https://example.com/ --bug-report framing
```

Tekst mówi, gdzie jest problem, co oznacza, co zrobić, co zobaczyła kontrola, jak zobaczyć to bez tego programu, na przykład przez `curl`, i jak sprawdzić poprawkę. Gdy ten sam problem jest pod kilkoma adresami, powstaje jedno zgłoszenie z listą wszystkich. Przeczytaj je, zanim komuś je przekażesz: zawiera adres, bez części po `?` jak każdy raport, i to, co wysłała strona. Tokenu nigdy w nim nie ma. Nazwy kontroli wypisuje `--help`.

## Otwórz zapisany raport

**{{< program "import.title" >}}** w oknie albo `--report FILE` pokazuje zapisany raport JSON bez wysyłania czegokolwiek. Jest oznaczony jako zapisany plik: program pokazuje to, co zostało zapisane, nie ocenia tego ponownie i nie potrafi stwierdzić, czy ktoś zmienił plik.

## Porównaj dwa raporty

**{{< program "compare.action" >}}** albo `--compare SECOND` pokazuje, co się zmieniło, kontrola po kontroli, i oznacza każde **{{< program "compare.newWarning" >}}**. Dwa raporty z jednym adresem każdy są porównywane wprost, nawet gdy adresy się różnią, więc da się porównać serwer testowy z produkcją. Raporty z kilkoma adresami są porównywane adres po adresie.

```
secure-my-website --report before.json --compare after.json
```

## Porównaj z raportem odniesienia

Raport odniesienia to raport zapisany wcześniej, na przykład przy ostatnim wydaniu. `--baseline FILE` porównuje z nim nowe badanie i kończy się kodem `1` tylko przy nowym ostrzeżeniu. Ostrzeżenie jest nowe, gdy raport odniesienia nie ma ostrzeżenia tej kontroli z tym samym wyjaśnieniem. W oknie to samo robi po badaniu **{{< program "compare.savedAction" >}}**. [Uruchom w CI](/docs/ci) pokazuje całe ustawienie.

## Raport JSON

Raport JSON ma `schemaVersion` 3. Opisuje badanie: `authentication` i `entries` z jednym wpisem na każdy adres, w kolejności. Wpis ma `address` i albo `report`, z wynikami i ustawieniami odczytanymi przez kontrole, albo `failure`, z powodem, dla którego adres nie ma wyniku. Wynik ma `id`, `status` i `detailKey`, na przykład `detail.hstsMissing`, czyli klucz swojego wyjaśnienia.

Pomijaj pola, których nie znasz. Format nie jest jeszcze zamrożony: późniejsze wydanie może go zmienić, a jego opis powie jak.
