---
translatedFrom: f484c9a48d153e6564b5ad9427e1954fa0dfbb54
title: Wiersz poleceń
seoTitle: "Sprawdzanie nagłówków bezpieczeństwa z wiersza poleceń"
description: "Sprawdzaj nagłówki bezpieczeństwa z terminala poleceniem secure-my-website: opcje, formaty raportów, kody wyjścia od 0 do 3 i pełny tekst --help."
lead: "`secure-my-website` daje tę samą odpowiedź co okno, w terminalu albo jako plik raportu. Mówi po angielsku, a jego kod wyjścia mówi skryptowi, co znalazł."
---

## Najczęstsze polecenia

```
# One page, the answer in the terminal
secure-my-website https://example.com/

# One problem as a text to paste into a ticket
secure-my-website https://example.com/ --bug-report framing

# A report to attach to a ticket: one HTML page with no script in it
secure-my-website https://example.com/ --html --output report.html

# Several pages in one scan, from the arguments or from a list with one address per line
secure-my-website https://example.com/ https://example.com/login
secure-my-website --url-list pages.txt

# Find the pages of a site by its links and sitemaps, and check a sample of up to 20
secure-my-website --find-pages https://example.com/

# A saved report again, offline, or two saved reports side by side
secure-my-website --report report.json
secure-my-website --report before.json --compare after.json

# Only the checks of one status, such as the ones to fix
secure-my-website https://example.com/ --status warning
```

`--dry-run` sprawdza adresy, projekt albo raport odniesienia i pokazuje plan bez wysyłania żądań, czytania tokenu i tworzenia plików.

## Kody wyjścia

| Kod | Znaczenie |
|---|---|
| `0` | Brak ostrzeżeń. Z `--baseline` brak nowych ostrzeżeń. Z `--compare` porównanie się zakończyło, z różnicami albo bez. |
| `1` | Co najmniej jedno ostrzeżenie. Z `--baseline` co najmniej jedno nowe ostrzeżenie. |
| `2` | Błędne wejście albo nie udało się żądanie, plik lub zapis wyniku. |
| `3` | Badanie kilku adresów jest niepełne: co najmniej jeden adres nie ma wyniku, a raport mówi dlaczego. |

{{< program "status.review" >}} i {{< program "status.info" >}} nigdy nie zmieniają kodu `0`, podobnie jak ostrzeżenie [zaakceptowane w projekcie](/docs/projects#zaakceptuj-ostrzeżenie). `0` nie jest certyfikatem bezpieczeństwa. Oznacza, że kontrole tego programu nie znalazły ostrzeżeń. Odpowiedź `401` albo `403` to nadal raport, nie błąd.

## Dokąd trafia wynik

Raporty trafiają do terminala, chyba że wskażesz plik opcją `--output`. Błędy, postęp długiego badania i wiersz potwierdzający zapis pliku trafiają na stderr, więc raport na stdout zostaje czysty dla potoku. Istniejący plik nigdy nie jest zastępowany, a wskazany folder musi istnieć.

`secure-my-website --version` wypisuje wersję programu i obu formatów plików, które zapisuje: raportu JSON i pliku projektu. Zachowaj ją w logach CI, żeby wynik dało się powiązać z programem, który go wydał.

## Wszystkie opcje

Tak wygląda wynik `secure-my-website --help`, słowo w słowo. Wiersz poleceń mówi tylko po angielsku:

{{< cli-help >}}
