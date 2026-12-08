---
translatedFrom: 25c337a5c6c903853fbc8e632021de3846220351
title: Uruchom w CI
seoTitle: "Nagłówki bezpieczeństwa w CI, błąd tylko przy nowych"
description: "Sprawdzaj nagłówki bezpieczeństwa w CI, w GitHub Actions albo dowolnym pipeline. Zapisz raport odniesienia raz, a zadanie padnie tylko przy nowym ostrzeżeniu."
lead: "Zapisz raz raport odniesienia, ze stanu, który akceptujesz. Każde uruchomienie porównuje się potem z nim, a zadanie kończy się błędem tylko wtedy, gdy nagłówek się pogorszy."
---

## Pomysł

Witryna, która ma już znane problemy, psułaby każdy build, gdyby zatrzymywało go każde ostrzeżenie. Raport odniesienia to rozwiązuje: zadanie kończy się błędem tylko wtedy, gdy kontrola ma ostrzeżenie, którego raport odniesienia nie miał. Znane ostrzeżenia zostają w raporcie i nie zmieniają kodu `0`.

## Ustawienie

Trzymaj adresy i opcje w [pliku projektu](/docs/projects), żeby okno i CI uruchamiały to samo badanie:

```
secure-my-website https://staging.example.com/ https://staging.example.com/login --save-project shop.json
```

Zapisz raz raport odniesienia, ze stanu, który akceptujesz:

```
secure-my-website --project shop.json --json --output baseline.json
```

Dodaj oba pliki do repozytorium. Potem niech każde uruchomienie porównuje się z raportem odniesienia:

```
secure-my-website --project shop.json --baseline baseline.json
```

## Co widzi zadanie

| Kod wyjścia | Kiedy |
|---|---|
| `0` | Brak nowych ostrzeżeń. Ostrzeżenia, które miał już raport odniesienia, są wypisane i nie zmieniają `0`. |
| `1` | Co najmniej jedna kontrola ma ostrzeżenie, którego raport odniesienia nie miał z tym samym wyjaśnieniem. |
| `2` | Błędny projekt, raport odniesienia albo adres, albo nie udał się zapis wyniku. Raport odniesienia jest czytany przed żądaniami, więc uszkodzony plik niczego nie wysyła. |
| `3` | Co najmniej jednego adresu nie udało się sprawdzić, więc zadanie nigdy nie przejdzie na części listy. |

Żeby zachować też nowy raport, na przykład jako artefakt builda, dodaj `--json --output current.json`.

## GitHub Actions

Zbuduj wiersz poleceń ze źródeł w zadaniu albo użyj pliku z wydania, gdy wydania będą opublikowane, i uruchom go na witrynie, do której zadanie ma dostęp:

```yaml
name: Security headers
on: [push]
jobs:
  headers:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Build the command line
        run: |
          git clone --depth 1 https://github.com/donislawdev/Secure-My-Website smw
          cd smw && cargo build --locked --release -p secure-my-website-cli
      - name: Check the headers
        run: smw/target/release/secure-my-website --project shop.json --baseline baseline.json
```

Przypnij repozytorium do commita albo znacznika wydania, żeby zmiana w programie nie zmieniła wyników bez ostrzeżenia. `secure-my-website --version` w logu zapisuje, który program dał wynik.

## Gdy ostrzeżenie jest celowe

Niektóre ostrzeżenia są świadome, na przykład serwer testowy bez HSTS. Zamiast zapisywać nowy raport odniesienia, [zaakceptuj ostrzeżenie w projekcie](/docs/projects#zaakceptuj-ostrzeżenie) z powodem i opcjonalnym ostatnim dniem. Po tym dniu znowu się liczy.
