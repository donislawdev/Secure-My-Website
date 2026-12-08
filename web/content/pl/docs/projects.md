---
translatedFrom: b584043020b03cb9762f6a360c97b40218fce35e
title: Projekty i zaakceptowane ostrzeżenia
linkTitle: Projekty
seoTitle: "Projekty badania i zaakceptowane ostrzeżenia"
description: "Zachowaj adresy i opcje badania nagłówków bezpieczeństwa w pliku projektu i zaakceptuj znane ostrzeżenie z powodem i ostatnim dniem."
lead: "Plik projektu zachowuje adresy badania i jego opcje, żeby to samo badanie uruchomić ponownie w oknie albo w CI. Nigdy nie zawiera tokenu ani wyniku."
---

## Zapisz i otwórz projekt

W oknie **{{< program "project.save" >}}** i **{{< program "project.open" >}}** są w górnym pasku, a otwarcie projektu wypełnia formularz bez wysyłania czegokolwiek. W wierszu poleceń:

```
secure-my-website https://example.com/ https://example.com/login --save-project shop.json
secure-my-website --project shop.json --dry-run
secure-my-website --project shop.json --baseline baseline.json
```

`--save-project` niczego nie wysyła i nigdy nie zastępuje pliku. `--dry-run` sprawdza projekt i pokazuje, co zrobiłoby badanie.

## Plik

Projekt to mały plik JSON:

```json
{
  "schemaVersion": 1,
  "addresses": [
    "https://example.com/",
    "https://example.com/search?q=shoes"
  ],
  "authentication": "none",
  "probeHttp3": false,
  "acceptedWarnings": []
}
```

Projekt pisany ręcznie może pominąć `authentication`, `probeHttp3` i `acceptedWarnings`. Każdy adres jest zachowany tak, jak zostanie wysłany, razem z częścią po `?`, więc nie zapisuj adresów, które niosą sekrety. Projekt może mieć do 1 MiB. Ustawienie, którego program nie zna, ustawienie podane dwa razy albo błędna wartość zatrzymują wiersz poleceń kodem `2` przed jakimkolwiek żądaniem, a komunikat je wskazuje.

Gdy projekt używa tokenu, dodaj `--bearer-stdin`, żeby go uruchomić, a w oknie wpisz token ponownie. Sam token nigdy nie jest zapisywany.

## Zaakceptuj ostrzeżenie

Niektóre ostrzeżenia są świadome, na przykład serwer testowy bez HSTS. Projekt może zaakceptować takie ostrzeżenie z powodem i, jeśli chcesz, ostatnim dniem. Ostrzeżenie zostaje w każdym raporcie. Uruchomienie projektu nie kończy się przez nie kodem `1`, a odpowiedź na górze wyniku pomija je wśród problemów do poprawy najpierw i mówi, ile ostrzeżeń strony jest zaakceptowanych. Po ostatnim dniu, liczonym w UTC, znowu się liczy.

W oknie otwórz ostrzeżenie w wyniku i wybierz **{{< program "accepted.accept" >}}**. Wpisz powód, wybierz ten adres albo każdy adres projektu i wskaż ostatni dzień, jeśli chcesz. **{{< program "project.save" >}}** go zachowa.

W pliku zaakceptowane ostrzeżenie wskazuje kontrolę i wyjaśnienie ostrzeżenia, tak jak `id` i `detailKey` w raporcie JSON:

```json
"acceptedWarnings": [
  {
    "check": "hsts",
    "detail": "detail.hstsMissing",
    "address": "https://staging.example.com/",
    "reason": "Staging has no HSTS by design. Production sends it.",
    "lastDay": "2027-03-31"
  }
]
```

Gdy ta sama kontrola ostrzeże później z innego powodu, to jest inne ostrzeżenie. `address` i `lastDay` są opcjonalne, powód to jeden wiersz do 500 znaków, a projekt może zaakceptować do 100 ostrzeżeń. Wiersz poleceń kończy się podsumowaniem: ile ostrzeżeń jest zaakceptowanych, które akceptacje minęły ostatni dzień i które do niczego nie pasowały, na przykład dlatego, że problem został naprawiony.

Format pliku projektu nie jest jeszcze zamrożony. Późniejsze wydanie może go zmienić, a jego opis powie jak.
