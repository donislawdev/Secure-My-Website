---
translatedFrom: e52a0210abffa2322fcaaddd40ba70000d065f3c
title: Sprawdź kilka stron
seoTitle: "Nagłówki bezpieczeństwa wielu stron albo z mapy witryny"
description: "Sprawdź do 20 stron witryny w jednym badaniu, z listy albo z pliku, albo pozwól programowi znaleźć próbkę w linkach i mapach witryny."
lead: "Każda strona witryny może wysyłać inne nagłówki. Jedno badanie sprawdza do 20 adresów i zapisuje jeden raport."
---

## Dlaczego więcej niż jedna strona

Strona błędu, strona logowania albo strona za inną regułą CDN mogą wysyłać inne nagłówki niż strona główna. Ciasteczko często ustawia tylko strona logowania, a HSTS czasem tylko strona główna. Sprawdź strony, które są ważne, albo pozwól programowi je podpowiedzieć.

## Dodaj adresy

Jedno badanie sprawdza do {{< fact "maxScanAddresses" >}} adresów, jeden po drugim, w podanej kolejności, i zapisuje jeden raport.

- **W oknie** wybierz **{{< program "scan.add" >}}** albo wklej do pola adresu listę z jednym adresem w wierszu.
- **W wierszu poleceń** podaj kilka adresów albo plik UTF-8 z jednym adresem w wierszu w opcji `--url-list`. Puste wiersze i wiersze zaczynające się od `#` są pomijane, a plik może mieć do 8 MiB.

```
secure-my-website https://example.com/ https://example.com/login
secure-my-website --url-list pages.txt
```

Cała lista jest sprawdzana przed pierwszym żądaniem. Błędny adres, adres powtórzony na liście albo więcej niż {{< fact "maxScanAddresses" >}} adresów zatrzymują badanie kodem `2`, a komunikat wskazuje adres albo wiersz pliku. Dwa adresy różniące się tylko częścią po `?` albo `#` liczą się jako jeden, bo raport tej części nie zachowuje.

Adres trwa zwykle kilka sekund. Każda część jego sprawdzenia ma własny limit, najwyżej 15 sekund, więc adres, którego serwery nie odpowiadają, może trwać prawie dwie minuty, a z odsłoniętymi plikami kilka minut dłużej. Okno pokazuje, który adres sprawdza, na co ten adres czeka i jak długo trwa badanie. Gdy jeden się nie uda, badanie trwa dalej, raport mówi, dlaczego ten adres nie ma wyniku, a wiersz poleceń kończy się kodem `3`.

## Znajdź strony do sprawdzenia

**{{< program "pages.find" >}}** w oknie albo `--find-pages` w wierszu poleceń szuka ich w dwóch miejscach:

- **W linkach na stronie, którą podasz**, na przykład na stronie głównej. Mapa witryny powstaje dla wyszukiwarek, więc często brakuje w niej strony logowania, koszyka i konta, a menu strony do nich prowadzi. Program czyta tylko tę jedną stronę i nie widzi linków, które dodaje JavaScript w przeglądarce. Aby znaleźć więcej, szukaj jeszcze raz z adresem innej strony.
- **W mapach jej witryny**: w wierszach `Sitemap:` z `robots.txt`, a gdy ich nie ma, w `/sitemap.xml`, oraz w plikach indeksu map, do których prowadzą.

Pyta tylko tę samą witrynę, nigdy nie wysyła tokenu i kończy po 50 mapach albo 60 sekundach. Dla adresu mapy witryny pokazuje tylko strony z tej mapy, a `--sitemap` w wierszu poleceń przeszukuje mapy witryny bez linków ze strony.

Nada się też plik: mapa witryny (`.xml` albo `.xml.gz`), plik CSV albo lista tekstowa, do 50 MiB, a odczyt pliku niczego nie wysyła. W pliku CSV adresy pochodzą z kolumny `url` albo `address`, a jeśli takiej nie ma, z pierwszej kolumny pełnych adresów. Zapisz go w UTF-8. Program zachowuje do 10 000 stron.

```
secure-my-website --find-pages https://example.com/ --html --output pages.html
secure-my-website --sitemap https://example.com/ --json --output pages.json
secure-my-website --pages-from pages.csv --save-url-list pages.txt
secure-my-website --url-list pages.txt
```

## Podpowiedziana próbka

Próbka to strona główna, potem po jednej stronie z każdej sekcji witryny i każdego poziomu pod nią, do {{< fact "maxScanAddresses" >}}. To punkt wyjścia, a nie każdy rodzaj strony w witrynie.

Link zostaje na liście, ale poza próbką, gdy jego otwarcie może coś zrobić albo dać plik: ma `?` w adresie, na przykład `/shop/?add-to-cart=12`, kończy się jak plik, na przykład `.pdf`, albo wygląda na wylogowanie, wypisanie się lub usunięcie czegoś.

Okno pokazuje znalezione strony według sekcji, z zaznaczoną próbką. Przefiltruj listę, zmień zaznaczenie i wybierz **{{< program "pages.use" >}}**. Nic nie jest sprawdzane, dopóki nie wybierzesz **{{< program "inspect.start" >}}**. W wierszu poleceń `--save-url-list FILE` zapisuje zamiast tego wszystkie znalezione strony, z podpowiedzianymi aktywnymi i pozostałymi wyłączonymi znakiem `#`, gotowe do edycji i sprawdzenia opcją `--url-list`.

To próbka, nie pełzanie po witrynie: program nie przechodzi do linków ze stron, które znalazł.
