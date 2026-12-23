---
translatedFrom: 9de20adcc3dc2b147140659397ec024cc98bf75b
title: Uczciwe granice
seoTitle: "Czego Secure My Website nie sprawdza"
description: "Czego Secure My Website nie widzi: bez JavaScriptu, bez logowania przez przeglądarkę, bez proxy, do 20 stron i nie jest skanerem podatności."
lead: "Narzędzie, które po cichu robi mniej, niż się wydaje, jest gorsze od takiego, które to mówi. Oto czego Secure My Website nie robi."
---

## Jedna strona na adres, bez przeglądarki

Czyta nagłówki i HTML strony takie, jakie przychodzą. Nie uruchamia JavaScriptu, nie klika po stronie i nie loguje się przez przeglądarkę. Nagłówka, który pojawia się dopiero po zalogowaniu, ani ciasteczka ustawianego przez skrypt nie widać. Dla API [token Bearer](/docs/bearer-token) daje odpowiedź po zalogowaniu.

## To, co deklaruje strona, a nie to, co zrobi przeglądarka

Polityka może być poprawna na papierze, a mimo to psuć stronę albo zostać obejściem przez jej własny kod. Przy CORS pyta też tak, jak zapytałoby kilka innych witryn, ale nie wysyła żądania wstępnego. Wypróbuj zmianę w przeglądarce, zanim na niej polegniesz.

## To nie jest skaner podatności

{{< program "status.pass" >}} oznacza, że sprawdzane nagłówki są ustawione tak, jak zalecają wytyczne. Nie mówi nic o kodzie, serwerze ani danych za nimi. Celowo nie ma ogólnej oceny.

## Każda strona może wysyłać inne nagłówki

Strona błędu, strona logowania albo strona za inną regułą CDN mogą różnić się od strony głównej. Sprawdź strony, które są ważne, albo pozwól, żeby **{{< program "pages.find" >}}** je podpowiedziało.

## Próbka, nie pełzanie po witrynie

Jedno badanie sprawdza do {{< fact "maxScanAddresses" >}} adresów. Program nie chodzi po linkach między stronami.

## Bez proxy

Łączy się bezpośrednio ze stroną i nie używa systemowego proxy ani `HTTPS_PROXY`. W sieci, która sięga internetu tylko przez proxy, sprawdzi strony wewnętrzne, ale nie zewnętrzne.

## Formaty plików nie są jeszcze zamrożone

Późniejsze wydanie może zmienić raport JSON i plik projektu, a jego opis powie jak.

## Okno było sprawdzane ręcznie na Windows

Na macOS i Linuksie jest budowane i testowane automatycznie przy każdej zmianie.
