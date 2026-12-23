---
translatedFrom: d5a4e5ff789ea6f904c4be89ceaff3f837b0255c
title: Uczciwe granice
seoTitle: "Czego Secure My Website nie sprawdza"
description: "Czego Secure My Website nie widzi: bez JavaScriptu, bez logowania przez przeglądarkę, bez proxy, do 20 stron i nie jest skanerem podatności."
lead: "Narzędzie, które po cichu robi mniej, niż się wydaje, jest gorsze od takiego, które to mówi. Oto czego Secure My Website nie robi."
---

## Jedna strona na adres, bez przeglądarki

Czyta nagłówki i HTML strony takie, jakie przychodzą. Nie uruchamia JavaScriptu, nie klika po stronie i nie loguje się przez przeglądarkę. Nagłówka, który pojawia się dopiero po zalogowaniu, ani ciasteczka ustawianego przez skrypt nie widać. Dla API [token Bearer](/docs/bearer-token) daje odpowiedź po zalogowaniu.

## To, co deklaruje strona, a nie to, co zrobi przeglądarka

Polityka może być poprawna na papierze, a mimo to psuć stronę albo zostać obejściem przez jej własny kod. Przy CORS pyta jako kilka zmyślonych witryn, więc nie znajdzie reguły, która wpuszcza jakąś inną nazwę. Wypróbuj zmianę w przeglądarce, zanim na niej polegniesz.

## To nie jest skaner podatności

{{< program "status.pass" >}} oznacza, że sprawdzane nagłówki są ustawione tak, jak zalecają wytyczne. Nie mówi nic o kodzie, serwerze ani danych za nimi. Celowo nie ma ogólnej oceny.

## Poczta, DNSSEC i IPv6

[SPF](/checks/spf), [DMARC](/checks/dmarc), [MTA-STS](/checks/mta-sts) i [DNSSEC](/checks/dnssec) program czyta dla zarejestrowanej domeny strony. Gdy Twoja poczta używa innej domeny, sprawdź stronę pod nią. Program nie łączy się z serwerami poczty i nie sprawdza podpisów DNSSEC, tylko klucze. To, czy strona [działa przez IPv6](/checks/ipv6), powie tylko z komputera, który ma IPv6.

## Każda strona może wysyłać inne nagłówki

Strona błędu, strona logowania albo strona za inną regułą CDN mogą różnić się od strony głównej. Sprawdź strony, które są ważne, albo pozwól, żeby **{{< program "pages.find" >}}** je podpowiedziało.

## Próbka, nie pełzanie po witrynie

Jedno badanie sprawdza do {{< fact "maxScanAddresses" >}} adresów. **{{< program "pages.find" >}}** czyta linki z jednej strony, którą podasz, a nie ze stron, do których prowadzą.

## Bez proxy

Łączy się bezpośrednio ze stroną i nie używa systemowego proxy ani `HTTPS_PROXY`. W sieci, która sięga internetu tylko przez proxy, sprawdzi strony wewnętrzne, ale nie zewnętrzne.

## Formaty plików nie są jeszcze zamrożone

Późniejsze wydanie może zmienić raport JSON i plik projektu, a jego opis powie jak.

## Okno było sprawdzane ręcznie na Windows

Na macOS i Linuksie jest budowane i testowane automatycznie przy każdej zmianie.
