---
translatedFrom: d031038065da7f2a6f2c2063032ed12340ee32b7
title: Pytania i odpowiedzi
linkTitle: FAQ
layout: faq
seoTitle: "Pytania o sprawdzanie nagłówków bezpieczeństwa"
description: "Odpowiedzi o Secure My Website i nagłówkach bezpieczeństwa: czym różni się od skanerów online, dlaczego nie ma oceny, localhost, CI, prywatność i cena."
lead: "Krótkie odpowiedzi na pytania, które ludzie zadają najpierw."
faq:
  - question: Czym są nagłówki bezpieczeństwa?
    answer: "To nagłówki odpowiedzi HTTP, które mówią przeglądarce, jak chronić odwiedzających stronę: używaj tylko HTTPS (`Strict-Transport-Security`), uruchamiaj tylko dozwolone skrypty (`Content-Security-Policy`), nie zgaduj typów plików (`X-Content-Type-Options`), nie pozwalaj innym witrynom osadzać strony w ramce (`X-Frame-Options`) i inne. Większość z nich to jedna linia w konfiguracji serwera. [Kontrole](/checks) objaśniają każdy z nich."
  - question: Czym to się różni od skanera nagłówków bezpieczeństwa w sieci?
    answer: "Działa na twoim komputerze, więc sięga do serwera testowego, do `localhost` i do sieci firmowej, a adresy zostają u ciebie. Sprawdza do 20 stron witryny za jednym razem, objaśnia każdy wynik i podaje nagłówek do wysłania. Działa też w CI, gdzie kończy się błędem tylko przy nowych ostrzeżeniach."
  - question: Dlaczego nie ma punktacji ani oceny?
    answer: "Ocena ukrywa to, co ważne. Strony bez Content-Security-Policy i strony bez Referrer-Policy nie dzieli jeden punkt. Zamiast tego każdy wynik mówi, co oznacza, a najpoważniejsze problemy są pierwsze."
  - question: Moja witryna działa w przeglądarce bez problemu. Dlaczego dostaje Do poprawy?
    answer: "Witryna działa tak samo z tymi nagłówkami i bez nich. Mają znaczenie w dniu, w którym coś pójdzie nie tak: wstrzyknięty skrypt, odwiedzający we wrogim Wi-Fi, strona pokazana w cudzej ramce."
  - question: Czy sprawdzi witrynę na localhost albo w sieci firmowej?
    answer: "Tak, wpisz jej adres. Witryna na zwykłym HTTP też zadziała, a transport HTTPS będzie wtedy Do poprawy. Token nadal wymaga HTTPS z certyfikatem, któremu ufa system. Program nie używa proxy, więc w sieci, która sięga internetu tylko przez proxy, sprawdzi witryny wewnętrzne, ale nie zewnętrzne."
  - question: Czy zmienia coś na mojej witrynie?
    answer: "Nie. Wysyła żądania `GET`, jedno żądanie `HEAD`, gdy włączysz kontrolę HTTP/3, i czyta jedną stronę, `robots.txt` oraz mapy witryny, gdy poprosisz o znalezienie stron. [Co wysyła i co zachowuje](/security) wymienia wszystko."
  - question: Czy potrzebuje internetu?
    answer: "Tylko po to, żeby dotrzeć do sprawdzanych witryn i zapytać o nie Twoje serwery DNS, a także hstspreload.org, gdy włączysz listę HSTS preload. Objaśnienia są wbudowane, po angielsku i po polsku. Nie ma telemetrii, sprawdzania aktualizacji ani konta."
  - question: Czy sprawdza strony za logowaniem?
    answer: "Nie przez przeglądarkę: nie uruchamia JavaScriptu i nie loguje się. Dla API [token Bearer](/docs/bearer-token) daje odpowiedź po zalogowaniu. Ciasteczka ustawiane przez stronę logowania są sprawdzane, gdy sprawdzasz stronę logowania."
  - question: Czy mogę użyć go w CI?
    answer: "Tak. Wiersz poleceń kończy się kodem `1`, gdy kontrola ma ostrzeżenie, a z [raportem odniesienia](/docs/ci) tylko wtedy, gdy ostrzeżenie jest nowe, więc znane problemy nie psują każdego builda. `3` oznacza, że niektórych adresów nie udało się sprawdzić."
  - question: Czy to skaner podatności?
    answer: "Nie. W porządku oznacza, że sprawdzane nagłówki są ustawione tak, jak zalecają wytyczne. Nie mówi nic o kodzie, serwerze ani danych za nimi. [Uczciwe granice](/docs/limits) wymieniają, czego nie widzi."
  - question: Czy jest darmowy? Czy mogę używać go w pracy?
    answer: "Tak i tak. Jest na licencji GPL-3.0 i nic nie kosztuje. Raporty, które tworzysz, należą do ciebie."
  - question: Na jakich systemach działa?
    answer: "Windows 10 i 11, macOS i Linux. Okno i wiersz poleceń przychodzą razem, a wiersz poleceń nie potrzebuje niczego więcej na żadnym systemie. [Pobierz](/download) wymienia, czego potrzebuje okno."
---
