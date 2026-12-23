---
translatedFrom: 9c05a74f37aafe9d113a98388968b95772e60d09
title: Pierwsze sprawdzenie
seoTitle: "Sprawdź nagłówki bezpieczeństwa strony w dwie minuty"
description: "Sprawdź nagłówki bezpieczeństwa jednej strony w oknie albo w wierszu poleceń i przeczytaj odpowiedź: co poprawić najpierw i co znalazła każda kontrola."
lead: "Wybierz stronę swojej witryny, sprawdź ją i przeczytaj, co poprawić najpierw. Zajmie to około dwóch minut."
---

## Wybierz stronę

Każdy adres się nada: publiczna strona, serwer testowy, strona na `localhost` albo w sieci firmy. Secure My Website działa na Twoim komputerze, więc sięga tam, gdzie Twój komputer. Adres bez `http://` ani `https://` dostaje `https://`.

Sprawdzaj tylko swoje strony albo te, do których sprawdzania masz zgodę. Program wysyła to samo żądanie `GET`, które wysyła przeglądarka, gdy ktoś otwiera stronę, i kilka dodatkowych pytań do strony i do DNS. Każde z nich wymienia [Co wysyła](/security).

## W oknie

1. Uruchom `secure-my-website-desktop`.
2. Wpisz adres i wybierz **{{< program "inspect.start" >}}**.
3. Przeczytaj odpowiedź na górze: jedno zdanie, a gdy strona ma problemy, do trzech z nich pod **{{< program "summary.startWith" >}}**. Wybierz jeden, żeby przejść do jego kontroli.
4. Otwórz dowolną kontrolę, żeby zobaczyć **{{< program "finding.meaning" >}}**, **{{< program "finding.nextStep" >}}** i **{{< program "finding.technical" >}}**.

## W wierszu poleceń

```
secure-my-website https://example.com/
```

Najpierw jest odpowiedź, potem kontrole w grupach, potem szczegóły techniczne: status HTTP, protokół, wersja TLS, certyfikat i to, co zobaczyła każda kontrola. Polecenie kończy się kodem `0`, gdy żadna kontrola nie ma ostrzeżenia, i kodem `1`, gdy któraś ma, więc skrypt albo zadanie CI może na tej podstawie działać. Wiersz poleceń mówi po angielsku.

## Co zrobić z odpowiedzią

Zacznij od problemów pod **{{< program "summary.startWith" >}}**. Każdy podaje nagłówek i wartość na start, na przykład `Strict-Transport-Security` z `max-age=31536000`. Zmień konfigurację serwera, proxy albo CDN, potem sprawdź stronę jeszcze raz.

[Jak czytać wynik](/docs/read-the-result) wyjaśnia grupy i znaki, a [kontrole](/checks) szczegółowo opisują każdy nagłówek.

## Potem

- [Sprawdź kilka stron naraz](/docs/several-pages), bo każda strona może wysyłać inne nagłówki.
- [Zapisz raport](/docs/reports), żeby dołączyć go do zgłoszenia.
- [Uruchom w CI](/docs/ci), żeby zniknięcie nagłówka psuło build.
