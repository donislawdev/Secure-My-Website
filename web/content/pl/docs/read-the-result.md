---
translatedFrom: 50480f537b776bed76d0b957e064c7b3618dbce1
title: Jak czytać wynik
seoTitle: "Jak czytać wynik sprawdzenia nagłówków bezpieczeństwa"
description: "Co znaczy odpowiedź na górze wyniku, jak kontrole dzielą się na Do poprawy, Warto sprawdzić i W porządku i co mówi znak każdego statusu."
lead: "Każdy wynik mówi te same rzeczy w tej samej kolejności: jedno zdanie, problemy do poprawy najpierw, potem każdą kontrolę w jej grupie."
---

## Odpowiedź na górze

Wynik zaczyna się jednym zdaniem, które mówi, czy strona jest w porządku. Gdy strona ma problemy, pod **{{< program "summary.startWith" >}}** stoją do trzech z nich, najpoważniejszy pierwszy. Każdy podaje nagłówek i radę swojej kontroli.

Celowo nie ma ogólnej oceny ani punktów. Strona bez Content-Security-Policy i strona bez Referrer-Policy nie różnią się o jeden punkt. Waga każdego problemu wynika z punktacji [Mozilla HTTP Observatory](https://developer.mozilla.org/en-US/observatory), więc najważniejsze problemy są pierwsze.

## Grupy

| Grupa | Co oznacza |
|---|---|
| {{< status "warning" >}} | Brakuje ochrony albo jest słaba, a kontrola mówi, co wysłać zamiast tego. |
| {{< status "review" >}} | Ustawienie dobre dla jednych stron, a dla innych nie, na przykład HSTS krótszy niż pół roku albo CORS, który pozwala każdej stronie czytać odpowiedź. |
| {{< status "pass" >}} | Nagłówek jest ustawiony tak, jak zalecają wytyczne. |
| {{< status "info" >}} | Coś, o czym warto wiedzieć, co niczego nie wymaga, na przykład brak Permissions-Policy, który jest opcjonalny. |
| {{< status "notApplicable" >}} | Kontrola nie dotyczy tej odpowiedzi, na przykład kontrola strony przy odpowiedzi JSON. |

**{{< program "status.info" >}}** i **{{< program "status.notApplicable" >}}** czekają zwinięte pod **{{< program "checks.folded" >}}**. W terminalu, który pokazuje kolory, każdy status ma kolor i znak. Wyjście do pliku albo potoku nie ma kodów kolorów, podobnie jak każde wyjście, gdy ustawiona jest zmienna `NO_COLOR`.

## Kontrola, która nie może ocenić

Gdy program nie może tego stwierdzić, mówi to wprost, zamiast zgadywać. Nagłówek wysłany dwa razy z różnymi wartościami, polityka za długa do przeczytania albo przekierowanie, na którym zatrzymało się badanie, dają wynik, który mówi, dlaczego kontrola nie mogła ocenić strony. [Lista kontroli](/checks#shared) pokazuje te odpowiedzi w całości.

## Otwórz kontrolę

Wybierz kontrolę albo **{{< program "checks.expandAll" >}}**, żeby zobaczyć trzy części:

- **{{< program "finding.meaning" >}}** - co wynik oznacza dla odwiedzających i co może pójść źle.
- **{{< program "finding.nextStep" >}}** - nagłówek i wartość na start, tylko gdy jest coś do zrobienia.
- **{{< program "finding.technical" >}}** - co zobaczyła kontrola: dyrektywy, odczytane wartości, certyfikat i przekierowania.

## Czego wynik nie mówi

Strona w porządku ma sprawdzane nagłówki ustawione tak, jak zalecają wytyczne. Nie mówi to nic o kodzie, serwerze ani danych za nimi: Secure My Website nie jest skanerem podatności. [Uczciwe granice](/docs/limits) wymieniają, czego nie widzi.
