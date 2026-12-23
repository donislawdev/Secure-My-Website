---
translatedFrom: eba60ad9f5959288e3cc4aa5683a9c098e984063
title: Okno programu
seoTitle: "Program z oknem: sprawdzanie nagłówków bezpieczeństwa"
description: "Sprawdzaj nagłówki bezpieczeństwa w oknie Secure My Website: dodawaj adresy, szukaj stron witryny, czytaj odpowiedź, zapisuj i porównuj raporty."
lead: "Okno robi wszystko to, co wiersz poleceń, z odpowiedzią ułożoną do przeczytania jednym spojrzeniem. Mówi po angielsku i po polsku."
---

{{< window alt="Okno Secure My Website na Windows: wpisany i sprawdzony adres example.com, odpowiedź z trzema problemami do poprawy w pierwszej kolejności, otwarta kontrola HSTS z wyjaśnieniem i tym, co zrobić, menu zapisu raportu jako HTML, Markdown albo JSON i ten sam wynik po polsku." >}}

## Sprawdź stronę

Wpisz adres i wybierz **{{< program "inspect.start" >}}**. Wynik zaczyna się odpowiedzią: jednym zdaniem, a gdy strona ma problemy, do trzech z nich pod **{{< program "summary.startWith" >}}**. Wybierz jeden, żeby przejść do jego kontroli.

Dalej są kontrole w grupach: **{{< program "status.warning" >}}**, **{{< program "status.review" >}}** i **{{< program "status.pass" >}}**. Wyniki, które niczego nie wymagają, czekają zwinięte pod **{{< program "checks.folded" >}}**. Wybierz kontrolę, żeby otworzyć **{{< program "finding.meaning" >}}**, **{{< program "finding.nextStep" >}}** i **{{< program "finding.technical" >}}**, albo wybierz **{{< program "checks.expandAll" >}}**.

## Sprawdź kilka stron

**{{< program "scan.add" >}}** pod polem adresu dodaje do badania kolejną stronę, do {{< fact "maxScanAddresses" >}}. Wklejenie listy z jednym adresem w wierszu wypełnia pola od razu. W trakcie badania okno pokazuje, który adres sprawdza, a **{{< program "scan.stop" >}}** zapisuje resztę jako niesprawdzoną.

**{{< program "pages.find" >}}** szuka stron w linkach na jednej ze stron i w mapach witryny albo w pliku i podpowiada, które sprawdzić. [Kilka stron](/docs/several-pages) wyjaśnia, jak wybierana jest próbka.

## Zapisz i porównaj

**{{< program "export.title" >}}** w nagłówku wyniku zapisuje go jako HTML, Markdown albo JSON, bez kolejnego żądania. **{{< program "compare.savedAction" >}}** stawia go obok wcześniejszego raportu i oznacza każde nowe ostrzeżenie. **{{< program "import.title" >}}** w górnym pasku pokazuje zapisany raport JSON bez wysyłania czegokolwiek. Szczegóły w [Raportach](/docs/reports).

## Zachowaj badanie na później

**{{< program "project.save" >}}** i **{{< program "project.open" >}}** w górnym pasku zapisują adresy i opcje badania w pliku projektu. Otwarcie projektu wypełnia formularz i niczego nie wysyła. Ostrzeżenie, które świadomie zostawiasz, można zaakceptować w projekcie: otwórz je w wyniku i wybierz **{{< program "accepted.accept" >}}**. Obie rzeczy wyjaśniają [Projekty](/docs/projects).

## Język

Menu języka w górnym pasku przełącza okno między angielskim a polskim, a okno otwiera się w języku wybranym ostatnio. Raporty zapisane z okna są w jego języku.
