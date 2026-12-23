---
translatedFrom: 3ea0fa93ada0d48e7746c7b83a643c145ad2d391
title: Secure My Website
seoTitle: "Sprawdzanie nagłówków bezpieczeństwa strony, z poprawkami"
description: "Sprawdź nagłówki bezpieczeństwa swojej strony: HSTS, CSP, CORS, ciasteczka i 23 inne. Zobacz, co poprawić najpierw, zapisz raport, uruchom w CI. Za darmo."
hero:
  eyebrow: Sprawdzanie nagłówków bezpieczeństwa
  lead: "**Secure My Website** sprawdza nagłówki bezpieczeństwa Twojej strony i mówi prostymi słowami, co poprawić najpierw. Wysyła kilka zwykłych żądań, czyta nagłówki i HTML, które mówią przeglądarce, jak chronić odwiedzających, i przy każdym problemie podaje nagłówek i wartość do wysłania."
checks:
  eyebrow: Dwadzieścia siedem kontroli
  title: Wszystko, co jedna odpowiedź mówi o bezpieczeństwie odwiedzających
  text: "Kontrole czytają odpowiedź strony, którą wpiszesz, przekierowania po drodze do niej i HTML strony, a potem to, co odpowiada http:// Twojej strony, jej security.txt i to, komu jej DNS pozwala wystawiać certyfikaty i wysyłać pocztę domeny, czy ten DNS jest podpisany, a poczta do domeny szyfrowana, czy strona działa przez IPv6, a po włączeniu także to, czy strona jest na liście HSTS preload i czy da się pobrać pliki, które nigdy nie powinny być publiczne. Każdy wynik mówi, co oznacza dla odwiedzających, a przy problemie, co wysłać zamiast tego."
  link:
    text: Co sprawdza każda kontrola
    page: /checks
window:
  eyebrow: Program z oknem
  title: Wpisz adres, przeczytaj odpowiedź
  text: "Okno zaczyna każdy wynik jednym zdaniem. Gdy strona ma problemy, na górze stoją do trzech z nich, najpoważniejszy pierwszy, każdy z nagłówkiem do wysłania."
  steps:
    - "Wpisz adres strony albo wklej listę do 20 adresów."
    - "Wybierz **Sprawdź**. Na górze otworzy się odpowiedź i problemy do poprawy w pierwszej kolejności."
    - "Otwórz kontrolę, żeby zobaczyć, co to oznacza, co zrobić i szczegóły techniczne."
    - "Zapisz wynik jako raport HTML, Markdown albo JSON albo porównaj go z wcześniejszym."
  alt: "Okno Secure My Website na Windows: wpisany i sprawdzony adres example.com, odpowiedź z trzema problemami do poprawy w pierwszej kolejności, otwarta kontrola HSTS z wyjaśnieniem i tym, co zrobić, menu zapisu raportu jako HTML, Markdown albo JSON i ten sam wynik po polsku."
  link:
    text: Jak działa okno
    page: /docs/window
cli:
  eyebrow: Wiersz poleceń i CI
  title: Ten sam silnik w Twoim pipeline
  text:
    - "`secure-my-website` daje tę samą odpowiedź co okno, w terminalu albo jako plik raportu. Oba korzystają z jednego silnika, więc nie mogą się różnić."
    - "W CI porównuj każde uruchomienie z raportem zapisanym wcześniej. Zadanie kończy się błędem tylko przy nowym ostrzeżeniu, więc znane problemy nie psują każdego builda."
  commands:
    - "# Jedna strona, odpowiedź w terminalu"
    - "secure-my-website https://example.com/"
    - "# Raport do dołączenia do zgłoszenia"
    - "secure-my-website https://example.com/ --html --output report.html"
    - "# Błąd tylko przy nowych ostrzeżeniach"
    - "secure-my-website --project shop.json --baseline baseline.json"
  link:
    text: Uruchom w CI
    page: /docs/ci
why:
  eyebrow: Po co to jest
  title: Każdy nagłówek to jedna linia, łatwa do pomylenia
  items:
    - title: Przeglądarka nic nie mówi
      text: "Content-Security-Policy, który przepuszcza wstrzyknięty skrypt, HSTS na stronie głównej, ale nie na stronie, na którą prowadzi przekierowanie, ciasteczko bez `Secure` ustawiane przez stronę logowania, której nikt nie sprawdza. Strona działa tak samo, więc nikt tego nie zauważa."
    - title: Ocena nie mówi, co wysłać
      text: "Skanery nagłówków w internecie odpowiadają literą dla jednej publicznej strony. Secure My Website podaje nagłówek i wartość na start i wyjaśnia, dlaczego to ważne, komuś, kto widzi to pierwszy raz."
    - title: Sięga tam, gdzie Twój komputer
      text: "Do serwera testowego, strony na localhost albo w sieci firmy, tak samo łatwo jak do publicznej strony. Sprawdzane adresy nie trafiają nigdzie indziej, chyba że włączysz pytanie o listę HSTS preload."
    - title: Dla QA i małych zespołów
      text: "Do 20 stron w jednym badaniu, raporty do zgłoszenia albo pull requesta, projekty do powtarzania badania i bramka w CI, która jest zielona, dopóki coś się naprawdę nie pogorszy."
promises:
  eyebrow: Ostrożny z założenia
  title: Bezpieczny dla Twoich własnych stron
  items:
    - title: Tylko zwykłe żądania
      text: "Pyta o stronę, o jej adres z http:// i o jej security.txt, a potem jeszcze raz o stronę tak, jak zapytałyby inne witryny, i pobiera zasadę szyfrowania poczty jej domeny. Bez ładunków ataku i bez zgadywania haseł. Plików, które nie powinny być publiczne, szuka tylko wtedy, gdy to włączysz."
    - title: Certyfikaty zawsze sprawdzane
      text: "Nie ma przełącznika, który wyłącza sprawdzanie certyfikatów. Token trafia tylko do wpisanych adresów HTTPS i nigdy nie idzie za przekierowaniem."
    - title: Bez konta i telemetrii
      text: "Łączy się tylko ze sprawdzanymi stronami i z adresem zasady szyfrowania poczty ich domeny, pyta o nie serwery DNS Twojego komputera, a hstspreload.org tylko wtedy, gdy to włączysz. Bez sprawdzania aktualizacji, bez historii badań i bez konta."
    - title: Raporty, które nic nie uruchamiają
      text: "Raport HTML nie uruchamia skryptów i nic nie wczytuje po otwarciu. Jego własny Content-Security-Policy blokuje każde żądanie."
    - title: Twoje pliki zostają Twoje
      text: "Zapisuje tylko tam, gdzie wskażesz, i nigdy nie zastępuje istniejącego pliku."
    - title: Otwarty kod
      text: "GPL-3.0, na GitHubie. Przeczytaj, co robi, zbuduj go sam i używaj w pracy za darmo."
  link:
    text: Co wysyła i co zachowuje
    page: /security
cta:
  title: Sprawdź swoją stronę
  text: "Windows, macOS i Linux. Okno i wiersz poleceń w komplecie, za darmo."
---
