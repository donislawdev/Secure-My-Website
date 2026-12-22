---
translatedFrom: dfc7f630296046f75fe81cf093b0704634e0b090
title: Lista HSTS preload
linkTitle: Lista HSTS preload
seoTitle: "Lista HSTS preload: czy jest na niej Twoja strona"
description: "Sprawdź, czy Twoja strona jest na liście HSTS preload, czy może z niej wypaść i dlaczego samo słowo preload w nagłówku nic nie daje."
check: preloadlist
headers: ["Strict-Transport-Security"]
lead: "Przeglądarki mają wbudowaną listę stron, które otwierają tylko przez HTTPS, nawet przy pierwszej wizycie."
sources:
  - "[hstspreload.org](https://hstspreload.org/)"
  - "[MDN: Preloading Strict Transport Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security#preloading_strict_transport_security)"
---

## Co to jest

[Strict-Transport-Security](/checks/strict-transport-security) działa od drugiej wizyty: przeglądarka musi raz otworzyć stronę, żeby się dowiedzieć, że ta chce tylko HTTPS. Lista HSTS preload zamyka tę lukę. Jest wbudowana w przeglądarki, więc nawet pierwszego żądania nie wysyłają bez szyfrowania.

Samo słowo `preload` w nagłówku nie wpisuje strony na listę. Ktoś musi jeszcze zgłosić domenę na hstspreload.org.

## Co sprawdza program

Tylko po włączeniu: w oknie zaznacz {{< program "preloadList.option" >}} obok {{< program "check.preloadlist" >}}, a w wierszu poleceń dodaj `--preload-list`. Domyślnie jest wyłączone, bo pytanie trafia do hstspreload.org, czyli usługi, która prowadzi listę Chrome, a nie do Twojej strony. Usługa poznaje nazwę każdego sprawdzanego hosta, więc nie włączaj tego dla stron, które nie są jeszcze publiczne.

Program pyta raz na host w badaniu, bez tokenu, i nie wysyła nic poza nazwą hosta. O adres IP i o nazwę, która działa tylko wewnątrz sieci, nie pyta. Plik projektu nigdy tego nie włącza. Potem porównuje odpowiedź z nagłówkiem strony, którą przeczytał.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "review" >}} | Strona jest na liście, ale sprawdzony adres nie spełnia już jej wymagań, więc może z niej wypaść. |
| {{< status "review" >}} | Strona jest oznaczona do usunięcia z listy. |
| {{< status "review" >}} | Nagłówek zawiera słowo `preload`, ale strony nie ma na liście. |
| {{< status "info" >}} | Strony nie ma na liście, czeka na dodanie albo hstspreload.org nie odpowiedział. |
| {{< status "pass" >}} | Na liście jest strona albo domena nad nią. |
| {{< status "notApplicable" >}} | Kontrola nie została włączona albo adres jest adresem IP lub nazwą prywatną. |

Brak strony na liście to nie problem. Osoby prowadzące listę zalecają HSTS, a samego preload nie zalecają.

## Zanim zgłosisz stronę

- Każda subdomena musi działać przez HTTPS, także wewnętrzne, takie jak `intranet.example.com`, bo lista obejmuje je wszystkie.
- Zejście z listy trwa miesiące, bo przeglądarki muszą się zaktualizować.
- Główna domena musi wysyłać ten nagłówek, a jej adres `http://` przekierowywać na HTTPS na tym samym hoście:

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

Jeśli nie planujesz zgłaszać strony, pomiń `preload`. Z tym słowem w nagłówku może ją zgłosić każdy.
