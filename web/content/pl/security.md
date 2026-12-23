---
translatedFrom: a08e60577cde4577aeab7da88fc229ee46abe024
title: Co wysyła i co zachowuje
seoTitle: "Czy Secure My Website jest bezpieczny? Co wysyła i zachowuje"
description: "Co dokładnie Secure My Website wysyła do sprawdzanych witryn, co zapisuje na twoim komputerze, co ujawnia raport i jak zgłosić problem bezpieczeństwa."
lead: "Secure My Website działa na twoim komputerze, łączy się tylko z witrynami, które sprawdzasz, i z adresem, pod którym ich domena trzyma zasadę szyfrowania poczty, pyta o nie serwery DNS Twojego komputera, a jedną inną usługę tylko wtedy, gdy to włączysz. Ta strona wymienia wszystko, co wysyła, i wszystko, co zachowuje."
---

## Co wysyła

- Żądania `GET` do wpisanych adresów. Bez tokenu idzie za maksymalnie pięcioma przekierowaniami w obrębie tej samej witryny albo z `http://` na `https://` na tym samym hoście. Przekierowania na inny host albo z HTTPS z powrotem na HTTP są zgłaszane, a nie wykonywane.
- Z ostatecznej strony czyta HTML, do 2 MB, tylko po to, żeby zobaczyć, co strona ładuje: adresy jej skryptów, stylów, obrazów, ramek i formularzy oraz jej znaczniki `<meta>`. Nie uruchamia żadnego skryptu i nie pobiera żadnego z tych adresów. Stron skompresowanych nie czyta.
- Dla adresu `https://` jedno żądanie `GET` do `http://` tego samego hosta (port 80, ścieżka `/`) i jedno żądanie `GET` do `/.well-known/security.txt` przez HTTPS, każde raz na host w badaniu i nigdy z tokenem. Żądanie do `http://` nie jest szyfrowane, więc inni w sieci mogą zobaczyć nazwę hosta i odpowiedź.
- Dla adresu `https://` jedno albo dwa połączenia ze stroną, w których program proponuje tylko TLS 1.1 i TLS 1.0, raz na host w badaniu, żeby sprawdzić, czy serwer nadal przyjmuje te [stare wersje](/checks/https). Każde zamyka po pierwszej odpowiedzi. Niesie nazwę hosta, jak każde połączenie ze stroną, a nie niesie żądania, tokenu ani ciasteczek.
- Dla adresu `https://` pytania do serwerów DNS ustawionych na Twoim komputerze o rekordy CAA hosta i każdej domeny nad nim, raz na host w badaniu. Nie są szyfrowane, jak większość pytań do DNS. O adres IP i o nazwę, która działa tylko wewnątrz sieci, taką jak `localhost`, program nie pyta.
- Pytania do tych samych serwerów DNS o rekordy [SPF](/checks/spf) i [DMARC](/checks/dmarc) zarejestrowanej domeny każdego adresu, na przykład `example.com` dla `www.example.com`: o rekordy TXT domeny, `_dmarc.example.com` i `_dmarc.com` oraz nazw, które dołącza jej rekord SPF, raz na domenę w badaniu.
- Pytania do tych samych serwerów DNS o serwery poczty tej domeny, jej rekord [MTA-STS](/checks/mta-sts) pod nazwą `_mta-sts.example.com` i rekord TXT pod nazwą `_smtp._tls.example.com`, raz na domenę w badaniu. Gdy jest rekord MTA-STS, jedno żądanie `GET` o `/.well-known/mta-sts.txt` pod nazwą `mta-sts` domeny, na przykład `mta-sts.example.com`, czyli pod adres, z którego zasadę pobiera każdy serwer poczty, bez tokenu i bez przekierowań. Z serwerem poczty program nigdy się nie łączy.
- Pytania do tych samych serwerów DNS o klucze [DNSSEC](/checks/dnssec) tej domeny i te, które wskazuje domena nad nią, raz na domenę w badaniu.
- Pytania do tych samych serwerów DNS o adresy [IPv6](/checks/ipv6) każdego hosta, raz na host i port w badaniu. Jeśli Twój komputer sam ma publiczny adres IPv6, program otwiera połączenie z jednym z nich i zamyka je, niczego nie wysyłając, a gdy pierwszy go nie przyjmie, próbuje drugiego.
- Gdy te serwery DNS nie mogą podać długiej odpowiedzi w całości, a nie umie tego wiele domowych routerów, to samo pytanie idzie do najwyżej trzech serwerów DNS samej domeny, czyli tych, od których odpowiedź dostaje każdy serwer DNS. Program pyta tylko publiczne adresy.
- Dla adresu `https://` do czterech dodatkowych żądań `GET` na adres, na którym skończyło się sprawdzenie, każde z inną witryną w nagłówku `Origin`, żeby zobaczyć, które witryny mogą odczytać odpowiedź: `https://secure-my-website.invalid`, `null`, nazwa hosta z dopiskiem `.secure-my-website.invalid` i `http://` tego samego hosta. Nigdy z tokenem, bez przekierowań, a z odpowiedzi czyta tylko nagłówki CORS. Gdy pierwsze może odczytać odpowiedź albo witryna odpowie 429 (za dużo żądań), pozostałych nie wysyła.
- Po nich jedno żądanie `OPTIONS`, czyli pytanie, które przeglądarka zadaje, zanim pozwoli stronie innej witryny wysłać coś, czego formularz nie wyśle, na przykład JSON. Pyta jako `https://secure-my-website.invalid`, nie niesie tokenu, ciasteczek ani danych, nie idzie za przekierowaniami i niczego na stronie nie zmienia. Po odpowiedzi 429 program go nie wysyła.
- Żadnych ciasteczek, JavaScriptu, ponowień ani proxy. Certyfikaty są zawsze sprawdzane i nie ma przełącznika, który to wyłącza.
- Jedno żądanie `HEAD` do `/` przez HTTP/3, bez tokenu, tylko gdy włączysz kontrolę HTTP/3.
- Tylko gdy włączysz [listę HSTS preload](/checks/hsts-preload-list), jedno żądanie `GET` do `https://hstspreload.org` na każdy publiczny host badania, bez tokenu. Podaje nazwę hosta, nigdy resztę adresu, więc usługa poznaje, które witryny sprawdzasz. Plik projektu nigdy tego nie włącza.
- Tylko gdy włączysz [szukanie odsłoniętych plików](/checks/exposed-files), jedno żądanie `GET` o stronę, której nie ma, żeby sprawdzić, czy strona błędu pokazuje szczegóły debugowania, i jedno o każdy z {{< fact "exposedFiles" >}} plików, które nigdy nie powinny być publiczne, na przykład `/.env` i `/.git/HEAD`, raz na każdą witrynę badania, a potem tak samo w pierwszym folderze każdego adresu, na przykład `/app/`, najwyżej w {{< fact "exposedFilesMaxFolders" >}} folderach witryny, a potem po jednym o każdy z najwyżej {{< fact "exposedFilesMaxListingFolders" >}} folderów, z których każda strona ładuje pliki, na przykład `/assets/js/`, żeby sprawdzić, czy pokazuje listę swoich plików, a potem po jednym o mapę źródeł każdego z najwyżej {{< fact "exposedFilesMaxSourceMaps" >}} skryptów, które ładuje każda strona, na przykład `/assets/app.js.map`. W Spring Boot pyta o listę punktów końcowych, nigdy o sam zrzut pamięci. Nigdy z tokenem ani ciasteczkami, bez przekierowań, a z każdej odpowiedzi czyta najwyżej 8 KB i od razu je odrzuca. Raport zachowuje tylko to, które pliki i mapy dało się pobrać i które foldery pokazują listę, nigdy ich treść. Pyta o jeden naraz, a gdy witryna odpowiada wolno, najwyżej o cztery naraz. Po odpowiedzi 429 albo żądaniu bez odpowiedzi o nic więcej nie pyta. Plik projektu nigdy tego nie włącza.
- Jedna strona, `robots.txt` i mapy tej samej witryny, bez tokenu, tylko gdy poprosisz o [znalezienie stron](/docs/several-pages). Linki z tej strony są wypisywane, nie otwierane.
- [Token Bearer](/docs/bearer-token) tylko do wpisanych adresów HTTPS, nigdy po przekierowaniu.

Nie próbuje haseł i nie wysyła ładunków ataku, a pliki, które nie powinny być publiczne, szuka tylko po włączeniu i tylko pod {{< fact "exposedFiles" >}} dobrze znanymi nazwami. Atakujący szukają tych samych plików, więc narzędzia ochronne witryny mogą na jakiś czas zablokować Twój adres. Mimo to sprawdzaj własne witryny albo witryny, na których sprawdzenie masz zgodę, a token wysyłaj tylko do API, do którego należy.

## Co zachowuje

- Brak telemetrii, sprawdzania aktualizacji, konta i historii badań.
- Pliki tylko wtedy, gdy zapiszesz raport, projekt albo listę adresów. Istniejący plik nigdy nie jest zastępowany, a plik jest zapisywany w całości, zanim dostanie swoją nazwę.
- Mały plik `settings.json` z językiem wybranym w oknie. Leży w folderze ustawień aplikacji: `%APPDATA%\dev.donislaw.securemywebsite` na Windows, `~/Library/Application Support/dev.donislaw.securemywebsite` na macOS i `~/.config/dev.donislaw.securemywebsite` na Linuksie.

GitHub i Wesprzyj w górnym pasku okna otwierają stronę w przeglądarce tylko wtedy, gdy je wybierzesz.

## Co może ujawnić raport

Raport zachowuje każdy adres ze ścieżką, adres, z którego przyszła odpowiedź, adres przekierowania, za którym program nie poszedł, nazwy z certyfikatu i jego wystawcę, hosty dozwolone przez Content-Security-Policy albo CORS, nazwy i domeny ciasteczek, nazwy oprogramowania z nagłówków i ze znacznika generator strony, adresy skryptów, stylów i formularzy strony, pierwsze pięć kontaktów z jej security.txt, urzędy certyfikacji wymienione w jej DNS, to, co mówią jej rekordy poczty, serwery poczty pominięte w zasadzie MTA-STS, numery jej kluczy DNSSEC i jej adresy IPv6. Razem mogą wskazać wewnętrzne hosty. Pomija część adresu po `?` albo `#`, wartości ciasteczek, wartości innych nagłówków i token, chyba że poprosisz o dołączenie tokenu. Przejrzyj raport, zanim się nim podzielisz.

Raport HTML nie uruchamia skryptów i nic nie wczytuje po otwarciu. Jego własny Content-Security-Policy blokuje każde żądanie.

## Zgłoś problem bezpieczeństwa

Problem bezpieczeństwa w samym programie zgłaszaj przez prywatne zgłaszanie podatności na GitHubie, na [karcie Security repozytorium](https://github.com/donislawdev/Secure-My-Website/security/advisories/new), a nie w publicznym zgłoszeniu. [Polityka bezpieczeństwa](https://github.com/donislawdev/Secure-My-Website/blob/main/SECURITY.md) mówi, czego dotyczy.

## Przeczytaj kod

Secure My Website to otwarte oprogramowanie na licencji GPL-3.0. Każde żądanie, które wysyła, jest w [repozytorium](https://github.com/donislawdev/Secure-My-Website), a program możesz zbudować sam z tego samego kodu.
