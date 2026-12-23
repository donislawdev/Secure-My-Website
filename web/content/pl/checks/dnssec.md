---
translatedFrom: 908a8f45b4610ccc35e918d6e74491a71a3684f3
title: Podpisany DNS (DNSSEC)
linkTitle: Podpisany DNS (DNSSEC)
seoTitle: "Sprawdzenie DNSSEC: czy DNS domeny jest podpisany"
description: "Sprawdź, czy DNS Twojej domeny jest podpisany (DNSSEC), i znajdź rekord DS, który nie pasuje do kluczy, przez co strona znika dla części odwiedzających."
check: dnssec
headers: ["DNSSEC"]
lead: "DNSSEC podpisuje odpowiedzi DNS o Twojej domenie, żeby dało się odróżnić podrobioną."
sources:
  - "[RFC 9364: rozszerzenia bezpieczeństwa DNS](https://www.rfc-editor.org/rfc/rfc9364)"
  - "[RFC 9905: SHA-1 w DNSSEC jest wycofane](https://www.rfc-editor.org/rfc/rfc9905)"
  - "[ICANN: czym jest DNSSEC i dlaczego jest ważny](https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en)"
---

## Co to jest

Przeglądarka pyta DNS o adres Twojego serwera, a odpowiedź zwykle nie jest niczym chroniona. Kto potrafi ją podrobić, wyśle odwiedzających na inny serwer. HTTPS pokaże im wtedy błąd, ale poczta i inne usługi mogą niczego nie zauważyć.

Z DNSSEC dostawca DNS podpisuje każdą odpowiedź, a domena nad Twoją, na przykład `com`, potwierdza klucz w rekordzie DS. Serwery DNS, które sprawdzają podpisy, odrzucają odpowiedź, która nie pasuje. Pomyłka jest gorsza niż brak podpisu: gdy rekord DS wskazuje klucz, którego domena nie ma, te serwery odrzucają każdą odpowiedź i dla ich użytkowników strona przestaje istnieć.

## Co sprawdza program

Program bierze zarejestrowaną domenę adresu, czyli `example.com` dla `www.example.com`, i pyta serwery DNS ustawione na Twoim komputerze, raz na domenę w badaniu, o klucze domeny (DNSKEY) i o te, które wskazuje domena nad nią (DS). Wystarczy jeden klucz, który ma w obu miejscach ten sam numer i algorytm.

Raport zachowuje numery do dziesięciu kluczy z każdego miejsca i algorytm tych, które pasują. Samych podpisów program nie sprawdza, więc nie znajdzie przeterminowanego. O adres IP i o nazwę, która działa tylko wewnątrz sieci, nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Domena wyżej wskazuje klucz, którego ta domena nie ma. Serwery DNS, które sprawdzają podpisy, odrzucają każdą odpowiedź o niej. |
| {{< status "review" >}} | Jedyne pasujące klucze używają starego algorytmu, na przykład RSA z SHA-1. Coraz więcej serwerów DNS pomija takie podpisy. |
| {{< status "review" >}} | Odpowiedzi są podpisane, ale domena wyżej nie potwierdza żadnego klucza, więc nikt nie może ich sprawdzić. |
| {{< status "info" >}} | Domena nie jest podpisana albo serwery DNS nie podały jej kluczy. |
| {{< status "pass" >}} | Domena jest podpisana, a domena wyżej potwierdza klucz. |
| {{< status "notApplicable" >}} | Strona używa nazwy wspólnej dla wielu stron, na przykład pod `github.io`, adresu IP albo nazwy prywatnej, albo to badanie nie sprawdzało kluczy. |

## Co ustawić

Gdy dostawca pyta o algorytm, wybierz ECDSA P-256 z SHA-256 (numer 13). RSA z SHA-256 (numer 8) też jest dobry.

Najpierw włącz podpisywanie u dostawcy DNS. Pokaże on rekord DS z długim kodem na końcu, który dodajesz u rejestratora, czyli tam, gdzie domena została kupiona. Gdy to jedna firma, często wystarczy jeden przełącznik.

```
example.com.  DS  12345 13 2 3F1A6C0E...
```

Zanim przeniesiesz domenę do innego dostawcy DNS, usuń rekord DS i poczekaj, aż zniknie z DNS, co może potrwać dzień albo dwa. Potem przenieś domenę i dodaj nowy rekord.
