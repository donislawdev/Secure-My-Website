---
translatedFrom: 4496a54108bccea45f25e966d7fe833356dc6c32
title: Dostęp przez IPv6
linkTitle: Dostęp przez IPv6
seoTitle: "Sprawdzenie IPv6: czy strona działa przez IPv6"
description: "Sprawdź, czy Twoja strona ma w DNS adres IPv6 i przyjmuje pod nim połączenia, i znajdź zepsuty rekord AAAA, przez który strona otwiera się wolno."
check: ipv6
headers: ["AAAA"]
lead: "IPv6 to nowszy rodzaj adresów w internecie. Strona bez niego nadal działa, ale strona z zepsutym adresem IPv6 otwiera się części odwiedzających wolno."
sources:
  - "[RFC 8305: jak przeglądarki wybierają między IPv6 a IPv4](https://www.rfc-editor.org/rfc/rfc8305)"
  - "[Google: ile osób używa IPv6](https://www.google.com/intl/en/ipv6/statistics.html)"
---

## Co to jest

Rekord AAAA w DNS podaje adres IPv6 Twojej strony, tak jak rekord A podaje adres IPv4. Przeglądarka w sieci z IPv6 próbuje go najpierw. Gdy nic tam nie odpowiada, po chwili przechodzi na IPv4, a odwiedzający za każdym razem czeka.

Łatwo to przeoczyć. Strona została przeniesiona, rekord A zmieniony, rekord AAAA zapomniany, a przy Twoim biurku, w sieci bez IPv6, wszystko działa.

## Co sprawdza program

Program pyta serwery DNS ustawione na Twoim komputerze o adresy IPv6 hosta, raz na host i port w badaniu. Jeśli Twój komputer sam ma publiczny adres IPv6, otwiera połączenie z jednym z nich i zamyka je, niczego nie wysyłając. Gdy pierwszy adres nie przyjmie go w ciągu kilku sekund, próbuje drugiego.

Raport zachowuje do pięciu adresów. O adres IP i o nazwę, która działa tylko wewnątrz sieci, program nie pyta.

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | DNS podaje adres, do którego nikt nie dotrze z internetu, na przykład zaczynający się od `fe80:` albo `fd`. |
| {{< status "review" >}} | Strona ma adres IPv6, ale nie przyjęła pod nim połączenia. |
| {{< status "info" >}} | Strona nie ma adresu IPv6 albo Twój komputer nie ma IPv6, żeby go wypróbować, albo serwery DNS nie odpowiedziały. |
| {{< status "pass" >}} | Strona ma adres IPv6 i przyjmuje pod nim połączenia. |
| {{< status "notApplicable" >}} | Wpisano adres IP albo nazwę prywatną, albo to badanie nie sprawdzało IPv6. |

Na komputerze bez IPv6 program powie tylko, że adres istnieje, a nie, że działa.

## Co ustawić

Dodaj rekord AAAA dopiero wtedy, gdy IPv6 przyjmują serwer, jego zapora i serwer WWW:

```
www.example.com.  A     192.0.2.10
www.example.com.  AAAA  2001:db8::10
```

Gdy serwer się przenosi, zmień oba. Jeśli nie ma już IPv6, usuń rekord AAAA.
