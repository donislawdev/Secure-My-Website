---
translatedFrom: c9030cf4cfd206bf244a0d0eb85a007183a4e96e
title: Sprawdź API z tokenem Bearer
linkTitle: Token Bearer
seoTitle: "Nagłówki bezpieczeństwa API z tokenem Bearer"
description: "Sprawdź nagłówki odpowiedzi API dla zalogowanego użytkownika z tokenem Bearer: dokąd trafia token, dokąd nigdy, i jak raporty go pomijają."
lead: "Nagłówka, który pojawia się tylko dla zalogowanego użytkownika, nie ma w odpowiedzi anonimowej. Dla API token Bearer daje odpowiedź po zalogowaniu."
---

## Użyj tokenu

W oknie wybierz **{{< program "auth.bearer" >}}** w polu **{{< program "auth.mode" >}}** i wklej token do **{{< program "auth.token" >}}**, bez przedrostka `Bearer `. W wierszu poleceń, gdy token jest w pliku, przekaż ten plik do programu. To polecenie działa w PowerShellu, bash i zsh. W Wierszu polecenia Windows wpisz `type` zamiast `cat`:

```
cat token.txt | secure-my-website https://api.example.com/account --bearer-stdin --json
```

## Dokąd trafia token

- W jednym żądaniu `GET` do każdego wpisanego adresu, przez HTTPS ze sprawdzonym certyfikatem.
- Nigdy za przekierowaniem, nawet w obrębie tej samej witryny.
- Kilka adresów może go dzielić tylko wtedy, gdy mają ten sam schemat, host i port.
- Nigdy przy szukaniu stron, więc ani do strony, z której program czyta linki, ani do `robots.txt` i mapy witryny, i nigdy przy kontroli HTTP/3.

Nie ma argumentu ani zmiennej środowiskowej z tokenem, więc token nie trafia do historii powłoki, a wiersz poleceń odmawia czytania go z terminala. Okno czyści pole na początku badania i trzyma token tylko w pamięci, na czas tego badania.

## Co pokazuje

Z tokenem [kontrola pamięci podręcznej](/checks/response-caching) ocenia, czy CDN albo przeglądarka mogą zachować odpowiedź dla zalogowanego użytkownika, skąd mógłby ją dostać ktoś inny. Pozostałe kontrole czytają odpowiedź po zalogowaniu tak samo jak anonimową.

Odpowiedź `200` nie dowodzi, że serwer przyjął token, a token nigdy nie jest dekodowany, sprawdzany ani odświeżany. Odpowiedź `401` albo `403` to nadal raport.

## Raporty go pomijają

Zapisane raporty pomijają token. Żeby zapisać go jawnym tekstem w jednym pliku, zaznacz pole tuż przed zapisem albo dodaj `--include-token` razem z `--output`. Plik projektu nigdy nie zawiera tokenu.
