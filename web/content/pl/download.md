---
translatedFrom: cb90f56ec5378fd7a971acaf9400d3463d18e9d0
title: Pobierz Secure My Website
linkTitle: Pobierz
seoTitle: "Pobierz Secure My Website na Windows, macOS i Linuksa"
description: "Pobierz Secure My Website, program do sprawdzania nagłówków bezpieczeństwa z oknem i wierszem poleceń, na Windows, macOS i Linuksa. Za darmo, GPL-3.0."
lead: "W komplecie są dwa programy: `secure-my-website-desktop` to okno, a `secure-my-website` to wiersz poleceń. Oba są darmowe."
---

## Pobierz wydanie

Wydania są publikowane na [stronie wydań na GitHubie](https://github.com/donislawdev/Secure-My-Website/releases/latest), z plikami dla każdego systemu. Pierwsze wydanie jest w przygotowaniu. Do tego czasu zbuduj programy ze źródeł, jak niżej.

## Czego potrzebuje każdy system

- **Windows 10 albo 11.** Okno korzysta z Microsoft Edge WebView2 Runtime. Windows 11 ma go wbudowanego, a Microsoft zainstalował go na prawie każdym komputerze z Windows 10. Jeśli okno się nie otwiera, zainstaluj runtime ze [strony Microsoftu](https://developer.microsoft.com/microsoft-edge/webview2/).
- **macOS.** Okno korzysta z widoku stron wbudowanego w system.
- **Linux.** Okno korzysta z WebKitGTK 4.1 i GTK 3, które mają aktualne dystrybucje z pulpitem.

Wiersz poleceń nie potrzebuje niczego więcej na żadnym systemie.

## Zbuduj ze źródeł

Potrzebujesz [Rusta](https://rustup.rs/), [Node.js](https://nodejs.org/) 26 i [wymagań Tauri](https://v2.tauri.app/start/prerequisites/) dla swojego systemu. Wersja Rusta jest przypięta w repozytorium, więc rustup zainstaluje właściwą, a każda zależność jest zablokowana.

```
git clone https://github.com/donislawdev/Secure-My-Website
cd Secure-My-Website
npm ci --ignore-scripts
npm run desktop                                          # start the window from source
npm run desktop:build                                    # the window: target/debug/secure-my-website-desktop
cargo build --locked --release -p secure-my-website-cli  # the command line: target/release/secure-my-website
```

Przy budowaniu ze źródeł `cargo run --locked -p secure-my-website-cli --` zastępuje `secure-my-website` w każdym poleceniu na tej stronie.

## Wypróbuj bez prawdziwej strony

Repozytorium ma mały lokalny serwer z celowo brakującymi nagłówkami:

```
cargo run --locked -p header-audit --example local_fixture
```

Wypisze adres na Twoim komputerze. Sprawdź go w oknie albo w wierszu poleceń. Serwer używa zwykłego HTTP, więc kontrola HTTPS daje {{< program "status.warning" >}}. Dopisz do adresu `/redirect-loop`, żeby zobaczyć przekierowanie, które wraca do siebie, `/no-content`, żeby zobaczyć kontrole stron jako niedotyczące pustej odpowiedzi, albo `/not-modified`, żeby zobaczyć, co zostawia otwarte odpowiedź `304`. Zatrzymaj serwer klawiszami Ctrl+C.

Dalej: [pierwsze sprawdzenie](/docs/getting-started).
