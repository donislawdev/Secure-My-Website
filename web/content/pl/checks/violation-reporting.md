---
translatedFrom: 6df1eebdffc034babf1fa42400f0c10360167a0a
title: Zgłaszanie naruszeń
linkTitle: Zgłaszanie naruszeń
seoTitle: "Sprawdzenie raportowania CSP: report-to, Reporting-Endpoints i Report-To"
description: "Sprawdź, czy zgłoszenia, o które CSP, COOP, COEP, Integrity-Policy i NEL proszą przeglądarki, mają adres https, czy przepadają bez śladu."
check: reporting
headers: ["Reporting-Endpoints", "Report-To", "NEL"]
lead: "Polityka, która zgłasza, co blokuje, mówi Ci, kiedy strona się psuje albo ktoś wstrzykuje kod. Zgłoszenie bez adresu nie mówi nic, i nic Cię przed tym nie ostrzega."
sources:
  - "[W3C: Reporting API](https://www.w3.org/TR/reporting-1/)"
  - "[MDN: Reporting-Endpoints](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Reporting-Endpoints)"
  - "[MDN: CSP report-to](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/report-to)"
---

## Jak działają zgłoszenia

Nagłówek podaje, dokąd idą jego zgłoszenia: `report-to csp` w CSP, `report-to="coop"` w COOP albo COEP, `endpoints=(integrity)` w Integrity-Policy. `Reporting-Endpoints` przypisuje każdej nazwie adres. Przeglądarki pomijają zgłoszenie, którego nazwa nie ma adresu, pomijają adres, który nie jest https, i pomijają cały nagłówek `Reporting-Endpoints`, jeśli nie jest zapisany jako pary `nazwa="https://…"`. Starszy nagłówek `Report-To` działa jeszcze w niektórych przeglądarkach i dla Network Error Logging (NEL).

## Co mówi program

| Wynik | Kiedy |
|---|---|
| {{< status "warning" >}} | Nagłówek wysyła zgłoszenia pod nazwę bez adresu albo na adres, który nie jest https. |
| {{< status "review" >}} | `Reporting-Endpoints` nie da się odczytać, `report-uri` wysyła na `http://` albo nazwa jest zdefiniowana tylko w starym nagłówku `Report-To`. |
| {{< status "info" >}} | CSP zgłasza tylko przez `report-uri`. To nadal działa, ale zastępuje je `report-to`. |
| {{< status "pass" >}} | Każde zgłoszenie ma adres https. |
| {{< status "notApplicable" >}} | Strona nie prosi o zgłoszenia. To nieobowiązkowe. |

Program nie łączy się z adresami zgłoszeń, więc nie wie, czy je przyjmują.

## Co wysłać

```
Reporting-Endpoints: csp="https://example.com/reports/csp"
Content-Security-Policy: default-src 'self'; report-to csp; report-uri https://example.com/reports/csp
```

Zostaw `report-uri` obok `report-to` dla przeglądarek, które znają tylko starszą dyrektywę. `Report-To` zostaw tylko wtedy, gdy używasz NEL.
