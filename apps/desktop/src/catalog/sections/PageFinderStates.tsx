import { useState } from "react";
import { Section, type CatalogProps } from "../Frame";
import { emptyChoice, fileChoice, flatChoice, shop, siteChoice } from "../samples/pages.ts";
import { longOrigin } from "../samples/texts.ts";
import { pagesState } from "../samples/window.ts";
import { PageFinder } from "../../audit/PageFinder";
import type { Translate } from "../../i18n.ts";
import { suggestedSelection, toggled, type PageChoice, type Selection } from "../../pages.ts";
import { maxScanAddresses } from "../../scan.ts";

/** Found pages with a working filter and selection. */
function InteractivePages({
  choice,
  initialFilter = "",
  initialSelection,
  disabled = false,
  t,
}: Readonly<{
  choice: PageChoice;
  initialFilter?: string;
  initialSelection?: Selection;
  disabled?: boolean;
  t: Translate;
}>) {
  const [filter, setFilter] = useState(initialFilter);
  const [selection, setSelection] = useState<Selection>(
    initialSelection ?? suggestedSelection(choice),
  );
  return (
    <PageFinder
      pages={pagesState({
        open: true,
        site: shop,
        canSearch: true,
        status: { kind: "found", choice },
        filter,
        setFilter,
        selection,
        toggle: (index, on) => setSelection((current) => toggled(current, index, on)),
        selectSuggested: () => setSelection(suggestedSelection(choice)),
        clearSelection: () => setSelection(new Set()),
      })}
      disabled={disabled}
      t={t}
    />
  );
}

/** Finding pages, from the first look to a full list. */
export function PageFinderStates({ t }: Readonly<CatalogProps>) {
  return (
    <>
      <Section name="Find pages: every state of the section">
        <PageFinder pages={pagesState({ open: true })} disabled={false} t={t} />
        <PageFinder
          pages={pagesState({ open: true, site: longOrigin, canSearch: true })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={pagesState({
            open: true,
            site: longOrigin,
            canSearch: true,
            busy: true,
            status: { kind: "searching", address: longOrigin },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={pagesState({
            open: true,
            site: shop,
            canSearch: true,
            busy: true,
            stopping: true,
            status: { kind: "searching", address: shop },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={pagesState({ open: true, busy: true, status: { kind: "choosing" } })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={pagesState({
            open: true,
            site: shop,
            canSearch: true,
            status: { kind: "error", error: { key: "pages.fileIndex", count: 12 } },
          })}
          disabled={false}
          t={t}
        />
        <PageFinder
          pages={pagesState({
            open: true,
            site: shop,
            canSearch: true,
            status: {
              kind: "error",
              error: {
                key: "pages.redirectsAway",
                address: `https://www.shop.example.test/${"long-path-without-a-break-".repeat(9)}`,
              },
            },
          })}
          disabled
          t={t}
        />
      </Section>

      <Section name="Find pages: found in a site with every note, the section limit and the longest address">
        <InteractivePages choice={siteChoice} t={t} />
      </Section>

      <Section name="Find pages: a CSV file with a scan full of pages, then a filter without a match">
        <InteractivePages
          choice={fileChoice}
          initialSelection={new Set(Array.from({ length: maxScanAddresses }, (_, n) => n))}
          t={t}
        />
        <InteractivePages choice={fileChoice} initialFilter="no-such-page" t={t} />
      </Section>

      <Section name="Find pages: more sections than the list draws, an empty result, and disabled">
        <InteractivePages choice={flatChoice} t={t} />
        <InteractivePages choice={emptyChoice} t={t} />
        <InteractivePages choice={fileChoice} disabled t={t} />
      </Section>
    </>
  );
}
