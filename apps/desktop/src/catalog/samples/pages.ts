import type { FoundPage, PageChoice, PageNote } from "../../pages.ts";

export const shop = "https://shop.example.test";

/** Pages of a synthetic shop: a home page, a long blog, nested products and edge cases. */
const shopPages: FoundPage[] = (() => {
  const paths = [
    "",
    ...Array.from({ length: 150 }, (_, n) => `blog/post-${n + 1}`),
    ...Array.from({ length: 30 }, (_, n) => `shop/category-${n % 5}/product-${n + 1}`),
    "about",
    `docs/${"very-long-path-segment-without-a-break-".repeat(12)}end`,
  ];
  return paths.map((path) => ({
    address: `${shop}/${path}`,
    section: `${shop}/${path.split("/")[0]}`,
    level: path === "" ? 0 : path.split("/").length,
  }));
})();

const count = (key: string, value: number): PageNote => ({
  key,
  values: { count: String(value) },
});

/** A search of a site that hit every limit, with every note a search can give. */
export const siteChoice: PageChoice = {
  pages: shopPages,
  suggested: [0, 1, 151, 181, 182, 152],
  source: {
    key: "pages.sourceLinksAndSite",
    values: { address: `${shop}/`, origin: shop },
  },
  notes: [
    count("pages.noteLinks", 214),
    count("pages.noteSitemapsRead", 50),
    count("pages.noteNotSuggested", 37),
    count("pages.noteRepeated", 1204),
    count("pages.noteInvalid", 3),
    count("pages.noteOtherSite", 48),
    count("pages.noteOverLimit", 2311),
    count("pages.noteSitemapsFailed", 2),
    count("pages.noteSitemapsSkipped", 38),
    { key: "pages.noteNoLinks", values: {} },
    { key: "pages.notePageInPart", values: {} },
    { key: "pages.notePageUnread", values: {} },
    { key: "pages.noteNoSitemap", values: {} },
    { key: "pages.noteNotSitemap", values: {} },
    { key: "pages.noteSiteSilent", values: {} },
    { key: "pages.noteOutOfTime", values: {} },
  ],
  mayMissPages: true,
};

/** A CSV file read without trouble, with the longest column name shown. */
export const fileChoice: PageChoice = {
  pages: shopPages.slice(0, 40),
  suggested: [0, 1],
  source: { key: "pages.sourceCsvFile", values: {} },
  notes: [
    count("pages.noteNotText", 7),
    {
      key: "pages.noteColumnNamed",
      values: { name: "Canonical page address ".repeat(3).slice(0, 64), number: "12" },
    },
  ],
  mayMissPages: false,
  fileName: `${"staging-shop-sitemap-export-".repeat(3)}pages.csv`,
};

/** Every page in a section of its own, more than the list draws. */
export const flatChoice: PageChoice = {
  pages: Array.from({ length: 600 }, (_, n) => ({
    address: `${shop}/post-${n + 1}`,
    section: `${shop}/post-${n + 1}`,
    level: 1,
  })),
  suggested: Array.from({ length: 20 }, (_, n) => n),
  source: { key: "pages.sourceSitemap", values: { address: `${shop}/sitemap-posts.xml` } },
  notes: [],
  mayMissPages: false,
};

/** A file whose addresses are all on other sites. */
export const emptyChoice: PageChoice = {
  pages: [],
  suggested: [],
  source: { key: "pages.sourceTextFile", values: {} },
  notes: [count("pages.noteOtherSite", 12)],
  mayMissPages: false,
  fileName: "pages.txt",
};
