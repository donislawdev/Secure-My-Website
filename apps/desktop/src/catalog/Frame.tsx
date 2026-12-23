import type { ReactNode } from "react";
import { AppBar, Page } from "../shell/AppBar";
import { ProjectLinks } from "../shell/ProjectLinks";
import { Button } from "../ui/Button";
import type { Language, Translate } from "../i18n.ts";
import { noop } from "./samples/window.ts";

/** What every part of the catalogue is drawn with. */
export interface CatalogProps {
  t: Translate;
  language: Language;
}

export function Section({ name, children }: Readonly<{ name: string; children: ReactNode }>) {
  return (
    <section className="catalog__section" aria-label={name}>
      <h2 className="catalog__name">{name}</h2>
      {children}
    </section>
  );
}

export function Row({ children }: Readonly<{ children: ReactNode }>) {
  return <div className="catalog__row">{children}</div>;
}

/** A full screen inside a frame of the default window width. */
export function Scene({
  name,
  children,
  t,
  language,
}: Readonly<
  CatalogProps & {
    name: string;
    children: ReactNode;
  }
>) {
  return (
    <Section name={name}>
      <div className="catalog__scene">
        <AppBar
          language={language}
          onLanguage={noop}
          locked={false}
          actions={
            <>
              <Button variant="quiet" icon="folderOpen">
                {t("project.open")}
              </Button>
              <Button variant="quiet" icon="save">
                {t("project.save")}
              </Button>
              <Button variant="quiet" icon="file">
                {t("import.title")}
              </Button>
              <ProjectLinks onOpen={noop} t={t} />
              <Button variant="quiet" icon="info">
                {t("app.about")}
              </Button>
            </>
          }
          t={t}
        />
        <Page label={name}>{children}</Page>
      </div>
    </Section>
  );
}
