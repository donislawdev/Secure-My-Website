import { StrictMode, lazy, Suspense, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { App } from "./App";
import type { Language } from "./i18n.ts";
import { startLanguage } from "./language.ts";
import "../../../resources/palette.css";
import "../../../resources/tokens.css";
import "./theme/fonts.css";
import "./theme/base.css";
import "../../../resources/status.css";

// The component catalogue is a development view. It is loaded only when asked
// for, with --component-catalog in the desktop app or #catalog in a browser preview.
const Catalog = lazy(() => import("./catalog/Catalog"));
// The repository's social preview, drawn only at #social-preview in a browser preview.
const SocialPreview = lazy(() => import("./social/SocialPreview"));

type View = "app" | "catalog" | "social";
type Start = { view: View; language: Language };

/** The view a browser preview asks for in its address. */
function previewView(): View {
  const { hash } = globalThis.location;
  if (hash === "#catalog") return "catalog";
  return hash === "#social-preview" ? "social" : "app";
}

function Root() {
  // A browser preview always starts in English, so captured screens do not depend
  // on the language of the machine.
  const [start, setStart] = useState<Start | null>(
    isTauri() ? null : { view: previewView(), language: "en" },
  );
  useEffect(() => {
    if (start !== null) return;
    // Nothing is shown until both answers are in, so the window opens in its language.
    void Promise.all([
      invoke<unknown>("launch_view").catch(() => "app"),
      invoke<unknown>("saved_language").catch(() => null),
    ]).then(([view, saved]) =>
      setStart({
        view: view === "catalog" ? "catalog" : "app",
        language: startLanguage(saved, navigator.languages),
      }),
    );
  }, [start]);
  if (start === null) return null;
  if (start.view === "app") return <App initialLanguage={start.language} />;
  return (
    <Suspense fallback={null}>
      {start.view === "catalog" ? <Catalog /> : <SocialPreview />}
    </Suspense>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
