import { StrictMode, lazy, Suspense, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { App } from "./App";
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

/** The view a browser preview asks for in its address. */
function previewView(): View {
  if (window.location.hash === "#catalog") return "catalog";
  return window.location.hash === "#social-preview" ? "social" : "app";
}

function Root() {
  const [view, setView] = useState<View | null>(isTauri() ? null : previewView());
  useEffect(() => {
    if (view !== null) return;
    invoke<unknown>("launch_view")
      .then((value) => setView(value === "catalog" ? "catalog" : "app"))
      .catch(() => setView("app"));
  }, [view]);
  if (view === null) return null;
  if (view === "app") return <App />;
  return (
    <Suspense fallback={null}>{view === "catalog" ? <Catalog /> : <SocialPreview />}</Suspense>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
