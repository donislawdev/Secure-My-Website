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

function Root() {
  const [view, setView] = useState<"app" | "catalog" | null>(
    isTauri() ? null : window.location.hash === "#catalog" ? "catalog" : "app",
  );
  useEffect(() => {
    if (view !== null) return;
    invoke<unknown>("launch_view")
      .then((value) => setView(value === "catalog" ? "catalog" : "app"))
      .catch(() => setView("app"));
  }, [view]);
  if (view === null) return null;
  return view === "catalog" ? (
    <Suspense fallback={null}>
      <Catalog />
    </Suspense>
  ) : (
    <App />
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
