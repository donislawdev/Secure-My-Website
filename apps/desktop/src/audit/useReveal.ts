import { useCallback, useRef } from "react";

/**
 * Brings a new result into view once, right after the person asked for it, and
 * moves keyboard focus to it so a screen reader starts reading there. A result
 * that is only re-rendered (a language change, a filter) is left where it is.
 * The scroll is instant when the system asks for reduced motion.
 */
export function useReveal(resultId: number) {
  const shown = useRef(0);
  return useCallback(
    (element: HTMLElement | null) => {
      if (!element || resultId === 0 || shown.current === resultId) return;
      shown.current = resultId;
      const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      element.scrollIntoView({ block: "start", behavior: still ? "auto" : "smooth" });
      element.focus({ preventScroll: true });
    },
    [resultId],
  );
}
