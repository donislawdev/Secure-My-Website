import { useCallback, useRef } from "react";

/**
 * Scrolls to an element, or to the part of the page it belongs to, and moves keyboard
 * focus to it, instantly when the system asks for reduced motion.
 */
export function bringIntoView(element: HTMLElement, part: HTMLElement = element) {
  const still = globalThis.matchMedia("(prefers-reduced-motion: reduce)").matches;
  part.scrollIntoView({ block: "start", behavior: still ? "auto" : "smooth" });
  element.focus({ preventScroll: true });
}

/**
 * Brings a new result into view once, right after the person asked for it, and
 * moves keyboard focus to it so a screen reader starts reading there. A result
 * that is only re-rendered (a language change, a filter) is left where it is.
 */
export function useReveal(resultId: number) {
  const shown = useRef(0);
  return useCallback(
    (element: HTMLElement | null) => {
      if (!element || resultId === 0 || shown.current === resultId) return;
      shown.current = resultId;
      bringIntoView(element);
    },
    [resultId],
  );
}
