import { useEffect, useLayoutEffect, useRef, useState, type FocusEvent } from "react";

/**
 * When an explanation bubble shows: while the pointer is over its icon or the
 * bubble, while the icon has keyboard focus, and after a click until the next click
 * or until focus moves away. Escape hides it until the pointer or focus leaves.
 * A bubble that would pass the right edge of the window opens to the left instead.
 */
export function useHint() {
  const [pinned, setPinned] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [towardStart, setTowardStart] = useState(false);
  const root = useRef<HTMLSpanElement>(null);
  const bubble = useRef<HTMLSpanElement>(null);
  const shown = !dismissed && (pinned || hovered || focused);

  // Measured before the bubble is painted, so it never flashes past the edge.
  useLayoutEffect(() => {
    if (!shown) {
      setTowardStart(false);
      return;
    }
    const box = bubble.current?.getBoundingClientRect();
    if (box && box.right > document.documentElement.clientWidth) setTowardStart(true);
  }, [shown]);

  useEffect(() => {
    if (!shown) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setPinned(false);
      setDismissed(true);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [shown]);

  return {
    shown,
    towardStart,
    root,
    bubble,
    onPointerEnter: () => setHovered(true),
    onPointerLeave: () => {
      setHovered(false);
      setDismissed(false);
    },
    onClick: () => {
      setDismissed(false);
      setPinned((value) => !value);
    },
    // A click also focuses the icon. Only focus from the keyboard shows the bubble
    // by itself, so a second click can hide it again.
    onFocus: (event: FocusEvent<HTMLElement>) =>
      setFocused(event.currentTarget.matches(":focus-visible")),
    onBlur: () => {
      setFocused(false);
      setPinned(false);
      setDismissed(false);
    },
  };
}
