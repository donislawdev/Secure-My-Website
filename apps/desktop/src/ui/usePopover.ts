import { useCallback, useEffect, useRef, useState, type FocusEvent } from "react";

/**
 * Open state of a panel that floats under its button. Escape, a press outside and
 * focus leaving it close the panel. Closing while focus is inside it puts focus back
 * on the button, so the keyboard never lands on the page body.
 */
export function usePopover() {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);

  const close = useCallback(() => {
    const inside = root.current?.contains(document.activeElement) ?? false;
    setOpen(false);
    if (inside) trigger.current?.focus();
  }, []);

  useEffect(() => {
    if (!open) return;
    panel.current?.querySelector<HTMLElement>("button:enabled, input:enabled")?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    const onPointer = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
    };
  }, [open, close]);

  const onBlur = useCallback((event: FocusEvent) => {
    if (!root.current?.contains(event.relatedTarget as Node | null)) setOpen(false);
  }, []);

  const toggle = useCallback(() => setOpen((value) => !value), []);

  return { open, toggle, close, onBlur, root, trigger, panel };
}
