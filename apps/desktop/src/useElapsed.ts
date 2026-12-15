import { useEffect, useState } from "react";

/** How often the clock looks, so each new second shows without one being skipped. */
const LOOK_MS = 250;

const secondsSince = (start: number) => Math.floor((performance.now() - start) / 1000);

/**
 * Whole seconds since `start`, a performance.now() time, counted again each
 * second. Counted from the start, not by adding ticks, so a busy or hidden window
 * that delays the timer still shows the right time. Null without a start.
 */
export function useElapsed(start: number | null): number | null {
  const [seconds, setSeconds] = useState(() => (start === null ? null : secondsSince(start)));
  useEffect(() => {
    if (start === null) {
      setSeconds(null);
      return;
    }
    setSeconds(secondsSince(start));
    // The same second again does not render.
    const timer = setInterval(() => setSeconds(secondsSince(start)), LOOK_MS);
    return () => clearInterval(timer);
  }, [start]);
  return seconds;
}
