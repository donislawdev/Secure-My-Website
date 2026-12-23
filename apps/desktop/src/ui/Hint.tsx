import { useId, type ReactNode } from "react";
import { Icon } from "./Icon";
import { useHint } from "./useHint";
import "./hint.css";

/**
 * A small information icon beside a label or a title. Its explanation shows in a
 * bubble on hover, on keyboard focus or after a click, so the screen keeps only the
 * labels. Screen readers hear the explanation as the description of the icon.
 */
export function Hint({ label, children }: Readonly<{ label: string; children: ReactNode }>) {
  const id = useId();
  const hint = useHint();
  return (
    <span
      className="hint"
      ref={hint.root}
      onPointerEnter={hint.onPointerEnter}
      onPointerLeave={hint.onPointerLeave}
    >
      <button
        type="button"
        className="hint__button"
        aria-expanded={hint.shown}
        aria-describedby={id}
        onClick={hint.onClick}
        onFocus={hint.onFocus}
        onBlur={hint.onBlur}
      >
        <Icon name="info" />
        <span className="visually-hidden">{label}</span>
      </button>
      <span
        className={`hint__bubble${hint.shown ? " hint__bubble--shown" : ""}${
          hint.towardStart ? " hint__bubble--start" : ""
        }`}
        id={id}
        ref={hint.bubble}
      >
        {children}
      </span>
    </span>
  );
}
