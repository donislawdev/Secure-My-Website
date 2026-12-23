import type { ClipboardEvent, ReactNode, Ref } from "react";
import { Icon } from "./Icon";
import "./form.css";

/** A form is a grid: labels share one column, values share the other. */
export function FormGrid({ children }: Readonly<{ children: ReactNode }>) {
  return <div className="form-grid">{children}</div>;
}

export function FormRow({
  label,
  htmlFor,
  labelId,
  help,
  hint,
  hintId,
  children,
}: Readonly<{
  label: string;
  htmlFor?: string | undefined;
  labelId?: string | undefined;
  /** A Hint beside the label, for an explanation that need not stay on screen. */
  help?: ReactNode | undefined;
  /** A short line under the value, for what the reader must see while filling it. */
  hint?: ReactNode | undefined;
  hintId?: string | undefined;
  children: ReactNode;
}>) {
  return (
    <div className="form-row">
      <div className="form-row__head">
        {htmlFor ? (
          <label className="form-row__label" htmlFor={htmlFor} id={labelId}>
            {label}
          </label>
        ) : (
          <span className="form-row__label" id={labelId}>
            {label}
          </span>
        )}
        {help}
      </div>
      <div className="form-row__value">
        {children}
        {hint && (
          <p className="form-row__hint" id={hintId}>
            {hint}
          </p>
        )}
      </div>
    </div>
  );
}

export function TextInput({
  id,
  label,
  value,
  placeholder,
  type = "text",
  data = false,
  large = false,
  disabled = false,
  required = false,
  invalid = false,
  maxLength,
  describedBy,
  inputRef,
  onChange,
  onPasteText,
}: Readonly<{
  id: string;
  /** Names the field when no visible label points at it. */
  label?: string | undefined;
  value?: string | undefined;
  placeholder?: string | undefined;
  type?: "text" | "password" | undefined;
  data?: boolean | undefined;
  large?: boolean | undefined;
  disabled?: boolean | undefined;
  required?: boolean | undefined;
  invalid?: boolean | undefined;
  maxLength?: number | undefined;
  describedBy?: string | undefined;
  inputRef?: Ref<HTMLInputElement> | undefined;
  onChange?: ((value: string) => void) | undefined;
  /** Receives pasted text first. True means it was used and the field stays as it was. */
  onPasteText?: ((text: string) => boolean) | undefined;
}>) {
  const classes = ["input", data && "input--data", large && "input--large"].filter(Boolean);
  return (
    <input
      id={id}
      ref={inputRef}
      className={classes.join(" ")}
      type={type}
      inputMode={data ? "url" : undefined}
      autoComplete="off"
      autoCapitalize="none"
      spellCheck={false}
      placeholder={placeholder}
      value={value}
      maxLength={maxLength}
      required={required}
      disabled={disabled}
      aria-label={label}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      onChange={onChange && ((event) => onChange(event.target.value))}
      onPaste={
        onPasteText &&
        ((event: ClipboardEvent<HTMLInputElement>) => {
          if (onPasteText(event.clipboardData.getData("text"))) event.preventDefault();
        })
      }
    />
  );
}

/**
 * A calendar day. The value is YYYY-MM-DD, or empty both for an empty field and for
 * a date the user has not finished. Browsers report no change while a date is
 * unfinished, so `unfinished` reads the field itself when the caller needs to know.
 */
export function DateInput({
  id,
  value,
  min,
  disabled = false,
  invalid = false,
  describedBy,
  inputRef,
  onChange,
}: Readonly<{
  id: string;
  value: string;
  min?: string | undefined;
  disabled?: boolean | undefined;
  invalid?: boolean | undefined;
  describedBy?: string | undefined;
  inputRef?: Ref<HTMLInputElement> | undefined;
  onChange: (value: string) => void;
}>) {
  return (
    <input
      id={id}
      ref={inputRef}
      className="input input--date"
      type="date"
      value={value}
      min={min}
      disabled={disabled}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}

/** Whether a date field holds a date the user has not finished. */
export function unfinished(field: HTMLInputElement | null): boolean {
  return field?.validity.badInput ?? false;
}

export function Checkbox({
  checked,
  disabled = false,
  label,
  data = false,
  describedBy,
  onChange,
}: Readonly<{
  checked: boolean;
  disabled?: boolean | undefined;
  label: string;
  /** The label is a value such as an address: set like data and wrapped anywhere. */
  data?: boolean | undefined;
  describedBy?: string | undefined;
  onChange: (checked: boolean) => void;
}>) {
  return (
    <label className={data ? "checkbox checkbox--data" : "checkbox"}>
      <input
        type="checkbox"
        className="checkbox__input"
        checked={checked}
        disabled={disabled}
        aria-describedby={describedBy}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span className="checkbox__box" aria-hidden="true">
        <Icon name="check" />
      </span>
      <span className="checkbox__label">{label}</span>
    </label>
  );
}

export function SegmentedControl<T extends string>({
  name,
  value,
  options,
  labelledBy,
  disabled = false,
  onChange,
}: Readonly<{
  name: string;
  value: T;
  options: readonly { value: T; label: string }[];
  labelledBy: string;
  disabled?: boolean | undefined;
  onChange: (value: T) => void;
}>) {
  return (
    <div className="segmented" role="radiogroup" aria-labelledby={labelledBy}>
      {options.map((option) => (
        <label className="segmented__option" key={option.value}>
          <input
            type="radio"
            className="segmented__input"
            name={name}
            value={option.value}
            checked={option.value === value}
            disabled={disabled}
            onChange={() => onChange(option.value)}
          />
          <span className="segmented__face">{option.label}</span>
        </label>
      ))}
    </div>
  );
}

export function Select<T extends string>({
  id,
  value,
  options,
  label,
  disabled = false,
  onChange,
}: Readonly<{
  id: string;
  value: T;
  options: readonly { value: T; label: string }[];
  label: string;
  disabled?: boolean | undefined;
  onChange: (value: T) => void;
}>) {
  return (
    <select
      id={id}
      className="select"
      aria-label={label}
      value={value}
      disabled={disabled}
      onChange={(event) => {
        const next = options.find((option) => option.value === event.target.value);
        if (next) onChange(next.value);
      }}
    >
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

/** A long text to select and copy, which nobody can change. A click selects all of it. */
export function CopyField({ label, text }: Readonly<{ label: string; text: string }>) {
  return (
    <textarea
      className="input input--data input--copy"
      aria-label={label}
      value={text}
      readOnly
      spellCheck={false}
      onFocus={(event) => event.currentTarget.select()}
    />
  );
}
