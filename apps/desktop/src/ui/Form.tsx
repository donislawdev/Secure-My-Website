import type { ReactNode, Ref } from "react";
import { Icon } from "./Icon";
import "./form.css";

/** A form is a grid: labels share one column, values share the other. */
export function FormGrid({ children }: { children: ReactNode }) {
  return <div className="form-grid">{children}</div>;
}

export function FormRow({
  label,
  htmlFor,
  labelId,
  hint,
  hintId,
  children,
}: {
  label: string;
  htmlFor?: string | undefined;
  labelId?: string | undefined;
  hint?: ReactNode | undefined;
  hintId?: string | undefined;
  children: ReactNode;
}) {
  return (
    <div className="form-row">
      {htmlFor ? (
        <label className="form-row__label" htmlFor={htmlFor} id={labelId}>
          {label}
        </label>
      ) : (
        <span className="form-row__label" id={labelId}>
          {label}
        </span>
      )}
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
  value,
  placeholder,
  type = "text",
  data = false,
  large = false,
  disabled = false,
  required = false,
  maxLength,
  describedBy,
  inputRef,
  onChange,
}: {
  id: string;
  value?: string | undefined;
  placeholder?: string | undefined;
  type?: "text" | "password" | undefined;
  data?: boolean | undefined;
  large?: boolean | undefined;
  disabled?: boolean | undefined;
  required?: boolean | undefined;
  maxLength?: number | undefined;
  describedBy?: string | undefined;
  inputRef?: Ref<HTMLInputElement> | undefined;
  onChange?: ((value: string) => void) | undefined;
}) {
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
      aria-describedby={describedBy}
      onChange={onChange && ((event) => onChange(event.target.value))}
    />
  );
}

export function Checkbox({
  checked,
  disabled = false,
  label,
  describedBy,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean | undefined;
  label: string;
  describedBy?: string | undefined;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label className="checkbox">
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
}: {
  name: string;
  value: T;
  options: readonly { value: T; label: string }[];
  labelledBy: string;
  disabled?: boolean | undefined;
  onChange: (value: T) => void;
}) {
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
}: {
  id: string;
  value: T;
  options: readonly { value: T; label: string }[];
  label: string;
  disabled?: boolean | undefined;
  onChange: (value: T) => void;
}) {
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
