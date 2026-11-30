import { Button } from "../ui/Button";
import { TextInput } from "../ui/Form";
import type { AddressRow } from "../addressRows.ts";
import { fill, type Translate } from "../i18n.ts";
import "./inspect.css";

/**
 * The addresses to check, one field each. With one field it looks like a single
 * address bar. More fields get a remove button each and a number in their name,
 * and all of them keep the same width.
 */
export function AddressList({
  rows,
  limit,
  disabled,
  invalidPosition,
  truncated,
  describedBy,
  onChange,
  onAdd,
  onRemove,
  onPaste,
  t,
}: {
  rows: readonly AddressRow[];
  limit: number;
  disabled: boolean;
  /** The field an error is about, counted from one. */
  invalidPosition: number | null;
  /** A pasted list was longer than the room left, and its end was dropped. */
  truncated: boolean;
  describedBy: string;
  onChange: (index: number, url: string) => void;
  onAdd: () => void;
  onRemove: (index: number) => void;
  onPaste: (index: number, text: string) => boolean;
  t: Translate;
}) {
  const several = rows.length > 1;
  return (
    <div className="inspect__addresses">
      <ul className="inspect__list">
        {rows.map((row, index) => {
          const position = index + 1;
          return (
            <li className="inspect__row" key={row.key}>
              <TextInput
                id={`target-url-${index}`}
                label={several ? fill(t("scan.addressLabel"), { position }) : undefined}
                data
                large
                placeholder={t("app.placeholder")}
                value={row.url}
                maxLength={4096}
                required={index === 0}
                invalid={invalidPosition === position}
                disabled={disabled}
                describedBy={describedBy}
                onChange={(url) => onChange(index, url)}
                onPasteText={(text) => onPaste(index, text)}
              />
              {several && (
                <Button
                  variant="quiet"
                  size="large"
                  icon="close"
                  labelHidden
                  disabled={disabled}
                  onClick={() => onRemove(index)}
                >
                  {fill(t("scan.remove"), { position })}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      <div className="inspect__more">
        <Button
          variant="quiet"
          icon="plus"
          disabled={disabled || rows.length >= limit}
          onClick={onAdd}
        >
          {t("scan.add")}
        </Button>
        <span className="inspect__note" role="status">
          {fill(
            t(
              truncated
                ? "scan.pasteLimit"
                : rows.length >= limit
                  ? "scan.limit"
                  : "scan.pasteHint",
            ),
            { limit },
          )}
        </span>
      </div>
    </div>
  );
}
