import { Button } from "../ui/Button";
import { Tag } from "../ui/Tag";
import { acceptedScopeText, hasEnded, lastDayText, type AcceptedWarning } from "../accepted.ts";
import { fill, type Translate } from "../i18n.ts";
import "./accepted.css";

/**
 * The accepted warnings of the project in the form, numbered as messages name them.
 * Each says which warning it covers, where, until when and why.
 */
export function AcceptedList({
  list,
  today,
  unused,
  invalid,
  disabled,
  describedBy,
  onRemove,
  t,
}: {
  list: readonly AcceptedWarning[];
  /** YYYY-MM-DD in UTC. */
  today: string;
  /** Positions, zero-based, that covered no warning in the scan on screen. */
  unused: readonly number[];
  /** The position a save error is about, zero-based. */
  invalid: number | null;
  disabled: boolean;
  describedBy: string;
  onRemove: (index: number) => void;
  t: Translate;
}) {
  if (list.length === 0) {
    return <p className="accepted-list__empty">{t("accepted.empty")}</p>;
  }
  return (
    <ol className="accepted-list" aria-describedby={describedBy}>
      {list.map((item, index) => {
        const position = index + 1;
        const check = t(`check.${item.check}`);
        return (
          <li
            key={`${item.check} ${item.detail} ${item.address ?? ""}`}
            className={
              invalid === index
                ? "accepted-list__item accepted-list__item--invalid"
                : "accepted-list__item"
            }
          >
            <div className="accepted-list__body">
              <p className="accepted-list__title">
                <span className="accepted-list__position">{position}.</span>
                <span>{check}</span>
                {hasEnded(item, today) && <Tag tone="caution">{t("accepted.endedLabel")}</Tag>}
                {unused.includes(index) && <Tag>{t("accepted.unusedLabel")}</Tag>}
              </p>
              <p className="accepted-list__note">{t(item.detail)}</p>
              <p className="accepted-list__note accepted-list__scope">
                {fill(t("accepted.meta"), {
                  scope: acceptedScopeText(item, t),
                  lastDay: lastDayText(item, t),
                })}
              </p>
              <p className="accepted-list__reason">
                <span className="accepted-list__label">{t("accepted.reason")}:</span> {item.reason}
              </p>
            </div>
            <Button
              variant="quiet"
              icon="close"
              labelHidden
              disabled={disabled}
              onClick={() => onRemove(index)}
            >
              {fill(t("accepted.removeLabel"), { position, check })}
            </Button>
          </li>
        );
      })}
    </ol>
  );
}
