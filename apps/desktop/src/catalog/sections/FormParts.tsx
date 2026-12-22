import { Section, type CatalogProps } from "../Frame";
import { acceptanceOf, acceptedStates, today } from "../samples/accepted.ts";
import { ownPathsStates } from "../samples/files.ts";
import { warningOf } from "../samples/reports.ts";
import { noop } from "../samples/window.ts";
import { AcceptedList } from "../../audit/AcceptedList";
import { AcceptedSection } from "../../audit/AcceptedSection";
import { AcceptForm } from "../../audit/AcceptForm";
import { OwnPathsField } from "../../audit/OwnPathsField";
import { FormGrid, FormRow } from "../../ui/Form";
import { Panel } from "../../ui/Panel";

/** The paths the user adds to the exposed files. */
export function OwnPaths({ t }: CatalogProps) {
  return (
    <>
      <Section name="Your paths for exposed files: none, opening, a list from the longest file name, every error, disabled">
        <FormGrid>
          {ownPathsStates.map(([name, state, disabled]) => (
            <FormRow key={name} label={t("exposedFiles.own")}>
              <OwnPathsField
                state={state}
                disabled={disabled}
                onOpen={noop}
                onRemove={noop}
                t={t}
              />
            </FormRow>
          ))}
        </FormGrid>
      </Section>
    </>
  );
}

/** Accepted warnings, in the form and under the warning itself. */
export function AcceptedWarnings({ t }: CatalogProps) {
  return (
    <>
      <Section name="Accepted warnings: the list in the form, every state">
        <FormGrid>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-empty"
          >
            <AcceptedList
              list={[]}
              today={today}
              unused={[]}
              invalid={null}
              disabled={false}
              onRemove={noop}
              t={t}
            />
          </FormRow>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-all"
          >
            <AcceptedList
              list={acceptedStates}
              today={today}
              unused={[2]}
              invalid={3}
              disabled={false}
              onRemove={noop}
              t={t}
            />
          </FormRow>
          <FormRow
            label={t("accepted.title")}
            hint={t("accepted.hint")}
            hintId="catalog-accepted-off"
          >
            <AcceptedList
              list={acceptedStates.slice(0, 2)}
              today={today}
              unused={[]}
              invalid={null}
              disabled
              onRemove={noop}
              t={t}
            />
          </FormRow>
        </FormGrid>
      </Section>

      <Section name="Accepted warnings: under a warning, every state">
        <Panel title={t("check.https")} description="Not accepted, then accepted, then disabled">
          <AcceptedSection finding={warningOf("https")} acceptance={acceptanceOf([])} t={t} />
          <AcceptedSection
            finding={warningOf("https")}
            acceptance={acceptanceOf(acceptedStates)}
            t={t}
          />
          <AcceptedSection finding={warningOf("https")} acceptance={acceptanceOf([], true)} t={t} />
        </Panel>
        <Panel title={t("check.cookies")} description="Acceptance ended, and the accept form">
          <AcceptedSection
            finding={warningOf("cookies")}
            acceptance={acceptanceOf(acceptedStates)}
            t={t}
          />
          <AcceptForm
            finding={warningOf("cookies")}
            acceptance={acceptanceOf(acceptedStates)}
            initial={{ reason: "", scope: "every", lastDay: "", lastDayComplete: true }}
            onDone={noop}
            t={t}
          />
        </Panel>
        <Panel title={t("check.https")} description="The accept form with every problem shown">
          <AcceptForm
            finding={warningOf("https")}
            acceptance={acceptanceOf(acceptedStates)}
            initial={{ reason: "", scope: "page", lastDay: "2000-01-01", lastDayComplete: true }}
            initialErrors={{
              reason: "accepted.reasonMissing",
              lastDay: "accepted.lastDayPast",
              limit: "accepted.limit",
            }}
            onDone={noop}
            t={t}
          />
        </Panel>
      </Section>
    </>
  );
}
