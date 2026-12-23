"""The rule on main waits for checks that exist, and for every check there is.

.github/rulesets/main.json is the rule GitHub holds main to: no push, no force push, a
pull request whose checks passed. GitHub does not read the file. The owner puts it in
place under Settings, Rules, or with

    gh api --method PUT repos/OWNER/REPO/rulesets/ID --input .github/rulesets/main.json

GitHub knows a check by its name alone. A job that is renamed leaves the rule waiting
for a check that never comes, and every pull request with it. A new job that nobody adds
to the rule turns red and stops nothing. Both fail here first.
"""
from __future__ import annotations

import json
import os
import re
import unittest

from test_release_ritual import WORKFLOWS, block, jobs, read

RULESET = os.path.join(os.path.dirname(WORKFLOWS), "rulesets", "main.json")
# The checks a pull request does not wait for, each with its reason.
NOT_REQUIRED = {
    "publish the website": "It runs only after a merge.",
    **{f"codeql ({language})": "The rule about code scanning waits for what it finds, which says more than "
                               "that the job ended."
       for language in ("actions", "javascript-typescript", "rust")},
}


def names_of(job_id: str, job: str) -> list[str]:
    """What GitHub calls the checks of one job: its name or its id, once for each
    value of its matrix."""
    named = re.search(r"(?m)^    name: (.+)$", job)
    if named:
        return [named.group(1)]
    # The values stand there as a list, or as what a workflow takes when nobody gave it others.
    matrix = re.search(r"(?m)^        \w+: .*?\[(.+)\]", block(job, "matrix:", 6)) if "matrix:" in job else None
    return [f"{job_id} ({value.strip(' \"')})" for value in matrix.group(1).split(",")] if matrix else [job_id]


def checks_of_a_pull_request(workflows: dict[str, str]) -> set[str]:
    """Every check a pull request to main gets, whatever it changes. A workflow with a
    paths filter does not count, because it may not start."""
    found = set()
    for text in workflows.values():
        on = block(text, "on:", 0)
        if not re.search(r"(?m)^  pull_request:", on) or re.search(r"(?m)^    paths", on):
            continue
        for job_id, job in jobs(text).items():
            found.update(names_of(job_id, job))
    return found


class Ruleset(unittest.TestCase):
    def setUp(self):
        with open(RULESET, encoding="utf-8") as handle:
            self.ruleset = json.load(handle)
        self.rules = {rule["type"]: rule.get("parameters", {}) for rule in self.ruleset["rules"]}
        self.required = {check["context"] for check in self.rules["required_status_checks"]["required_status_checks"]}
        self.workflows = {name: read(os.path.join(WORKFLOWS, name)) for name in os.listdir(WORKFLOWS)
                          if name.endswith(".yml")}

    def test_every_check_of_a_pull_request_is_required_or_has_a_reason_not_to_be(self):
        self.assertEqual(self.required, checks_of_a_pull_request(self.workflows) - set(NOT_REQUIRED))

    def test_a_check_that_is_excused_exists(self):
        self.assertLessEqual(set(NOT_REQUIRED), checks_of_a_pull_request(self.workflows))

    def test_a_renamed_and_a_new_job_are_noticed(self):
        lint = self.workflows["lint.yml"]
        for name, changed in [("renamed", lint.replace("\n  lint:\n", "\n  linters:\n")),
                              ("new", lint + "\n  another:\n    runs-on: ubuntu-24.04\n")]:
            with self.subTest(job=name):
                self.assertNotEqual(changed, lint)
                found = checks_of_a_pull_request({**self.workflows, "lint.yml": changed})
                self.assertNotEqual(self.required, found - set(NOT_REQUIRED))

    def test_nobody_goes_round_the_rule(self):
        self.assertEqual(self.ruleset["enforcement"], "active")
        self.assertEqual(self.ruleset["bypass_actors"], [])
        self.assertEqual(self.ruleset["conditions"]["ref_name"], {"include": ["~DEFAULT_BRANCH"], "exclude": []})
        self.assertLessEqual({"deletion", "non_fast_forward", "pull_request"}, set(self.rules))

    def test_the_owner_can_still_merge(self):
        # Nobody can approve their own pull request, and this project has one owner.
        pull = self.rules["pull_request"]
        self.assertEqual(pull["required_approving_review_count"], 0)
        self.assertFalse(pull["require_code_owner_review"])
        # A rebase on GitHub writes the commits again without the signature of their author.
        self.assertNotIn("rebase", pull["allowed_merge_methods"])


if __name__ == "__main__":
    unittest.main()
