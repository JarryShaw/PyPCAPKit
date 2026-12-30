# -*- coding: utf-8 -*-
"""#4343: when the release's docs sweep stops, and what a nit is.

:file:`releasing.rst`'s docs-sweep step carries the ``sweep-rounds`` paragraph: the
rounds end at the first that finds nothing, or after two in a row that find only
nits, and a nit is a fix that changes no meaning. :file:`maintenance.rst`'s nit bullet
links to it, and the test-suite audit step keeps its wording.

"""

from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTRIBUTING = ROOT / 'docs' / 'source' / 'contributing'
RELEASING = CONTRIBUTING / 'releasing.rst'
MAINTENANCE = CONTRIBUTING / 'maintenance.rst'
#: The two release steps around the label, as each opens.
SWEEP_STEP = '#. **A docs sweep** runs once they have closed and before the bump'
AUDIT_STEP = '#. **At a minor or major release, a test-suite audit** runs beside the docs sweep'
LABEL = '.. _sweep-rounds:'


def flat(text: 'str') -> 'str':
    """``text`` with its whitespace runs collapsed to one space."""
    return ' '.join(text.split())


class TestTheReleasingPageSaysIt(unittest.TestCase):
    """The docs-sweep step holds the label and the stop rule, and the audit step is as it was."""

    def setUp(self) -> None:
        self.text = RELEASING.read_text(encoding='utf-8')
        self.assertEqual(self.text.count(SWEEP_STEP), 1, SWEEP_STEP)
        self.assertEqual(self.text.count(AUDIT_STEP), 1, AUDIT_STEP)
        self.step = self.text.split(SWEEP_STEP, 1)[1].split(AUDIT_STEP, 1)[0]

    def test_the_label_is_in_the_docs_sweep_step(self) -> None:
        self.assertEqual(self.text.count(LABEL), 1)
        self.assertEqual(self.step.count(f'\n   {LABEL}\n'), 1)

    def test_the_step_states_the_rounds_and_the_nit(self) -> None:
        section = flat(self.step.split(LABEL, 1)[1])
        for phrase in ('It runs in rounds, each re-reading the whole repository rather than what changed '
                       '(:issue:`719`)',
                       "on ``develop``'s tip, or ``main``'s for a patch release, once the previous round's fixes "
                       'have landed',
                       'The rounds end at the first one that finds nothing, or once two rounds in a row '
                       'find only nits, which are fixed before the release goes on (:issue:`4343`)',
                       'A **nit** is a fix that changes no meaning',
                       'any other finding is substantive'):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section, f'the sweep-rounds paragraph does not say {phrase!r}')


class TestTheMaintenancePageLinksIt(unittest.TestCase):
    """The nit bullet names the label, which no other page defines."""

    def test_the_nit_bullet_links_the_label(self) -> None:
        self.assertIn('* **A nit is fixed where it is found** (:ref:`what counts as one <sweep-rounds>`), '
                      'in the same round', flat(MAINTENANCE.read_text(encoding='utf-8')))

    def test_only_the_releasing_page_defines_the_label(self) -> None:
        pages = sorted(CONTRIBUTING.parent.rglob('*.rst'))
        self.assertTrue(pages)
        found = [path.relative_to(ROOT).as_posix() for path in pages if LABEL in path.read_text(encoding='utf-8')]
        self.assertEqual(found, [RELEASING.relative_to(ROOT).as_posix()])


if __name__ == '__main__':
    unittest.main()
