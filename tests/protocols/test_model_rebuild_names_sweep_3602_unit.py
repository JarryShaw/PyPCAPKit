# -*- coding: utf-8 -*-
"""GitHub issue #3602: every generator case rebuilds from its parsed data model and from its ``to_dict()``.

Each case :file:`examples/generators/options.py` builds, of every family whose item
:data:`tests.protocols._model_items.ITEMS` reaches, is built with the generator's own
arguments, parsed, and rebuilt from the parsed item's data model and from its
``to_dict()``, each of which must give the octets parsed. A builder whose first
parameter shares a name with a field of its data model, as an ICMPv6 ND option's
``type`` does, refused both with :exc:`TypeError`, the field given twice.

:data:`EXPECTED` records the cases whose rebuild still differs, and why, and
:data:`NO_ITEM` those whose parse keeps no data model to rebuild from. Each entry is
checked still to hold, so a fix turns this module red. Every octet string is built
here.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

from tests.protocols import _model_items

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of the option generator's families.
__tier__ = 'LATEST'

#: A builder taking ``length`` as the octets after the option's header, where its data
#: model holds the option's whole length; reading the model's would change what the
#: builder's ``length`` means.
_PAD_LENGTH = 'the builder\'s length is the Opt Data Len, the data model\'s the option length'

#: Cases whose rebuild from the data model, and from its ``to_dict()``, gives other
#: octets than those parsed, with the reason.
EXPECTED = {
    ('mh-option', 'Pad1'): _PAD_LENGTH,
    ('mh-option', 'PadN'): _PAD_LENGTH,
}

#: Cases whose parse keeps no data model of the item, with the reason.
NO_ITEM = {
    ('ipv4-option', 'EOOL'): 'a header holding only padding parses to no options',
    ('ipv4-option', 'NOP'): 'a header holding only padding parses to no options',
    ('hopopt-option', 'Pad1'): 'Pad1 is padding the options parsed leave out',
    ('ipv6-opts-option', 'Pad1'): 'Pad1 is padding the options parsed leave out',
}


class ModelRebuildSweepTests(unittest.TestCase):
    """Every generator case rebuilds from its parsed data model and from its ``to_dict()`` (#3602)."""

    generator = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _model_items.generator()

    def cases(self) -> 'list[Any]':
        """The generator's cases of the families whose item :data:`~tests.protocols._model_items.ITEMS` reaches."""
        return [case for case in self.generator.cases() if case.family in _model_items.ITEMS]

    def rebuilt(self, case: 'Any') -> 'tuple[bytes, bytes, bytes]':
        """``case``'s octets, and those rebuilt from its parsed data model and from that model's dictionary."""
        family = self.generator.FAMILY_MAP[case.family]
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            octets = bytes(family.build(case.code, dict(case.kwargs)))
            return (octets, *_model_items.rebuilds(family, case.code, octets))

    def test_tables_name_real_cases(self) -> None:
        """Every entry of :data:`EXPECTED` and :data:`NO_ITEM` names a case of the sweep."""
        names = {(case.family, case.name) for case in self.cases()}
        self.assertFalse(set(EXPECTED) - names)
        self.assertFalse(set(NO_ITEM) - names)

    def test_every_case_rebuilds_from_its_model_and_its_dict(self) -> None:
        """A rebuild from the parsed item's data model, or from its ``to_dict()``, gives the octets parsed."""
        swept = 0
        for case in self.cases():
            key = (case.family, case.name)
            if key in EXPECTED or key in NO_ITEM:
                continue
            with self.subTest(case.label):
                octets, from_model, from_dict = self.rebuilt(case)
                self.assertEqual(from_model.hex(), octets.hex(), 'from the data model')
                self.assertEqual(from_dict.hex(), octets.hex(), 'from to_dict()')
                swept += 1
        self.assertTrue(swept)

    def test_expected_mismatches_still_differ(self) -> None:
        """Each case of :data:`EXPECTED` still rebuilds to other octets than those parsed."""
        for case in self.cases():
            reason = EXPECTED.get((case.family, case.name))
            if reason is None:
                continue
            with self.subTest(case.label, reason=reason):
                octets, from_model, from_dict = self.rebuilt(case)
                self.assertNotEqual(from_model, octets)
                self.assertNotEqual(from_dict, octets)

    def test_cases_without_an_item_still_parse_to_none(self) -> None:
        """Each case of :data:`NO_ITEM` still parses to no data model of its item."""
        for case in self.cases():
            reason = NO_ITEM.get((case.family, case.name))
            if reason is None:
                continue
            with self.subTest(case.label, reason=reason):
                family = self.generator.FAMILY_MAP[case.family]
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    octets = bytes(family.build(case.code, dict(case.kwargs)))
                    with self.assertRaises((AttributeError, IndexError)):
                        _model_items.item(family, case.code, octets)


if __name__ == '__main__':
    unittest.main()
