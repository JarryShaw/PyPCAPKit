# -*- coding: utf-8 -*-
"""``VLAN.make`` refuses a ``vid`` or ``dei`` its field cannot carry (#4496).

The VID is 12 bits of the TCI and the DEI one (IEEE 802.1Q-2018). ``make``
checks both as ``Protocol._make_uint`` checks an integer, as LLC and MPLS check
their bit fields, so the refusal is a ``ProtocolError`` naming the tag rather than
the ``FieldValueError`` or bare ``ValueError`` the TCI bit field raised one layer
down. A ``bool`` passes for the one-bit DEI, as ``_make_uint`` lets it, and is
refused for the VID (#2617).

Both tags inherit ``make`` from the ``VLAN`` base, so each case runs under both,
given as keywords and as the ``tci`` mapping. Every case builds its own octets
and reads no capture.

"""
from __future__ import annotations

import re
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): builds octets in memory, read alike by every interpreter.
__tier__ = 'LATEST'

#: Each tag, by class name, with the alias its refusals name.
TAGS = (
    ('pcapkit.protocols.link.c_tag.protocol', 'C_Tag', 'C-Tag'),
    ('pcapkit.protocols.link.s_tag.protocol', 'S_Tag', 'S-Tag'),
)


def tags() -> 'Iterator[tuple[Any, str]]':
    """Each tag class and its alias, imported here, not at the top, so that a purge
    of ``pcapkit`` earlier in a plain unittest run leaves no stale class behind."""
    from importlib import import_module

    for module, name, alias in TAGS:
        yield getattr(import_module(module), name), alias


def forms(dei: 'Any' = 0, vid: 'Any' = 0) -> 'Iterator[tuple[str, dict[str, Any]]]':
    """The keyword form and the ``tci`` mapping form of the same TCI."""
    yield 'keywords', {'dei': dei, 'vid': vid}
    yield 'tci', {'tci': {'pcp': 0, 'dei': dei, 'vid': vid}}


class TestVLANMakeRange(unittest.TestCase):
    """``vid`` and ``dei`` are range-checked in ``make``, under both tags."""

    def assertRefused(self, klass: 'Any', alias: 'str', name: 'str', value: 'Any',
                      fields: 'dict[str, Any]') -> 'None':
        """``from_fields`` raises ``ProtocolError: <alias>: invalid <name>: <value>``."""
        from pcapkit.utilities.exceptions import ProtocolError

        pattern = rf'^{re.escape(alias)}: invalid {name}: {re.escape(repr(value))}$'
        with self.assertRaisesRegex(ProtocolError, pattern) as caught:
            klass.from_fields(**fields)
        # Still a ValueError, so ``except ValueError`` catches it as it caught the field's.
        self.assertIsInstance(caught.exception, ValueError)

    def test_a_vid_its_field_cannot_carry_is_refused(self) -> 'None':
        for klass, alias in tags():
            for value in (-1, 4096, 5000, True, False, '1', 1.0):
                for form, fields in forms(vid=value):
                    with self.subTest(tag=alias, form=form, vid=value):
                        self.assertRefused(klass, alias, 'VID', value, fields)

    def test_a_dei_its_field_cannot_carry_is_refused(self) -> 'None':
        for klass, alias in tags():
            for value in (-1, 2, '1', 1.0):
                for form, fields in forms(dei=value):
                    with self.subTest(tag=alias, form=form, dei=value):
                        self.assertRefused(klass, alias, 'DEI', value, fields)

    def test_the_widest_and_narrowest_values_build(self) -> 'None':
        for klass, alias in tags():
            for dei, vid, tci in ((1, 4095, b'\x1f\xff'), (0, 0, b'\x00\x00'),
                                  (1, 0, b'\x10\x00'), (0, 4095, b'\x0f\xff')):
                for form, fields in forms(dei=dei, vid=vid):
                    with self.subTest(tag=alias, form=form, dei=dei, vid=vid):
                        built = klass.from_fields(type=0x0800, **fields)
                        self.assertEqual(bytes(built), tci + b'\x08\x00')
                        self.assertIs(built.info.tci.dei, bool(dei))
                        self.assertEqual(built.info.tci.vid, vid)

    def test_dei_takes_a_bool(self) -> 'None':
        """A one-bit field takes a ``bool``, as ``_make_uint`` lets it (#2617)."""
        for klass, alias in tags():
            for dei, tci in ((True, b'\x10\x00'), (False, b'\x00\x00')):
                for form, fields in forms(dei=dei):
                    with self.subTest(tag=alias, form=form, dei=dei):
                        built = klass.from_fields(type=0x0800, **fields)
                        self.assertEqual(bytes(built), tci + b'\x08\x00')
                        self.assertIs(built.info.tci.dei, dei)

    def test_a_parsed_tag_rebuilds(self) -> 'None':
        """``from_data`` hands ``make`` the parsed TCI, its DEI a ``bool``, as the ``tci`` mapping."""
        for klass, alias in tags():
            with self.subTest(tag=alias):
                built = klass.from_fields(pcp=5, dei=True, vid=4095, type=0x0800)
                rebuilt = klass.from_data(built.info)
                self.assertEqual(bytes(rebuilt), b'\xbf\xff\x08\x00')
                self.assertEqual(rebuilt.info, built.info)


if __name__ == '__main__':
    unittest.main()
