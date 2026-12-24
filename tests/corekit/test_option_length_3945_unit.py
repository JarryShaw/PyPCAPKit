# -*- coding: utf-8 -*-
"""GitHub issue #3945: an option Length checked through ``check_length``.

:func:`pcapkit.corekit.schema.option_length.check_length` checks a Length against the
specification's rule, or against the rule the engine ``PCAPKIT_MIMIC`` names checks it
by, wherever a ``Rules`` table gives the engine one (#4229). An engine's
flag reports as unset where the specification refuses the Length (#3316 B), and warns
and builds where its ``allowed`` holds it (#3359 A); a Length in its ``refused`` is
refused (#3296); ``'accept'`` reads every Length silently. A ``structural`` Length is
refused on every path, as a protocol's own refusal is, and ``message`` keeps a
protocol's wording. Each rule's wording is pinned against the Lengths it names, not
the helper's arithmetic. The tests set
:data:`pcapkit.utilities.contextvars.constructing` for each way a layer is built.

"""

import unittest

from tests._support import mimic
from tests.utilities.test_conformance_verdict_3945_unit import built

#: Test tier (#1958): pure-Python checks of one-octet Lengths, and the warning hooks.
__tier__ = 'ALL'

#: The engines' rules, by site: ``(value, exact, allowed, refused)`` or ``'accept'``,
#: which :func:`rules` makes ``Rule`` records of.
TABLE = {
    'flagged': {'wireshark': (3, True, None)},
    'accepted': {'wireshark': 'accept'},
    'least': {'wireshark': (4, False)},
    'mixed': {'wireshark': (3, True, (2,), (5,))},
    'held': {'wireshark': (4, False, None, (4,))},
}
#: The specification's rule at every site: a Length of 4.
RULE = (4, True)


def rules():  # type: ignore[no-untyped-def]
    """:data:`TABLE`, as the ``Rules`` table ``check_length`` reads."""
    from pcapkit.utilities.conformance import Rule, Rules

    return Rules(*(Rule(site, engine, entry) for site, engines in TABLE.items() for engine, entry in engines.items()))


def outcome(how, length, site, *, rule=RULE, table=rules, **kwargs):  # type: ignore[no-untyped-def]
    """What ``check_length`` does, as ``('raised' | 'warned', message)`` or ``('silent', None)``.

    ``table`` is called for the table to pass, unless :data:`None`.

    """
    from pcapkit.corekit.schema.option_length import check_length
    from pcapkit.utilities.exceptions import ProtocolError

    from tests._support import collect_protocol_warnings

    kwargs.setdefault('name', 'Proto: [Opt 1] option')
    try:
        with built(how), collect_protocol_warnings() as messages:
            check_length(length, rule, None if table is None else table(), site, **kwargs)
    except ProtocolError as error:
        return 'raised', str(error)
    assert len(messages) <= 1, messages
    return ('warned', messages[0]) if messages else ('silent', None)


def outcomes(length, site, **kwargs):  # type: ignore[no-untyped-def]
    """The outcome of a parse, a rebuild and a construction."""
    return tuple(outcome(how, length, site, **kwargs) for how in (None, 'data', 'fields'))


class LengthTests(unittest.TestCase):
    """``Length.wants`` words what each form of rule asks of a Length it breaks."""

    def test_wording(self) -> None:
        from pcapkit.corekit.schema.option_length import Length

        cases = (
            (Length(6), {6: None, 5: 'not 6', 7: 'not 6'}),
            (Length(6, False), {5: 'below 6', 6: None, 255: None}),
            (Length(range(2, 0x100, 17)), {2: None, 19: None, 36: None, 3: 'not 2 plus a multiple of 17'}),
            (Length(range(3, 9)), {3: None, 8: None, 2: 'not 3 to 8', 9: 'not 3 to 8'}),
            (Length((3, 4, 5, 6, 7, 8)), {5: None, 2: 'not 3 to 8'}),
            (Length((6, 8, 10)), {8: None, 7: 'not 6, 8 or 10'}),
            (Length((4, 6)), {6: None, 5: 'not 4 or 6'}),
            (Length((6,)), {6: None, 5: 'not 6'}),
            # A refused Length the value holds is flagged (#3966).
            (Length(4, False, (), (4,)), {3: 'below 4', 4: 'too short to read', 5: None}),
            (Length(4, True, (2, 3), (4,)), {3: 'not 4', 4: 'too short to read', 5: 'not 4'}),
            (Length((2, 3), True, (), (3, 5)), {3: 'too short to read', 5: 'not 2 or 3'}),
        )
        for rule, lengths in cases:
            for length, wants in lengths.items():
                with self.subTest(rule=rule, length=length):
                    self.assertEqual(rule.wants(length), wants)


class CheckLengthTests(unittest.TestCase):
    """``check_length`` follows the specification, or the engine's rule where it has one."""

    UNSET = (('warned', 'Proto: [Opt 1] option length 3 is not 4'),) * 2 + \
            (('raised', 'Proto: [Opt 1] option length 3 is not 4'),)
    SILENT = (('silent', None),) * 3

    def test_unset_follows_the_specification(self) -> None:
        for value in (None, 'dpkt', 'scapy'):
            for site in TABLE:
                with self.subTest(mimic=value, site=site), mimic(value):
                    self.assertEqual(outcomes(3, site), self.UNSET)
                    self.assertEqual(outcomes(4, site), self.SILENT)
                    self.assertEqual(outcomes(3, site, rule=None), self.SILENT)
                    self.assertEqual(outcomes(3, site, refused=False), (self.UNSET[0],) * 3)

    def test_a_site_the_engine_has_no_rule_for_is_as_unset(self) -> None:
        with mimic('wireshark'):
            self.assertEqual(outcomes(3, 'other'), self.UNSET)

    def test_no_table_follows_the_specification(self) -> None:
        """#4229: a reader with no engine rules passes :data:`None` for the table."""
        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for site in TABLE:
                with self.subTest(mimic=value, site=site), mimic(value):
                    self.assertEqual(outcomes(3, site, table=None), self.UNSET)
                    self.assertEqual(outcomes(4, site, table=None), self.SILENT)
                    self.assertEqual(outcomes(3, site, table=None, rule=None), self.SILENT)

    def test_a_rule_whose_when_fails_is_passed_over(self) -> None:
        """#4229: the table is read through ``engine_verdict``, so its first record that holds decides."""
        from pcapkit.utilities.conformance import Rule, Rules

        def table():  # type: ignore[no-untyped-def]
            return Rules(Rule('site', 'wireshark', 'accept', when=lambda: False),
                         Rule('site', 'wireshark', (3, True, None)))

        with mimic('wireshark'):
            self.assertEqual(outcomes(3, 'site', table=table), self.SILENT)
            self.assertEqual(outcomes(9, 'site', table=table),
                             (('warned', 'Proto: [Opt 1] option length 9 is not 3'),) * 3)

    def test_accept_reads_every_length_silently(self) -> None:
        with mimic('wireshark'):
            for length in (2, 3, 4, 255):
                with self.subTest(length=length):
                    self.assertEqual(outcomes(length, 'accepted'), self.SILENT)

    def test_the_engine_rule_replaces_the_specification(self) -> None:
        """A Length the engine reads unflagged is silent, though the specification refuses it."""
        with mimic('wireshark'):
            self.assertEqual(outcomes(3, 'flagged'), self.SILENT)
            self.assertEqual(outcomes(9, 'least'), self.SILENT)

    def test_a_flag_on_a_length_the_specification_refuses_is_as_unset(self) -> None:
        """#3316 (B): warned of on a parse and a rebuild, refused on a construction."""
        with mimic('wireshark'):
            for length, site, wants in ((4, 'mixed', 'not 3'), (3, 'least', 'below 4')):
                message = f'Proto: [Opt 1] option length {length} is {wants}'
                with self.subTest(site=site):
                    self.assertEqual(outcomes(length, site), (('warned', message),) * 2 + (('raised', message),))

    def test_a_flag_on_a_length_the_specification_allows_is_built(self) -> None:
        """#3359 (A): ``allowed``, or :data:`None` for every Length, warns and builds."""
        with mimic('wireshark'):
            self.assertEqual(outcomes(2, 'mixed'), (('warned', 'Proto: [Opt 1] option length 2 is not 3'),) * 3)
            self.assertEqual(outcomes(9, 'flagged'), (('warned', 'Proto: [Opt 1] option length 9 is not 3'),) * 3)

    def test_a_refused_length_is_refused(self) -> None:
        """#3296: a Length the engine refuses raises on a parse and a construction."""
        message = 'Proto: [Opt 1] option length 5 is not 3'
        with mimic('wireshark'):
            self.assertEqual(outcomes(5, 'mixed'), (('raised', message), ('warned', message), ('raised', message)))

    def test_a_refused_length_the_rule_holds_is_refused(self) -> None:
        """#3966: refused where its check passes, as too short to read, the rest as the rule has them."""
        message = 'Proto: [Opt 1] option length 4 is too short to read'
        with mimic('wireshark'):
            self.assertEqual(outcomes(4, 'held'), (('raised', message), ('warned', message), ('raised', message)))
            self.assertEqual(outcomes(3, 'held'), (('warned', 'Proto: [Opt 1] option length 3 is below 4'),) * 3)
            self.assertEqual(outcomes(5, 'held'), self.SILENT)

    def test_a_specification_that_refuses_nothing_builds_a_flag(self) -> None:
        """A Configure-Reject's echo: ``refused=False`` turns every flag into a warning."""
        with mimic('wireshark'):
            self.assertEqual(outcomes(4, 'mixed', refused=False),
                             (('warned', 'Proto: [Opt 1] option length 4 is not 3'),) * 3)


class StructuralTests(unittest.TestCase):
    """A ``structural`` Length the specification refuses is refused on every path."""

    def test_the_specification_refuses_every_path(self) -> None:
        message = 'Proto: [Opt 1] option length 3 is not 4'
        for value in (None, 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual(outcomes(3, 'other', structural=True), (('raised', message),) * 3)
                self.assertEqual(outcomes(4, 'other', structural=True), CheckLengthTests.SILENT)
                self.assertEqual(outcomes(3, 'other', structural=True, refused=False), (('warned', message),) * 3)

    def test_an_engine_entry_still_decides(self) -> None:
        message = 'Proto: [Opt 1] option length 4 is not 3'
        with mimic('wireshark'):
            self.assertEqual(outcomes(3, 'flagged', structural=True), CheckLengthTests.SILENT)
            self.assertEqual(outcomes(9, 'flagged', structural=True),
                             (('warned', 'Proto: [Opt 1] option length 9 is not 3'),) * 3)
            # A flag on a Length the specification refuses is as unset (#3316 B), not structural.
            self.assertEqual(outcomes(4, 'mixed', structural=True), (('warned', message),) * 2 + (('raised', message),))


class MessageTests(unittest.TestCase):
    """``message`` words the report as the protocol does, from a template or a callable."""

    def test_a_template(self) -> None:
        dccp = 'DCCP: [Opt 37] invalid length: 9, not 3 to 8'
        self.assertEqual(outcomes(9, 'other', rule=((3, 4, 5, 6, 7, 8),), name='DCCP: [Opt 37]',
                                  message='{name} invalid length: {length}, {wants}'),
                         (('warned', dccp),) * 2 + (('raised', dccp),))
        self.assertEqual(outcomes(3, 'other', name='DHCP: [Option 1]', structural=True,
                                  message='{name} invalid length: {length}'),
                         (('raised', 'DHCP: [Option 1] invalid length: 3'),) * 3)

    def test_a_callable(self) -> None:
        def message(*, name: str, length: int, wants: str) -> str:
            return f'{name} SNACK bit-vector: Length {length}, {wants}'

        snack = 'TCP: [OptNo 21] SNACK bit-vector: Length 7, not 6'
        self.assertEqual(outcomes(7, 'other', rule=(6, True), name='TCP: [OptNo 21]', refused=False,
                                  message=message), (('warned', snack),) * 3)


if __name__ == '__main__':
    unittest.main()
