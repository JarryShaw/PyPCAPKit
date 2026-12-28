# -*- coding: utf-8 -*-
"""GitHub issue #3945: one path from a site's verdicts, ``engine_verdict`` and ``report``.

:func:`pcapkit.utilities.conformance.report` reports a value from its specification's
judgement and the engine's verdict, so a value an engine flags reports as unset where
its specification refuses it (#3316 B), and is warned of and still built where its
specification allows it (#3359 A). With no verdict, a value its specification only
finds odd is warned of and built too.
:func:`~pcapkit.utilities.conformance.engine_verdict` reads a site's verdict for the
engine ``PCAPKIT_MIMIC`` names from a ``RuleSet`` table. The
tests set
:data:`pcapkit.utilities.contextvars.constructing` directly for each way a layer is
built, and import :mod:`pcapkit` inside each test.

"""

import contextlib
import unittest

from tests._support import collect_protocol_warnings, mimic

#: Test tier (#1958): a context variable and the warning hooks.
__tier__ = 'ALL'

#: The message every case reports.
MESSAGE = 'Proto: invalid field: 3'
#: Each ``(verdict, refused)``: what a parse, a rebuild and a construction do.
TABLE = {
    (None, True): ('warned', 'warned', 'raised'),
    (None, False): ('warned', 'warned', 'warned'),
    ('accept', True): ('silent', 'silent', 'silent'),
    ('accept', False): ('silent', 'silent', 'silent'),
    ('flag', True): ('warned', 'warned', 'raised'),
    ('flag', False): ('warned', 'warned', 'warned'),
    ('refuse', True): ('raised', 'warned', 'raised'),
    ('refuse', False): ('raised', 'warned', 'raised'),
}
#: A table of verdicts, by site and engine.
VERDICTS = {'a': {'wireshark': 'accept', 'scapy': 'flag'}, 'b': {'dpkt': 'refuse'}}


@contextlib.contextmanager
def built(how):  # type: ignore[no-untyped-def]
    """Read as a layer built ``how``, as :data:`constructing` records it."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)
    try:
        yield
    finally:
        constructing.reset(token)


def outcome(call, how):  # type: ignore[no-untyped-def]
    """``'raised'``, ``'warned'`` or ``'silent'``: what ``call`` does in a layer built ``how``."""
    from pcapkit.utilities.exceptions import ProtocolError

    try:
        with built(how), collect_protocol_warnings() as messages:
            call()
    except ProtocolError as error:
        assert str(error) == MESSAGE, error
        return 'raised'
    assert messages in ([], [MESSAGE]), messages
    return 'warned' if messages else 'silent'


class ReportTests(unittest.TestCase):
    """``report`` follows the table for each way a layer is built."""

    def test_each_verdict(self) -> None:
        from pcapkit.utilities.conformance import report

        for (verdict, refused), expected in TABLE.items():
            with self.subTest(verdict=verdict, refused=refused):
                self.assertEqual(tuple(outcome(lambda: report(MESSAGE, refused=refused, verdict=verdict), how)
                                       for how in (None, 'data', 'fields')), expected)

    def test_a_flag_is_the_unset_path_of_its_specification(self) -> None:
        """A flagged value reports as ``nonconforming`` or ``anomalous`` with no mimic does."""
        from pcapkit.utilities.conformance import anomalous, nonconforming, report

        for refused, unset in ((True, nonconforming), (False, anomalous)):
            for how in (None, 'data', 'fields'):
                with self.subTest(refused=refused, how=how):
                    self.assertEqual(outcome(lambda: report(MESSAGE, refused=refused, verdict='flag'), how),
                                     outcome(lambda: unset(MESSAGE), how))

    def test_a_refusal_is_the_default(self) -> None:
        from pcapkit.utilities.conformance import report

        self.assertEqual(outcome(lambda: report(MESSAGE), 'fields'), 'raised')


class EngineVerdictTests(unittest.TestCase):
    """``engine_verdict`` reads the engine's verdict, and :data:`None` as unset."""

    def test_each_engine(self) -> None:
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

        table = RuleSet(*(Rule(site, engine, verdict) for site, engines in VERDICTS.items()
                        for engine, verdict in engines.items()))
        expected = {
            None: {'a': None, 'b': None, 'c': None},
            'wireshark': {'a': 'accept', 'b': None, 'c': None},
            'dpkt': {'a': None, 'b': 'refuse', 'c': None},
            'scapy': {'a': 'flag', 'b': None, 'c': None},
        }
        for value, sites in expected.items():
            for site, verdict in sites.items():
                with self.subTest(mimic=value, site=site), mimic(value):
                    self.assertEqual(engine_verdict(table.get(site)), verdict)


if __name__ == '__main__':
    unittest.main()
