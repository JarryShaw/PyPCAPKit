# -*- coding: utf-8 -*-
"""GitHub issue #4198: an allowed value, a callable verdict and a structural refusal through ``report``.

:func:`pcapkit.utilities.conformance.report` takes ``refused=None`` for a value its
specification allows, which reads silently unless the engine's verdict is ``'flag'``,
when it is warned of and built, or ``'refuse'``. With ``structural=True``, a value
refused with no verdict, or by ``'refuse'``, is refused on a parse and a rebuild too,
as ``check_length`` refuses a structural Length.
:func:`~pcapkit.utilities.conformance.engine_verdict` calls a callable entry with the
octets it is given, so HTTP's tables read through it. DHCPv6 reads its sites through
both, as its tables say. The tests set
:data:`pcapkit.utilities.contextvars.constructing` for each way a layer is built.

"""

import unittest

from tests._support import collect_protocol_warnings, mimic
from tests.protocols.application import test_dhcpv6_unit as dhcpv6_cases
from tests.utilities.test_conformance_verdict_3945_unit import MESSAGE, built, outcome

#: Test tier (#1958): a context variable, the warning hooks and DHCPv6 octets.
__tier__ = 'ALL'

#: The ways a layer is built: a parse, a rebuild and a construction.
HOWS = (None, 'data', 'fields')
#: Each verdict for an allowed value: what a parse, a rebuild and a construction do.
ALLOWED = {
    None: ('silent', 'silent', 'silent'),
    'accept': ('silent', 'silent', 'silent'),
    'flag': ('warned', 'warned', 'warned'),
    'refuse': ('raised', 'warned', 'raised'),
}
#: Each ``(verdict, refused)`` under ``structural=True``.
STRUCTURAL = {
    (None, True): ('raised', 'raised', 'raised'),
    (None, False): ('warned', 'warned', 'warned'),
    (None, None): ('silent', 'silent', 'silent'),
    ('accept', True): ('silent', 'silent', 'silent'),
    ('accept', None): ('silent', 'silent', 'silent'),
    ('flag', True): ('warned', 'warned', 'raised'),
    ('flag', False): ('warned', 'warned', 'warned'),
    ('flag', None): ('warned', 'warned', 'warned'),
    ('refuse', True): ('raised', 'raised', 'raised'),
    ('refuse', False): ('raised', 'raised', 'raised'),
    ('refuse', None): ('raised', 'raised', 'raised'),
}
#: The engines, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')


def outcomes(**kwargs):  # type: ignore[no-untyped-def]
    """What ``report(MESSAGE, **kwargs)`` does in a parse, a rebuild and a construction."""
    from pcapkit.utilities.conformance import report

    return tuple(outcome(lambda: report(MESSAGE, **kwargs), how) for how in HOWS)


class AllowedTests(unittest.TestCase):
    """``refused=None``: silent unless the engine flags or refuses the value."""

    def test_each_verdict(self) -> None:
        for verdict, expected in ALLOWED.items():
            with self.subTest(verdict=verdict):
                self.assertEqual(outcomes(refused=None, verdict=verdict), expected)

    def test_a_flag_is_the_anomalous_path(self) -> None:
        from pcapkit.utilities.conformance import anomalous

        self.assertEqual(outcomes(refused=None, verdict='flag'),
                         tuple(outcome(lambda: anomalous(MESSAGE), how) for how in HOWS))

    def test_a_refusal_is_the_engines_whatever_the_specification_says(self) -> None:
        for refused in (True, False):
            with self.subTest(refused=refused):
                self.assertEqual(outcomes(refused=None, verdict='refuse'),
                                 outcomes(refused=refused, verdict='refuse'))


class StructuralTests(unittest.TestCase):
    """``structural=True``: a refused value is refused on every path."""

    def test_each_verdict(self) -> None:
        for (verdict, refused), expected in STRUCTURAL.items():
            with self.subTest(verdict=verdict, refused=refused):
                self.assertEqual(outcomes(refused=refused, verdict=verdict, structural=True), expected)

    def test_not_structural_is_the_default(self) -> None:
        for verdict, refused in STRUCTURAL:
            with self.subTest(verdict=verdict, refused=refused):
                self.assertEqual(outcomes(refused=refused, verdict=verdict),
                                 outcomes(refused=refused, verdict=verdict, structural=False))
        self.assertEqual(outcomes(), ('warned', 'warned', 'raised'))

    def test_as_check_length_refuses_a_structural_length(self) -> None:
        from pcapkit.utilities.conformance import check_length, report
        from pcapkit.utilities.exceptions import ProtocolError

        for how in HOWS:
            with self.subTest(how=how), built(how), self.assertRaises(ProtocolError) as length:
                check_length(3, (4, True), None, name='Proto: option', structural=True,
                             message=MESSAGE)
            with self.subTest(how=how), built(how), self.assertRaises(ProtocolError) as value:
                report(MESSAGE, structural=True)
            self.assertIs(type(value.exception), type(length.exception))
            self.assertEqual(str(value.exception), str(length.exception))


class CallableVerdictTests(unittest.TestCase):
    """``engine_verdict`` resolves a callable entry with the octets it is given."""

    def test_a_callable_is_called_for_its_engine_alone(self) -> None:
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

        calls = []  # type: list[tuple]

        def verdict(*args):  # type: ignore[no-untyped-def]
            calls.append(args)
            return 'refuse' if args[0] == b'x' else None

        table = RuleSet(Rule('site', 'scapy', verdict), Rule('site', 'wireshark', 'flag'))
        for value in ENGINES:
            for octets in (b'x', b'y'):
                with self.subTest(mimic=value, octets=octets), mimic(value):
                    expected = {'scapy': 'refuse' if octets == b'x' else None, 'wireshark': 'flag'}.get(value)
                    self.assertEqual(engine_verdict(table.site, octets, 2), expected)
        self.assertEqual(calls, [(b'x', 2), (b'y', 2)])

    def test_a_callable_returning_none_is_as_unset(self) -> None:
        from pcapkit.utilities.conformance import Rule, RuleSet, engine_verdict

        table = RuleSet(Rule('site', 'dpkt', lambda: None))
        with mimic('dpkt'):
            self.assertIsNone(engine_verdict(table.site))
            self.assertEqual(outcomes(verdict=engine_verdict(table.site)), outcomes(verdict=None))

    def test_http_tables_read_through_it(self) -> None:
        # HTTP's callables take the line or the frame type, which _conform passes on
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.conformance import engine_verdict

        args = {HTTPv1: (b' x', b'x', b'a b: c', b'a: b\x00c', b'Na\tme: v', b'a\nb: c'),
                HTTPv2: tuple(Frame)}
        for cls, octets in args.items():
            table = cls._mimic  # pylint: disable=protected-access
            for rule in dict.fromkeys(rule.site for rule in table):
                for value in ENGINES:
                    held = [entry for entry in table if entry.site == rule and value in entry.engines]
                    for arg in octets if any(callable(entry.when) or callable(entry.verdict) for entry in held) \
                            else (None,):
                        first = next((entry for entry in held if entry.when is None or entry.when(arg)), None)
                        expected = None if first is None else \
                            first.verdict(arg) if callable(first.verdict) else first.verdict
                        with self.subTest(cls=cls.__name__, rule=rule, mimic=value, arg=arg), mimic(value):
                            self.assertEqual(engine_verdict(table[rule], arg), None if value is None else expected)


class DHCPv6Tests(unittest.TestCase):
    """DHCPv6 reads each site through ``engine_verdict`` and ``report`` as its tables say."""

    def test_its_verdict_table(self) -> None:
        from pcapkit.protocols.application.dhcpv6.mimic import DHCPV6_MIMIC_ACCEPT, DHCPV6_MIMIC_FLAG
        from pcapkit.protocols.application.dhcpv6.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        sites = {rule.site for rule in MIMIC_RULES}
        # the tables' sites, and the failover format's layout (#4338)
        self.assertEqual(sites, {site for table in (DHCPV6_MIMIC_ACCEPT, DHCPV6_MIMIC_FLAG)
                                 for site, engines in table.items() if engines} | {'failover'})
        for site in set(DHCPV6_MIMIC_ACCEPT) | set(DHCPV6_MIMIC_FLAG):
            for value in ENGINES:
                with self.subTest(site=site, mimic=value), mimic(value):
                    expected = ('accept' if value in DHCPV6_MIMIC_ACCEPT.get(site, ())
                                else 'flag' if value in DHCPV6_MIMIC_FLAG.get(site, ()) else None)
                    self.assertEqual(engine_verdict(MIMIC_RULES[site]), expected)

    def test_each_site_parses_rebuilds_and_constructs_as_its_tables_say(self) -> None:
        # a rule broken warns, rebuilds and is refused unless the engine accepts it;
        # an allowed value an engine flags warns and builds under that engine alone
        from pcapkit.protocols.application.dhcpv6.mimic import (DHCPV6_MIMIC_ACCEPT,
                                                                DHCPV6_MIMIC_FLAG)
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.exceptions import ProtocolError

        opt, vector, name = dhcpv6_cases.opt, dhcpv6_cases.vector, dhcpv6_cases.NAME
        cases = {site: (raw, set(engines), ('silent', 'silent', 'built'), ('warned', 'warned', 'raised'))
                 for site, raw, _, engines in dhcpv6_cases.RuleTests.CASES}
        flagged = {
            'interface_id': bytes.fromhex('0c' '00') + bytes(32) + opt(18, b'') + opt(9, dhcpv6_cases.SOLICIT),
            's46_psid_len': bytes.fromhex('07' '00a1b2') + opt(93, b'\x00\x11\x00\x00'),
            'slap_quad_empty': bytes.fromhex('01' '00a1b2') + opt(140, b''),
            'dnr_svc_params': bytes.fromhex('07' '00a1b2') + opt(144, b'\x00\x01' + vector(name) + vector(bytes(16))),
        }
        cases.update((site, (raw, set(ENGINES) - set(DHCPV6_MIMIC_FLAG[site]), ('silent', 'silent', 'built'),
                             ('warned', 'warned', 'warned+built'))) for site, raw in flagged.items())
        self.assertEqual(set(cases), set(DHCPV6_MIMIC_ACCEPT) | set(DHCPV6_MIMIC_FLAG))
        for site, (raw, quiet, silent, reported) in cases.items():
            for value in ENGINES:
                with self.subTest(site=site, mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        dhcpv6 = DHCPv6(raw, len(raw))
                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(DHCPv6.from_data(dhcpv6.info).data, raw)
                    fields = DHCPv6._make_data(dhcpv6.info)  # pylint: disable=protected-access
                    try:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(DHCPv6.from_fields(**fields).data, raw)
                    except ProtocolError:
                        construct = 'raised'
                    else:
                        construct = 'warned+built' if made else 'built'
                    self.assertEqual(len(parsed), len(rebuilt))
                    self.assertLessEqual(len(parsed), 1)
                    self.assertEqual(('warned' if parsed else 'silent', 'warned' if rebuilt else 'silent',
                                      construct), silent if value in quiet else reported)


if __name__ == '__main__':
    unittest.main()
