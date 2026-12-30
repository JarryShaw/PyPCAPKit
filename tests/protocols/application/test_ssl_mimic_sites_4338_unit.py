# -*- coding: utf-8 -*-
"""GitHub issue #4338: SSL's engine branches read sites of its ``mimic`` module.

Each branch ``SSL`` took on ``SSL._mimic(engines) == 'refuse'`` is a site of
``MIMIC_RULES`` whose verdict names the layout the engine reads, and each must give
that layout exactly where the old comparison held: under the engines named, but
under DPKT or Scapy not for a DTLS record. The two ``report`` verdicts it passed
keep their values, and so does each site ``SSL._conform`` reports at, which took
the engines refusing and flagging the value before: each static list, and each
list the old code built from the value's facts, as :func:`old` reads them.
``_Structures`` picks an extension's structure table through the
``extension_structure`` site. The engine facts, the ``_scapy_*`` helpers and
``_server_share_index`` and ``_with_extension`` live in the ``mimic`` module alone.

"""
import types
import unittest

from tests._support import mimic

#: Test tier (#1958): one process variable's switch at one site, pure Python.
__tier__ = 'LATEST'

#: The engines, unset first.
ENGINES = (None, 'wireshark', 'dpkt', 'scapy')
#: Each branch site, and the engines ``SSL._mimic`` refused it under, with the
#: verdict its reader compares against.
BRANCHES = {
    'client_certificate_request': (('wireshark', 'scapy'), 'octets'),
    'dtls_certificate_url': (('wireshark',), 'octets'),
    'ocsp_multi_status': (('wireshark',), 'list'),
    'supplemental_data': (('wireshark',), 'octets'),
    'dtls_compressed_certificate': (('wireshark',), 'octets'),
    'compressed_certificate': (('scapy',), 'octets'),
    'ekt_key': (('wireshark',), 'octets'),
    'dtls13_message': (('wireshark',), 'octets'),
    'heartbeat': (('scapy',), 'octets'),
    'heartbeat_padding': (('wireshark',), 'octets'),
    'server_share_tail': (('scapy',), 'split'),
    'extension_class': (('scapy',), 'checked'),
}
#: Each ``report`` verdict site, and the ``refused_by`` it passed ``SSL._mimic``.
REPORTS = {'dh_yc_implicit': ('wireshark',), 'url_padding': ('scapy',)}


#: Each report site Wireshark alone flags, as ``refused_by=()`` and ``flagged_by=_WIRESHARK`` named it.
FLAGGED = (
    'ack_numbers_empty', 'authority_name_empty', 'binders_short', 'cert_data_empty', 'certificate_empty',
    'cipher_suites_empty', 'client_cookie_long', 'compressed_message_empty', 'compression_algorithms_empty',
    'compression_methods_empty', 'cookie_empty', 'credential_key_empty', 'credential_signature_empty',
    'ech_cipher_suites_partial', 'ech_cipher_suites_short', 'ech_config_list_empty', 'extension_oid_empty',
    'fixed_trailing', 'host_name_empty', 'identities_short', 'identity_empty', 'ke_modes_empty',
    'key_parameters_list_empty', 'named_group_list_empty', 'ocsp_response_empty', 'ocsp_response_list_empty',
    'ocsp_responses_empty', 'outer_extensions_empty', 'protocol_name_list_short', 'psk_binder_short',
    'request_algorithms_empty', 'request_authority_empty', 'request_types_empty', 'sct_list_empty',
    'serialized_sct_empty', 'server_name_list_empty', 'server_share_trailing', 'signature_scheme_list_empty',
    'srp_identity_empty', 'srtp_profiles_many', 'status_request_list_empty', 'status_response_empty',
    'supported_versions_empty', 'ticket_empty', 'trusted_authority_name_empty', 'uncompressed_length_zero',
    'verify_cookie_long',
)
#: Each other report site of a fixed list, as ``(refused_by, flagged_by)``.
FIXED = {
    'conform': ((), ()),
    'cipher_suites_odd': (('dpkt', 'scapy'), ('wireshark',)),
    'scapy_unread': (('scapy',), ()),
}


def old(engine, dtls, refused_by, flagged_by):  # type: ignore[no-untyped-def]
    """The verdict the ``ssl`` site gave a report's ``refused_by`` and ``flagged_by``."""
    if engine is None or dtls and engine in ('dpkt', 'scapy'):
        return None
    return 'refuse' if engine in refused_by else 'flag' if engine in flagged_by else 'accept'


def verdict(site, engine, *args):  # type: ignore[no-untyped-def]
    """The verdict of ``site`` under ``engine``."""
    from pcapkit.protocols.application.ssl.mimic import MIMIC_RULES
    from pcapkit.utilities.conformance import engine_verdict

    with mimic(engine):
        return engine_verdict(getattr(MIMIC_RULES, site), *args)


class TestBranches(unittest.TestCase):
    """Each branch site holds where ``SSL._mimic`` refused."""

    def test_branch_sites(self) -> None:
        for site, (engines, value) in BRANCHES.items():
            for engine in ENGINES:
                for dtls in (False, True):
                    with self.subTest(site=site, engine=engine, dtls=dtls):
                        refused = old(engine, dtls, engines, ()) == 'refuse'
                        self.assertEqual(verdict(site, engine, dtls) == value, refused)

    def test_report_sites(self) -> None:
        for site, engines in REPORTS.items():
            for engine in ENGINES:
                for dtls in (False, True):
                    with self.subTest(site=site, engine=engine, dtls=dtls):
                        self.assertEqual(verdict(site, engine, dtls), old(engine, dtls, engines, ()))

    def test_suite_sites(self) -> None:
        from pcapkit.protocols.application.ssl import mimic as M

        suites = (sorted(M._ARIA_SUITES)[0], sorted(M._SCAPY_KEY_EXCHANGE_SUITES)[0],
                  sorted(set(M._KEY_EXCHANGES) - M._SCAPY_KEY_EXCHANGE_SUITES - M._ARIA_SUITES)[0])
        for engine in ENGINES:
            for dtls in (False, True):
                for suite in suites:
                    with self.subTest(engine=engine, dtls=dtls, suite=suite):
                        aria = engine == 'wireshark' and suite in M._ARIA_SUITES
                        self.assertEqual(verdict('aria_suite', engine, suite) == 'unlisted', aria)
                        scapy = (old(engine, dtls, ('scapy',), ()) == 'refuse'
                                 and suite not in M._SCAPY_KEY_EXCHANGE_SUITES)
                        self.assertEqual(verdict('key_exchange_suite', engine, dtls, suite) == 'unlisted', scapy)

    def test_tls13_message(self) -> None:
        for engine in ENGINES:
            for dtls in (False, True):
                for version in (0x0300, 0x0303, 0x0304, 0x0305, 0xFEFD):
                    with self.subTest(engine=engine, dtls=dtls, version=version):
                        refused = old(engine, dtls, ('scapy',), ()) == 'refuse' and version < 0x0304
                        self.assertEqual(verdict('tls13_message', engine, dtls, version) == 'octets', refused)


class TestDeciders(unittest.TestCase):
    """The record-layer deciders."""

    def test_tls(self) -> None:
        from pcapkit.protocols.application.ssl.mimic import _tls

        self.assertIs(_tls(False), True)
        self.assertIs(_tls(True, 0x0303), False)

    def test_tls_before_tls13(self) -> None:
        from pcapkit.protocols.application.ssl.mimic import _tls_before_tls13

        self.assertIs(_tls_before_tls13(False, 0x0303), True)
        self.assertIs(_tls_before_tls13(False, 0x0304), False)
        self.assertIs(_tls_before_tls13(True, 0x0303), False)


class TestStructureSelection(unittest.TestCase):
    """``_Structures`` reads the table the ``extension_structure`` site names."""

    def setUp(self) -> None:
        from pcapkit.protocols.application.ssl.schema import _Structures

        tag = {name: type(name, (), {}) for name in ('rfc', 'case', 'case_dtls', 'class', 'long')}
        self.tag = tag
        self.structures = _Structures(
            {1: tag['rfc']}, dtls_only=False, tls_only=False, omittable=frozenset({1}),
            wireshark={1: tag['case']}, wireshark_dtls={1: tag['case_dtls']}, scapy={1: tag['class']},
            scapy_empty=True, scapy_lengths={4: tag['long']}, tls13=None)

    def test_layout(self) -> None:
        expect = {
            (None, False): 'rfc', (None, True): 'rfc', ('dpkt', False): 'rfc', ('dpkt', True): 'rfc',
            ('wireshark', False): 'case', ('wireshark', True): 'case_dtls',
            ('scapy', False): 'class', ('scapy', True): 'rfc',
        }
        for (engine, dtls), name in expect.items():
            with self.subTest(engine=engine, dtls=dtls), mimic(engine):
                self.assertIs(self.structures.layout(1, dtls=dtls), self.tag[name])
                self.assertEqual(self.structures.layout(1, dtls=dtls, length=4) is self.tag['long'],
                                 name == 'class')
                self.assertEqual(self.structures.empty(dtls=dtls), name == 'class')
                self.assertEqual(self.structures.omitted(1, dtls=dtls), name == 'rfc')


class TestPlacement(unittest.TestCase):
    """The engine facts and helpers live in the ``mimic`` module alone."""

    NAMES = {
        'const': ('_SCAPY_CURVE_NAMES', '_SCAPY_CURVES', '_WIRESHARK_EMPTY_READ',
                  '_WIRESHARK_UNBOUNDED', '_WIRESHARK_DEFAULT', '_ARIA_SUITES', '_SCAPY_KEY_EXCHANGE_SUITES',
                  '_WIRESHARK_MESSAGES', '_SCAPY_BY_MESSAGE', '_SCAPY_MESSAGES'),
        'protocol': ('_scapy_unread', '_server_share_index', '_with_extension', '_scapy_split', '_scapy_rejoin'),
    }

    def test_moved(self) -> None:
        import importlib

        from pcapkit.protocols.application.ssl import mimic as module
        from pcapkit.protocols.application.ssl.protocol import SSL

        for old, names in self.NAMES.items():
            source = importlib.import_module(f'pcapkit.protocols.application.ssl.{old}')
            for name in names:
                with self.subTest(name=name):
                    self.assertTrue(hasattr(module, name))
                    if old == 'const':
                        self.assertFalse(hasattr(source, name))
                    else:
                        self.assertNotIn(name, vars(source).get('__all__', ()))
                        self.assertIsInstance(getattr(module, name), types.FunctionType)
                        self.assertEqual(getattr(module, name).__module__, module.__name__)
        self.assertFalse(hasattr(SSL, '_scapy_reads_raw'))


class TestConformSites(unittest.TestCase):
    """Each site ``SSL._conform`` reports at gives the verdict its old engine lists did."""

    def check(self, site, facts, lists):  # type: ignore[no-untyped-def]
        """``site`` given ``facts`` answers as ``lists(*facts)``, ``(refused_by, flagged_by)``, did."""
        for engine in ENGINES:
            for dtls in (False, True):
                with self.subTest(site=site, engine=engine, dtls=dtls, facts=facts):
                    self.assertEqual(verdict(site, engine, dtls, *facts), old(engine, dtls, *lists(*facts)))

    def test_fixed(self) -> None:
        for site in FLAGGED:
            self.check(site, (), lambda: ((), ('wireshark',)))
        for site, lists in FIXED.items():
            self.check(site, (), lambda lists=lists: lists)

    def test_facts(self) -> None:
        import itertools

        from pcapkit.const.tls.extension_type import ExtensionType as ET
        from pcapkit.protocols.application.ssl import mimic as M

        wireshark = ('wireshark',)
        types_ = sorted({ET.server_name, ET.key_share, ET.ec_point_formats, ET.connection_id, ET.trusted_ca_keys,
                         ET.pre_shared_key, ET.early_data, ET.supported_versions, ET.padding,
                         *sorted(M._WIRESHARK_DEFAULT)[:2]})
        datas = (b'', b'\x01', b'\x00\x05')
        octets = (b'', b'\x00', b'\x05\x01', b'\x01\x02')
        shapes = (None, types.SimpleNamespace(scapy={1: object}), types.SimpleNamespace(scapy={}))
        messages = (1, 2, 11)
        curve = sorted(M._SCAPY_CURVES)[0]

        def past(ext_type, data):  # type: ignore[no-untyped-def]
            return ext_type in M._WIRESHARK_UNBOUNDED and (not data or 1 + data[0] > len(data))

        def scapy(odd, structures, msg_type):  # type: ignore[no-untyped-def]
            held = odd and structures is not None and structures.scapy.get(int(msg_type)) is not None
            return ('scapy',) if held else ()

        def short(ext_type, data):  # type: ignore[no-untyped-def]
            return (() if not data and ext_type in M._WIRESHARK_EMPTY_READ else wireshark,
                    ('scapy',) if data else ())

        def field_short(ext_type, data, beyond):  # type: ignore[no-untyped-def]
            reads, refused_by = short(ext_type, data)
            return refused_by + (reads if beyond else ()), reads

        def placement(ext_type, msg_type, unread, data, after):  # type: ignore[no-untyped-def]
            flagged_by = wireshark if unread and data and ext_type not in M._WIRESHARK_DEFAULT else ()
            beyond = unread and ext_type in M._WIRESHARK_UNBOUNDED and data == b'' and not after
            entry = msg_type == 11 and ext_type in M._SCAPY_BY_MESSAGE
            held = ('scapy',) if entry or ext_type == ET.key_share else ()
            return held + (wireshark if beyond else ()), flagged_by

        def not_empty(ext_type, data):  # type: ignore[no-untyped-def]
            lone = ext_type in (ET.server_name, ET.trusted_ca_keys) and len(data) == 1
            return ('scapy',) if lone else (), () if ext_type in M._WIRESHARK_DEFAULT else wireshark

        cases = {
            'protocol_name_empty': ([(False,), (True,)], lambda alone: (wireshark if alone else (), wireshark)),
            'key_exchange_empty': ([({curve},), ({0x9999},), ({curve, 0x9999},)],
                                   lambda empty: (('scapy',) if empty & M._SCAPY_CURVES else (), wireshark)),
            'srtp_profiles_empty': ([(False,), (True,)], lambda server: ((), wireshark if server else ())),
            'field_short': (list(itertools.product(types_, datas, (False, True))), field_short),
            'vector_short': (list(itertools.product(types_, datas)), lambda *a: short(*a)[::-1]),
            'length_cut': (list(itertools.product(types_, octets)),
                           lambda ext_type, data: (wireshark if past(ext_type, data) else (), wireshark)),
            'dtls13_cookie': ([(b'',), (bytes(32),), (bytes(33),)],
                              lambda cookie: ((), wireshark if len(cookie) > 32 else ())),
            'record_overflow': ([(2 ** 14 + 256,), (2 ** 14 + 2048,), (2 ** 14 + 2049,)],
                                lambda length: ((), wireshark if length > 2 ** 14 + 2048 else ())),
            'record_empty': ([(False,), (True,)], lambda trailing: (() if trailing else wireshark, wireshark)),
            'extension_not_empty': (list(itertools.product(types_, datas)), not_empty),
            'placement': (list(itertools.product(types_, messages, (False, True), (None, *datas), (b'', b'\x00'))),
                          placement),
        }
        vectors = list(itertools.product(types_, octets, (0, 1), shapes, messages))
        cases['length_past'] = (vectors, lambda e, d, o, s, m: (scapy(o, s, m) + (wireshark if past(e, d) else ()),
                                                                wireshark))
        for site in ('vector_trailing', 'odd_octets'):
            cases[site] = (vectors, lambda e, d, o, s, m: (scapy(o, s, m), wireshark))
        for site, (grid, lists) in cases.items():
            for facts in grid:
                self.check(site, facts, lists)

    def test_every_site_is_tested(self) -> None:
        from pcapkit.protocols.application.ssl.mimic import MIMIC_RULES

        reports = set(FLAGGED) | set(FIXED) | {
            'protocol_name_empty', 'key_exchange_empty', 'srtp_profiles_empty', 'field_short', 'vector_short',
            'length_cut', 'length_past', 'vector_trailing', 'odd_octets', 'dtls13_cookie', 'record_overflow',
            'record_empty', 'extension_not_empty', 'placement'}
        others = set(BRANCHES) | set(REPORTS) | {'tls13_message', 'extension_structure', 'identifier_type',
                                                 'server_key_exchange', 'aria_suite', 'key_exchange_suite'}
        self.assertEqual(reports | others, set(MIMIC_RULES._sites))


if __name__ == '__main__':
    unittest.main()
