# -*- coding: utf-8 -*-
"""GitHub issue #4338: SSL's engine branches read sites of its ``mimic`` module.

Each branch ``SSL`` took on ``SSL._mimic(engines) == 'refuse'`` is a site of
``MIMIC_RULES`` whose verdict names the layout the engine reads, and each must give
that layout exactly where the old comparison held: under the engines named, but
under DPKT or Scapy not for a DTLS record. The two ``report`` verdicts it passed
keep their values. ``_Structures`` picks an extension's structure table through the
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
    'aria_suite': (('wireshark',), 'unlisted'),
    'key_exchange_suite': (('scapy',), 'unlisted'),
    'heartbeat': (('scapy',), 'octets'),
    'heartbeat_padding': (('wireshark',), 'octets'),
    'server_share_tail': (('scapy',), 'split'),
    'extension_class': (('scapy',), 'checked'),
}
#: Each ``report`` verdict site, and the ``refused_by`` it passed ``SSL._mimic``.
REPORTS = {'dh_yc_implicit': ('wireshark',), 'url_padding': ('scapy',)}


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
                        old = verdict('ssl', engine, dtls, engines, ()) == 'refuse'
                        self.assertEqual(verdict(site, engine, dtls) == value, old)

    def test_report_sites(self) -> None:
        for site, engines in REPORTS.items():
            for engine in ENGINES:
                for dtls in (False, True):
                    with self.subTest(site=site, engine=engine, dtls=dtls):
                        self.assertEqual(verdict(site, engine, dtls), verdict('ssl', engine, dtls, engines, ()))

    def test_tls13_message(self) -> None:
        for engine in ENGINES:
            for dtls in (False, True):
                for version in (0x0300, 0x0303, 0x0304, 0x0305, 0xFEFD):
                    with self.subTest(engine=engine, dtls=dtls, version=version):
                        old = verdict('ssl', engine, dtls, ('scapy',), ()) == 'refuse' and version < 0x0304
                        self.assertEqual(verdict('tls13_message', engine, dtls, version) == 'octets', old)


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
        'const': ('_SCAPY_CURVE_NAMES', '_SCAPY_CURVES', '_WIRESHARK', '_WIRESHARK_EMPTY_READ',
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


if __name__ == '__main__':
    unittest.main()
