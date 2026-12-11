# -*- coding: utf-8 -*-
"""A ``ClientHello`` extension holding octets where its RFC defines it empty warns on a parse and is
refused on a construction (#3357).

RFC 6962, section 3.3.1, says a client SHOULD send ``signed_certificate_timestamp`` with an empty
``extension_data``; RFC 7627, section 5.1, defines ``extended_main_secret``'s as empty; RFC 9846,
section 4.3.10, gives a ``ClientHello``'s ``early_data`` the ``Empty`` struct, and section 4.3.6
says ``post_handshake_auth``'s is zero length. The types are read from the extension schemas'
structures, as the ones whose RFC column names ``Empty`` for a ``ClientHello``. Such a body that
holds octets is kept as them and reported.

Wireshark 4.6.10's ``ssl_dissect_hnd_extension`` (``epan/dissectors/packet-tls-utils.c``) reads
nothing for any of them in a ``ClientHello``, so ``ssl_end_vector`` flags the octets with
``malformed_trailing_data`` and reads on: tshark 4.6.10 reports "2 trailing bytes were unprocessed"
in a TLS and a DTLS hello alike. Under ``PCAPKIT_MIMIC=wireshark`` the body is therefore as unset
(#3316), but for a type it has no ``case`` for, whose octets its ``default`` reads silently
(#2966). dpkt 1.9.8's ``parse_extensions`` keeps each body as its octets, and Scapy 2.8.0 reads a
type it has no class for as ``TLS_Ext_Unknown`` and the others' octets as a ``Raw`` payload after
their ``MayEnd`` length, all silently, so a TLS record's is read and built under each; neither
dissects DTLS, so a DTLS record's is as unset. A DTLS-only type has no structure in a TLS record.
Every case builds its octets in memory.

"""
from __future__ import annotations

import contextlib
import logging
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import HAS_DPKT, HAS_SCAPY, mimic
from tests.protocols.application._tls import ext, vec

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): pure-Python handshake checks under a process variable.
__tier__ = 'LATEST'

#: The types the issue names, which :func:`empty_types` must find at least.
NAMED = {18, 23, 42, 49}
#: Bodies holding octets.
BODIES = (b'\x00\x00', b'\x01', bytes(5))
#: The ``supported_versions`` of a TLS and of a DTLS ``ClientHello``, after the extension.
TLS_VERSIONS = b'\x00\x2b\x00\x05\x04\x03\x04\x03\x03'
DTLS_VERSIONS = b'\x00\x2b\x00\x03\x02\xfe\xfd'


def empty_types() -> 'set[int]':
    """The extension types whose schema's RFC structure in a ``ClientHello`` is ``Empty``."""
    from pcapkit.const.tls.handshake_type import HandshakeType
    from pcapkit.protocols.application.ssl.schema import Empty, Extension

    found = set()
    for code, schema in Extension.registry.items():
        structures = getattr(schema, '__structure__', None)
        if structures is not None and structures.rfc.get(int(HandshakeType.client_hello)) is Empty:
            found.add(int(code))
    return found


def dtls_only(code: int) -> bool:
    """Whether type ``code`` is DTLS's alone, so that a TLS record has no structure for it."""
    from pcapkit.protocols.application.ssl.schema import Extension

    return Extension.registry[code].__structure__.dtls_only


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def tls_hello(extension: bytes) -> bytes:
    """A TLS record carrying one ``ClientHello``, whose extensions are ``extension`` and ``supported_versions``."""
    body = b'\x03\x03' + bytes(32) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1) + vec(extension + TLS_VERSIONS)
    return b'\x16\x03\x01' + vec(b'\x01' + len(body).to_bytes(3, 'big') + body)


def dtls_hello(extension: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying one ``ClientHello``, as :func:`tls_hello` does."""
    body = (b'\xfe\xfd' + bytes(32) + vec(b'', 1) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
            + vec(extension + DTLS_VERSIONS))
    message = b'\x01' + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
    return b'\x16\xfe\xfd' + bytes(8) + vec(message)


class _Case(unittest.TestCase):
    """Shared checks."""

    @staticmethod
    def protocol(dtls: bool) -> 'Any':
        """:class:`~pcapkit.protocols.application.dtls.protocol.DTLS` or :class:`~pcapkit.protocols.application.tls.protocol.TLS`."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS

        return DTLS if dtls else TLS

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        return {key: info[key] for key in keys if key in info}

    @staticmethod
    def cases(*layers: bool) -> 'list[tuple[bool, int, bytes, bytes]]':
        """Each record layer of ``layers``, type and body, with the record carrying it."""
        return [(dtls, code, body, (dtls_hello if dtls else tls_hello)(ext(code, body)))
                for dtls in layers for code in sorted(empty_types()) if dtls or not dtls_only(code)
                for body in BODIES]

    def parse(self, dtls: bool, wire: bytes) -> 'tuple[Any, bytes, list[str]]':
        """Parse ``wire``, check the list after the extension decodes, and return the extension's body and the warnings."""
        from pcapkit.protocols.application.ssl.data import SupportedVersionsClientHello

        with reported() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
        self.assertEqual(parsed.data, wire)
        first, last = parsed.info.content[0].body.extensions
        self.assertIsInstance(last.data, SupportedVersionsClientHello)
        return parsed, first.data, messages

    def warns(self, dtls: bool, code: int, body: bytes, wire: bytes) -> None:
        """Parse ``wire`` with one warning, rebuild it exactly with one, and refuse a construction."""
        from pcapkit.utilities.exceptions import ProtocolError

        pattern = rf': \[Extension {code}\] invalid extension_data: not empty$'
        parsed, data, messages = self.parse(dtls, wire)
        self.assertEqual(data, body)
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with reported() as messages:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
        self.assertEqual(len(messages), 1, messages)
        with self.assertRaisesRegex(ProtocolError, pattern):
            self.protocol(dtls).from_fields(**self.fields(parsed.info))

    def silent(self, dtls: bool, wire: bytes) -> 'Any':
        """Parse ``wire``, rebuild it and construct it again, all exactly and with no warning; return the body."""
        parsed, data, messages = self.parse(dtls, wire)
        with reported() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
            self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages + again, [])
        return data


class TypeTests(unittest.TestCase):
    """The types whose ``ClientHello`` body the RFC structures leave empty."""

    def test_the_named_types_are_found(self) -> None:
        self.assertLessEqual(NAMED, empty_types())

    def test_each_is_empty_under_wireshark_too(self) -> None:
        """Each type's ``case`` reads nothing in a ``ClientHello``, so ``ssl_end_vector`` flags any octet;
        the ``default`` case reads the octets of a type with none."""
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT
        from pcapkit.protocols.application.ssl.schema import Empty, Extension

        for code in sorted(empty_types()):
            for dtls in (False, True):
                if not dtls and dtls_only(code):
                    continue
                with self.subTest(code=code, dtls=dtls), mimic('wireshark'):
                    layout = Extension.registry[code].__structure__.layout(HandshakeType.client_hello, dtls=dtls)
                    self.assertIs(layout, None if code in _WIRESHARK_DEFAULT else Empty)


class UnsetTests(_Case):
    """Unset, each body holding octets warns, rebuilds and is refused."""

    def test_a_body_holding_octets(self) -> None:
        for (dtls, code, body, wire) in self.cases(False, True):
            with self.subTest(dtls=dtls, code=code, body=body.hex()), mimic(None):
                self.warns(dtls, code, body, wire)

    def test_an_empty_body_is_silent(self) -> None:
        from pcapkit.protocols.application.ssl.data import Empty

        for dtls in (False, True):
            for code in sorted(empty_types()):
                if not dtls and dtls_only(code):
                    continue
                with self.subTest(dtls=dtls, code=code), mimic(None):
                    wire = (dtls_hello if dtls else tls_hello)(ext(code, b''))
                    self.assertEqual(self.silent(dtls, wire), Empty())

    def test_other_raw_bodies_are_not_this_rule(self) -> None:
        """A type with no structure, and a DTLS-only one in a TLS record, keep their octets silently."""
        for (name, code) in (('a GREASE type', 0x0A0A), ('connection_id in a TLS record', 54),
                             ('rrc in a TLS record', 61)):
            with self.subTest(case=name), mimic(None):
                self.assertEqual(self.silent(False, tls_hello(ext(code, b'\x00\x00'))), b'\x00\x00')

    def test_a_construction_from_a_model(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl.data import ClientHello, Extension, Handshake
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        def build(extension: 'Any') -> bytes:
            body = ClientHello(version=0x0303, random=bytes(32), session_id=b'', cookie=None,
                               cipher_suites=(0x1301,), compression_methods=(0,), extensions=(extension,))
            return TLS.from_fields(content_type=22, version=0x0303,
                                   content=(Handshake(msg_type=1, length=0, body=body),)).data

        for code in sorted(code for code in empty_types() if not dtls_only(code)):
            with self.subTest(code=code), mimic(None):
                with self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] invalid extension_data: not empty$'):
                    build(Extension(type=ExtensionType.get(code), data=b'\x00\x00'))
                self.assertEqual(build((code, {}))[-4:], ext(code, b''))


class WiresharkTests(_Case):
    """Under ``wireshark``, ``ssl_end_vector`` flags the octets, so each is as unset, but where the
    ``default`` case reads them."""

    def test_as_unset(self) -> None:
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT

        for (dtls, code, body, wire) in self.cases(False, True):
            if code in _WIRESHARK_DEFAULT:
                continue
            with self.subTest(dtls=dtls, code=code, body=body.hex()), mimic('wireshark'):
                self.warns(dtls, code, body, wire)

    def test_a_type_with_no_case_is_read_silently(self) -> None:
        """``ssl_dissect_hnd_extension``'s ``default`` reads the octets of a type it has no ``case`` for."""
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT

        cases = [case for case in self.cases(False, True) if case[1] in _WIRESHARK_DEFAULT]
        self.assertTrue(cases)
        for (dtls, code, body, wire) in cases:
            with self.subTest(dtls=dtls, code=code, body=body.hex()), mimic('wireshark'):
                self.assertEqual(self.silent(dtls, wire), body)


class DPKTScapyTests(_Case):
    """dpkt and Scapy read and build a TLS record's silently, and a DTLS record's as unset."""

    def test_a_tls_record_is_read_and_built(self) -> None:
        for value in ('dpkt', 'scapy'):
            for (dtls, code, body, wire) in self.cases(False):
                with self.subTest(mimic=value, code=code, body=body.hex()), mimic(value):
                    self.assertEqual(self.silent(dtls, wire), body)

    def test_a_dtls_record_is_as_unset(self) -> None:
        for value in ('dpkt', 'scapy'):
            for (dtls, code, body, wire) in self.cases(True):
                with self.subTest(mimic=value, code=code, body=body.hex()), mimic(value):
                    self.warns(dtls, code, body, wire)


class _Collect(logging.Handler):
    """Collect the records of ``WARNING`` and above."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


class EngineAgreementTests(unittest.TestCase):
    """An installed dpkt and Scapy read each TLS body silently, as the octets."""

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt_keeps_the_octets(self) -> None:
        import dpkt

        for code in sorted(NAMED):
            for body in BODIES:
                with self.subTest(code=code, body=body.hex()):
                    record = dpkt.ssl.TLSRecord(tls_hello(ext(code, body)))
                    hello = dpkt.ssl.TLSHandshake(record.data).data
                    self.assertEqual(hello.extensions, [(code, body), (0x2b, TLS_VERSIONS[4:])])

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy_keeps_the_octets_and_logs_nothing(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy.layers.tls.record import TLS

        handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        for code in sorted(NAMED):
            for body in BODIES:
                with self.subTest(code=code, body=body.hex()):
                    wire = tls_hello(ext(code, body))
                    first, last = TLS(wire).msg[0].ext
                    self.assertEqual(type(last).__name__, 'TLS_Ext_SupportedVersion_CH')
                    if code == 18:
                        self.assertEqual((type(first).__name__, first.val), ('TLS_Ext_Unknown', body))
                    else:
                        self.assertEqual(bytes(first.payload), body)
                    self.assertEqual(bytes(TLS(wire)), wire)
        self.assertEqual(handler.records, [])


if __name__ == '__main__':
    unittest.main()
