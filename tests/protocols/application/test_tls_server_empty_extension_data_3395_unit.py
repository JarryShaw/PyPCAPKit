# -*- coding: utf-8 -*-
"""An extension holding octets where its RFC defines it empty in a ``ServerHello``,
``EncryptedExtensions`` or ``CertificateRequest`` warns on a parse and is refused on a
construction (#3395), as #3357 has it for a ``ClientHello``.

RFC 6066, section 3, has a server's ``server_name`` empty, which TLS 1.3 sends in
``EncryptedExtensions`` (RFC 9846, section 4.3), and section 8 a server's
``status_request``; RFC 7627, section 5.1, has ``extended_main_secret`` empty; RFC 9846,
section 4.3.10, gives ``EncryptedExtensions``' ``early_data`` the ``Empty`` struct, and
section 4.5.1.1 has a ``CertificateRequest``'s ``status_request`` empty, as the extension
schemas have its ``signed_certificate_timestamp`` too. The pairs are read from those
schemas' structures. A ``CertificateRequest``'s list is read directly, outside the
message.

Wireshark 4.6.10's ``ssl_dissect_hnd_extension`` (``epan/dissectors/packet-tls-utils.c``)
reads nothing for any of them in that message, so ``ssl_end_vector`` flags the octets with
``malformed_trailing_data``: under ``PCAPKIT_MIMIC=wireshark`` each is as unset (#3316).
dpkt 1.9.8's ``parse_extensions`` keeps a hello's octets, and Scapy 2.8.0 reads them
silently but for a lone octet of ``server_name``, where ``TLS_Ext_ServerName`` reads a
two-octet length past the body and ``_TLSMsgListField.m2i`` keeps the message as ``Raw``;
neither dissects DTLS, so a DTLS record's is as unset. A ``server_name`` or ``status_request``
in a TLS 1.3 ``ServerHello`` reports its placement too (#3528), as unset, and is read on by
``dpkt`` and Scapy, and by Wireshark where the body is empty. Wireshark's ``default`` reads the
octets of a type it has no ``case`` for silently, and it and Scapy read a server's
``trusted_ca_keys`` as a client's list, Scapy failing on a lone octet as for ``server_name``; a
DTLS-only type has no structure in a TLS record (#2966). Every case builds its octets in memory.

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
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python handshake checks under a process variable.
__tier__ = 'LATEST'

#: Handshake message codes (RFC 9846 section 4).
SH, EE, CR = 2, 8, 13
#: The ``(type, message)`` pairs the issue names, which :func:`empty_pairs` must find at least.
NAMED = {(0, SH), (0, EE), (5, SH), (5, CR), (18, CR), (23, SH), (42, EE)}
#: Bodies holding octets: two, one and five octets.
BODIES = (b'\x00\x00', b'\x01', bytes(5))
#: An extension after the one under test, which decodes in each message by each value.
AFTER = {SH: b'\x00\x2b\x00\x02\x03\x04', EE: b'\x00\x0a\x00\x04\x00\x02\x00\x1d'}
#: Its DTLS form, offering DTLS 1.3 in a ``ServerHello``.
DTLS_AFTER = {SH: b'\x00\x2b\x00\x02\xfe\xfc', EE: AFTER[EE]}
#: The pairs whose message the ``TLS 1.3`` column of the IANA ExtensionType registry does not list
#: for the type (RFC 9846 section 4.3), in a ``ServerHello`` :data:`AFTER` makes a TLS 1.3 one.
UNLISTED = {(0, SH), (5, SH)}
#: The types whose Scapy class reads a two-octet list length first, failing on a lone octet.
LONE = (0, 3)
#: The pairs whose body Wireshark reads a structure from, by its name.
WIRESHARK_READS = {(3, SH): 'TrustedAuthorities'}


def empty_pairs() -> 'set[tuple[int, int]]':
    """The ``(type, message)`` pairs, but for a ``ClientHello``, whose RFC structure is ``Empty``."""
    from pcapkit.const.tls.handshake_type import HandshakeType
    from pcapkit.protocols.application.ssl.schema import Empty, Extension

    found = set()
    for code, schema in Extension.registry.items():
        structures = getattr(schema, '__structure__', None)
        if structures is None:
            continue
        for message, layout in structures.rfc.items():
            if layout is Empty and message != int(HandshakeType.client_hello):
                found.add((int(code), message))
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


def message_body(msg_type: int, extensions: bytes) -> bytes:
    """A ``ServerHello`` or ``EncryptedExtensions`` body carrying ``extensions``."""
    if msg_type == SH:
        return b'\x03\x03' + b'\x11' * 32 + vec(b'', 1) + b'\x13\x01\x00' + vec(extensions)
    return vec(extensions)


def tls_record(msg_type: int, extension: bytes) -> bytes:
    """A TLS record carrying one message of ``msg_type``, whose extensions are ``extension`` and :data:`AFTER`'s."""
    body = message_body(msg_type, extension + AFTER[msg_type])
    return b'\x16\x03\x03' + vec(bytes([msg_type]) + len(body).to_bytes(3, 'big') + body)


def dtls_record(msg_type: int, extension: bytes) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying one message, as :func:`tls_record` does."""
    body = message_body(msg_type, extension + DTLS_AFTER[msg_type])
    message = bytes([msg_type]) + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big') + body
    return b'\x16\xfe\xfd' + bytes(8) + vec(message)


def pattern(code: int) -> str:
    """The warning of a type ``code`` body holding octets."""
    return rf': \[Extension {code}\] invalid extension_data: not empty$'


def placement(code: int, msg_type: int, *, dtls: bool) -> 'Optional[str]':
    """The pattern of the #3528 report of type ``code`` in ``msg_type``, or :data:`None` where listed."""
    if (code, msg_type) not in UNLISTED:
        return None
    where = f'server_hello in {"DTLS" if dtls else "TLS"}'
    return rf': \[Extension {code}\] invalid placement: not specified for {where} 1\.3$'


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
    def cases(*layers: bool) -> 'list[tuple[bool, int, int, bytes, bytes]]':
        """Each record layer of ``layers``, type, message and body, with the record carrying it."""
        return [(dtls, code, msg_type, body, (dtls_record if dtls else tls_record)(msg_type, ext(code, body)))
                for dtls in layers for (code, msg_type) in sorted(empty_pairs())
                if msg_type in (SH, EE) and (dtls or not dtls_only(code)) for body in BODIES]

    def parse(self, dtls: bool, msg_type: int, wire: bytes) -> 'tuple[Any, Any, list[str]]':
        """Parse ``wire``, check the extension after the one under test decodes, and return the
        layer, that one's body and the warnings."""
        from pcapkit.protocols.application.ssl.data import NamedGroupList, SupportedVersionsServerHello

        with reported() as messages:
            parsed = self.protocol(dtls)(wire, len(wire))
        self.assertEqual(parsed.data, wire)
        first, last = parsed.info.content[0].body.extensions
        self.assertIsInstance(last.data, SupportedVersionsServerHello if msg_type == SH else NamedGroupList)
        return parsed, first.data, messages

    def warns(self, dtls: bool, code: int, msg_type: int, body: bytes, wire: bytes) -> None:
        """Parse ``wire`` with one warning, and one of its placement where unlisted, rebuild it exactly
        with as many, and refuse a construction."""
        from pcapkit.utilities.exceptions import ProtocolError

        placed = placement(code, msg_type, dtls=dtls)
        parsed, data, messages = self.parse(dtls, msg_type, wire)
        self.assertEqual(data, body)
        self.assertEqual(len(messages), 1 + (placed is not None), messages)
        self.assertRegex(messages[0], pattern(code))
        if placed is not None:
            self.assertRegex(messages[1], placed)
        with reported() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
        self.assertEqual(again, messages)
        with self.assertRaisesRegex(ProtocolError, pattern(code)):
            self.protocol(dtls).from_fields(**self.fields(parsed.info))

    def placed(self, dtls: bool, code: int, msg_type: int, wire: bytes) -> 'Any':
        """Parse ``wire`` reporting its placement alone, rebuild it exactly with that, and refuse a
        construction; return the body."""
        from pcapkit.utilities.exceptions import ProtocolError

        placed = placement(code, msg_type, dtls=dtls)
        assert placed is not None
        parsed, data, messages = self.parse(dtls, msg_type, wire)
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], placed)
        with reported() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
        self.assertEqual(again, messages)
        with self.assertRaisesRegex(ProtocolError, placed):
            self.protocol(dtls).from_fields(**self.fields(parsed.info))
        return data

    def silent(self, dtls: bool, msg_type: int, wire: bytes) -> 'Any':
        """Parse ``wire``, rebuild it and construct it again, all exactly and with no warning; return the body."""
        parsed, data, messages = self.parse(dtls, msg_type, wire)
        with reported() as again:
            self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
            self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
        self.assertEqual(messages + again, [])
        return data

    def read_request(self, dtls: bool, code: int, body: bytes) -> 'tuple[Any, list[str]]':
        """Read one extension as a ``CertificateRequest`` carries it; return its body and the warnings."""
        from pcapkit.const.tls.handshake_type import HandshakeType

        wire = (dtls_record if dtls else tls_record)(EE, b'')
        with reported() as ignored:
            proto = self.protocol(dtls)(wire, len(wire))
        self.assertEqual(ignored, [])
        with reported() as messages:
            extension, = proto._read_tls_extensions(  # pylint: disable=protected-access
                ext(code, body), msg_type=HandshakeType.certificate_request)
        return extension.data, messages


class PairTests(unittest.TestCase):
    """The pairs whose body the RFC structures leave empty."""

    def test_the_named_pairs_are_found(self) -> None:
        self.assertLessEqual(NAMED, empty_pairs())

    def test_each_is_empty_under_wireshark_too(self) -> None:
        """Each type's ``case`` reads nothing in that message, so ``ssl_end_vector`` flags any octet,
        but :data:`WIRESHARK_READS`'s; the ``default`` case reads the octets of a type with none. A
        ``ClientCertificateRequest``, which Wireshark does not dissect, keeps its octets (#2969)."""
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT, _WIRESHARK_MESSAGES
        from pcapkit.protocols.application.ssl.schema import Extension

        for (code, msg_type) in sorted(empty_pairs()):
            for dtls in (False, True):
                if not dtls and dtls_only(code) or msg_type not in _WIRESHARK_MESSAGES:
                    continue
                with self.subTest(code=code, message=msg_type, dtls=dtls), mimic('wireshark'):
                    layout = Extension.registry[code].__structure__.layout(msg_type, dtls=dtls)
                    name = None if code in _WIRESHARK_DEFAULT else WIRESHARK_READS.get((code, msg_type), 'Empty')
                    self.assertEqual(getattr(layout, '__name__', layout), name)


class UnsetTests(_Case):
    """Unset, each body holding octets warns, rebuilds and is refused."""

    def test_a_body_holding_octets(self) -> None:
        for (dtls, code, msg_type, body, wire) in self.cases(False, True):
            with self.subTest(dtls=dtls, code=code, message=msg_type, body=body.hex()), mimic(None):
                self.warns(dtls, code, msg_type, body, wire)

    def test_an_empty_body_is_silent(self) -> None:
        """Of this rule: an unlisted placement reports that alone."""
        from pcapkit.protocols.application.ssl.data import Empty

        for (dtls, code, msg_type, _, _) in self.cases(False, True):
            with self.subTest(dtls=dtls, code=code, message=msg_type), mimic(None):
                wire = (dtls_record if dtls else tls_record)(msg_type, ext(code, b''))
                if (code, msg_type) in UNLISTED:
                    self.assertEqual(self.placed(dtls, code, msg_type, wire), Empty())
                else:
                    self.assertEqual(self.silent(dtls, msg_type, wire), Empty())

    def test_a_certificate_request(self) -> None:
        from pcapkit.protocols.application.ssl.data import Empty

        for (code, msg_type) in sorted(empty_pairs()):
            if msg_type != CR:
                continue
            for dtls in (False, True):
                for body in BODIES:
                    with self.subTest(code=code, dtls=dtls, body=body.hex()), mimic(None):
                        data, messages = self.read_request(dtls, code, body)
                        self.assertEqual(data, body)
                        self.assertEqual(len(messages), 1, messages)
                        self.assertRegex(messages[0], pattern(code))
                with self.subTest(code=code, dtls=dtls, body=''), mimic(None):
                    self.assertEqual(self.read_request(dtls, code, b''), (Empty(), []))

    def test_other_messages_are_not_this_rule(self) -> None:
        """A ``HelloRetryRequest`` defines no structure for ``server_name``, which keeps its octets,
        reporting alone that TLS 1.3 does not list it there (#3528)."""
        from pcapkit.protocols.application.ssl.const import _HRR_RANDOM
        from pcapkit.protocols.application.tls.protocol import TLS

        body = b'\x03\x03' + _HRR_RANDOM + vec(b'', 1) + b'\x13\x01\x00' + vec(ext(0, b'\x00\x00') + AFTER[SH])
        wire = b'\x16\x03\x03' + vec(b'\x02' + len(body).to_bytes(3, 'big') + body)
        with mimic(None), reported() as messages:
            parsed = TLS(wire, len(wire))
        self.assertEqual(parsed.info.content[0].body.extensions[0].data, b'\x00\x00')
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], r': \[Extension 0\] invalid placement: not specified for '
                         r'hello_retry_request in TLS 1\.3$')

    def test_a_construction_from_a_model(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.protocols.application.ssl.data import EncryptedExtensions, Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        def build(msg_type: int, extension: 'Any') -> bytes:
            if msg_type == SH:
                body = ServerHello(version=0x0303, random=b'\x11' * 32, session_id=b'', cipher_suite=0x1301,
                                   compression_method=0, extensions=(extension,))  # type: Any
            else:
                body = EncryptedExtensions(extensions=(extension,))
            return TLS.from_fields(content_type=22, version=0x0303,
                                   content=(Handshake(msg_type=msg_type, length=0, body=body),)).data

        for (code, msg_type) in sorted(empty_pairs()):
            if msg_type not in (SH, EE) or dtls_only(code):
                continue
            with self.subTest(code=code, message=msg_type), mimic(None):
                with self.assertRaisesRegex(ProtocolError, pattern(code)):
                    build(msg_type, Extension(type=ExtensionType.get(code), data=b'\x00\x00'))
                self.assertEqual(build(msg_type, (code, {}))[-4:], ext(code, b''))


class WiresharkTests(_Case):
    """Under ``wireshark``, ``ssl_end_vector`` flags the octets, so each is as unset, but where the
    ``default`` case or a structure Wireshark reads them by reads them."""

    def test_as_unset(self) -> None:
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT

        for (dtls, code, msg_type, body, wire) in self.cases(False, True):
            if code in _WIRESHARK_DEFAULT or ((code, msg_type) in WIRESHARK_READS and body == b'\x00\x00'):
                continue
            with self.subTest(dtls=dtls, code=code, message=msg_type, body=body.hex()), mimic('wireshark'):
                self.warns(dtls, code, msg_type, body, wire)

    def test_a_type_with_no_case_is_read_silently(self) -> None:
        """``ssl_dissect_hnd_extension``'s ``default`` reads the octets of a type it has no ``case`` for."""
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT

        cases = [case for case in self.cases(False, True) if case[1] in _WIRESHARK_DEFAULT]
        self.assertTrue(cases)
        for (dtls, code, msg_type, body, wire) in cases:
            with self.subTest(dtls=dtls, code=code, message=msg_type, body=body.hex()), mimic('wireshark'):
                self.assertEqual(self.silent(dtls, msg_type, wire), body)

    def test_a_server_trusted_ca_keys_is_read_as_a_list(self) -> None:
        """``ssl_dissect_hnd_hello_ext_trusted_ca_keys`` reads an empty list silently, and
        ``ssl_add_vector`` flags an empty body, which is warned of and built, as its RFC allows it."""
        from pcapkit.protocols.application.ssl.data import Empty, TrustedAuthorities

        for dtls in (False, True):
            record = dtls_record if dtls else tls_record
            with self.subTest(dtls=dtls), mimic('wireshark'):
                listed = self.silent(dtls, SH, record(SH, ext(3, b'\x00\x00')))
                self.assertEqual(listed, TrustedAuthorities(trusted_authorities_list=()))
                wire = record(SH, ext(3, b''))
                parsed, data, messages = self.parse(dtls, SH, wire)
                self.assertEqual(data, b'')
                self.assertEqual(len(messages), 1, messages)
                self.assertRegex(messages[0], r': \[Extension 3\] invalid trusted_authorities_list: length cut$')
                with reported() as again:
                    self.assertEqual(self.protocol(dtls).from_data(parsed.info).data, wire)
                    self.assertEqual(self.protocol(dtls).from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual(again, messages * 2)
            with self.subTest(dtls=dtls, mimic=None), mimic(None):
                self.assertEqual(self.silent(dtls, SH, record(SH, ext(3, b''))), Empty())

    def test_a_certificate_request(self) -> None:
        for dtls in (False, True):
            for (code, msg_type) in sorted(empty_pairs()):
                if msg_type != CR:
                    continue
                with self.subTest(code=code, dtls=dtls), mimic('wireshark'):
                    data, messages = self.read_request(dtls, code, b'\x00\x00')
                    self.assertEqual(data, b'\x00\x00')
                    self.assertEqual(len(messages), 1, messages)


class DPKTScapyTests(_Case):
    """dpkt and Scapy read and build a TLS record's silently, Scapy refusing a lone octet of
    ``server_name``, and a DTLS record's as unset."""

    def test_dpkt_reads_and_builds_a_tls_record(self) -> None:
        for (dtls, code, msg_type, body, wire) in self.cases(False):
            with self.subTest(code=code, message=msg_type, body=body.hex()), mimic('dpkt'):
                self.assertEqual(self.silent(dtls, msg_type, wire), body)

    def test_scapy_reads_and_builds_a_tls_record(self) -> None:
        """A body Scapy's class decodes is not raw, and none of the rest warns."""
        from pcapkit.protocols.application.ssl.data import ServerNameList, TrustedAuthorities

        lists = {0: ServerNameList(server_name_list=()), 3: TrustedAuthorities(trusted_authorities_list=())}
        for (dtls, code, msg_type, body, wire) in self.cases(False):
            if code in LONE and len(body) == 1:
                continue
            with self.subTest(code=code, message=msg_type, body=body.hex()), mimic('scapy'):
                data = self.silent(dtls, msg_type, wire)
                self.assertEqual(data, lists[code] if code in lists and body == b'\x00\x00' else body)

    def test_scapy_refuses_a_lone_octet_of_server_name(self) -> None:
        """So it does a server's ``trusted_ca_keys`` (#2966)."""
        from pcapkit.utilities.exceptions import ProtocolError

        for (code, msg_type) in sorted(pair for pair in empty_pairs() if pair[0] in LONE and pair[1] in (SH, EE)):
            wire = tls_record(msg_type, ext(code, b'\x01'))
            with self.subTest(code=code, message=msg_type):
                with mimic('scapy'), self.assertRaisesRegex(ProtocolError, pattern(code)):
                    self.protocol(False)(wire, len(wire))
                with mimic(None), reported():
                    parsed = self.protocol(False)(wire, len(wire))
                with mimic('scapy'):
                    with reported() as messages:
                        self.assertEqual(self.protocol(False).from_data(parsed.info).data, wire)
                    self.assertEqual(len(messages), 1, messages)
                    with self.assertRaisesRegex(ProtocolError, pattern(code)):
                        self.protocol(False).from_fields(**self.fields(parsed.info))

    def test_a_certificate_request(self) -> None:
        for value in ('dpkt', 'scapy'):
            for (code, msg_type) in sorted(empty_pairs()):
                if msg_type != CR:
                    continue
                with self.subTest(mimic=value, code=code), mimic(value):
                    self.assertEqual(self.read_request(False, code, b'\x00\x00'), (b'\x00\x00', []))
                    _, messages = self.read_request(True, code, b'\x00\x00')
                    self.assertEqual(len(messages), 1, messages)

    def test_a_dtls_record_is_as_unset(self) -> None:
        for value in ('dpkt', 'scapy'):
            for (dtls, code, msg_type, body, wire) in self.cases(True):
                with self.subTest(mimic=value, code=code, message=msg_type, body=body.hex()), mimic(value):
                    self.warns(dtls, code, msg_type, body, wire)


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


class EngineAgreementTests(unittest.TestCase):
    """An installed dpkt and Scapy read each TLS body as the Mimic Mode rows say."""

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        """``parse_extensions`` keeps a ``ServerHello``'s octets, ``TLSCertificateRequest`` reads no
        field, and ``TLSHandshake.unpack`` has no class for an ``EncryptedExtensions``."""
        import dpkt

        for code in sorted(code for (code, msg_type) in NAMED if msg_type == SH):
            for body in BODIES:
                with self.subTest(code=code, body=body.hex()):
                    record = dpkt.ssl.TLSRecord(tls_record(SH, ext(code, body)))
                    hello = dpkt.ssl.TLSHandshake(record.data).data
                    self.assertEqual(hello.extensions, [(code, body), (0x2b, b'\x03\x04')])
        for code in sorted(code for (code, msg_type) in NAMED if msg_type == CR):
            request = vec(b'', 1) + vec(ext(code, b'\x00\x00'))
            message = dpkt.ssl.TLSHandshake(bytes([CR]) + len(request).to_bytes(3, 'big') + request)
            self.assertEqual((type(message.data).__name__, bytes(message.data)), ('TLSUnknownHandshake', request))
        record = dpkt.ssl.TLSRecord(tls_record(EE, ext(42, b'')))
        with self.assertRaisesRegex(dpkt.ssl.SSL3Exception, 'handshake type 8'):
            dpkt.ssl.TLSHandshake(record.data)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        """Each body is read silently, but a lone octet of ``server_name``, whose message is ``Raw``."""
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy.layers.tls.handshake import TLS13CertificateRequest
            from scapy.layers.tls.record import TLS
            from scapy.packet import Raw

        handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        level = logger.level
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.setLevel, level)
        for (code, msg_type) in sorted(pair for pair in NAMED if pair[1] in (SH, EE)):
            for body in BODIES:
                with self.subTest(code=code, message=msg_type, body=body.hex()):
                    message = TLS(tls_record(msg_type, ext(code, body))).msg[0]
                    if code == 0 and len(body) == 1:
                        self.assertIs(type(message), Raw)
                        continue
                    first, last = message.ext
                    self.assertEqual(type(last).__name__, 'TLS_Ext_SupportedVersion_SH' if msg_type == SH
                                     else 'TLS_Ext_SupportedGroups')
                    if code in (23, 42):
                        self.assertEqual(bytes(first.payload), body)
                    elif code == 0:
                        self.assertEqual((first.servernameslen, first.servernames), (0, []))
                        self.assertEqual(bytes(first.payload), body[2:])
                    else:
                        self.assertEqual(type(first).__name__, 'TLS_Ext_CSR')
                        self.assertEqual((first.stype, b''.join(bytes(item) for item in first.req)),
                                         (body[0], body[1:]))
        for code in sorted(code for (code, msg_type) in NAMED if msg_type == CR):
            for body in BODIES:
                with self.subTest(code=code, message=CR, body=body.hex()):
                    request = vec(b'', 1) + vec(ext(code, body))
                    first, = TLS13CertificateRequest(bytes([CR]) + len(request).to_bytes(3, 'big') + request).ext
                    if code == 18:
                        self.assertEqual((type(first).__name__, first.val), ('TLS_Ext_Unknown', body))
                    else:
                        self.assertEqual(type(first).__name__, 'TLS_Ext_CSR')
        self.assertEqual(handler.records, [])


if __name__ == '__main__':
    unittest.main()
