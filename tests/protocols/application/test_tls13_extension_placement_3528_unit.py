# -*- coding: utf-8 -*-
"""A TLS 1.3 extension RFC 9846 does not list for its message, as a ``HelloRetryRequest``'s
``pre_shared_key``, warns on a parse and is refused on a construction, unset.

GitHub issue #3528. The table of RFC 9846 section 4.3, which the ``TLS 1.3`` column of the IANA
ExtensionType registry carries, lists the messages each type may appear in, and a receiver that
recognises one in another aborts the handshake with ``illegal_parameter``. A ``HelloRetryRequest``,
``EncryptedExtensions``, ``Certificate``, ``CertificateRequest`` or ``NewSessionTicket`` carries
extensions in TLS 1.3 alone, and a ``ServerHello`` is a TLS 1.3 one where its ``supported_versions``
selects TLS 1.3 or DTLS 1.3 (RFC 9846 section 4.3.1, RFC 9147 section 5.3); each row but
``oid_filters``', which a ``CertificateRequest`` alone carries (RFC 9846 section 4.2.5), and
``dane_clientid``'s, which a ``CertificateRequest`` and a ``Certificate`` alone carry
(draft-ietf-dance-client-auth-18 section 7), names a ``ClientHello``. A type the column marks ``-``, which TLS 1.2 alone carries (RFC 5246 section
7.4.1.4), and a DTLS-only type in a TLS record, as ``connection_id``, are left as they are.

Unset, each warns on a parse, rebuilds byte-exactly, and is refused on a construction, its body read
as it was. tshark 5.0.0 checks no placement: it reads the structure silently where the type's
``case`` reads one in that message, flags a body holding octets where it reads nothing, "N trailing
bytes were unprocessed", so ``wireshark`` is as unset there (#3316), but where its ``default`` reads
the octets of a type it has no ``case`` for (#2966), and throws on an empty
``connection_id`` ending its list, as ``ssl_dissect_hnd_hello_ext_connection_id`` reads its length
octet first. dpkt 1.9.8 keeps a hello's extensions raw and reads no other message's, so ``dpkt``
reads and builds each silently. Scapy 2.8.0 reads each silently, but keeps the message as ``Raw``
for a ``key_share``, whose lookup reads the ``random_bytes`` only a hello has, and the entry for a
``Certificate``'s ``pre_shared_key``, ``early_data`` or ``supported_versions``, whose lookup reads
the ``msgtype`` it lacks; ``scapy`` refuses those. A DTLS record under ``dpkt`` or ``scapy`` reads
as unset. Where Scapy is installed, it reads each case as the mimic does, on the release CI pins
alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import logging
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import HAS_DPKT, HAS_SCAPY, VALUES, mimic, skip_unless_pinned
from tests.protocols.application._tls import HRR_RANDOM, ext, vec

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): one process variable's switch over a sweep of placements, pure Python.
__tier__ = 'LATEST'

#: Handshake message codes (RFC 9846 section 4), a ``HelloRetryRequest``'s the one pcapkit reads its
#: extensions by.
CH, SH, NST, HRR, EE, CT, CR = 1, 2, 4, 6, 8, 11, 13
#: The messages besides a ``ClientHello`` that the table names, by the name the report gives each.
NAMES = {SH: 'server_hello', NST: 'new_session_ticket', HRR: 'hello_retry_request', EE: 'encrypted_extensions',
         CT: 'certificate', CR: 'certificate_request'}
#: The messages read as a record of their own; pcapkit reads the others' extensions by the list reader.
RECORDS = (SH, HRR, EE)
#: The ``TLS 1.3`` column of the IANA ExtensionType registry for each type pcapkit decodes, by code
#: (RFC 9846 section 4.3), :data:`None` for one it marks ``-``.
ROWS = {
    0: {CH, EE, CR}, 1: {CH, EE}, 2: None, 3: None, 4: None, 5: {CH, CR, CT}, 6: None, 7: None, 8: None,
    9: None, 10: {CH, EE}, 11: None, 12: None, 13: {CH, CR}, 14: {CH, EE}, 15: {CH, EE}, 16: {CH, EE},
    17: None, 18: {CH, CR, CT}, 19: {CH, EE}, 20: {CH, EE}, 21: {CH}, 22: None, 23: None, 24: None,
    25: {CH, EE}, 26: None, 27: {CH, CR}, 28: {CH, EE}, 29: {CH}, 30: {CH}, 31: {CH, SH, HRR},
    32: {CH, EE}, 33: {CH, SH}, 34: {CH, CR, CT}, 35: None, 36: None, 37: None, 38: None, 39: {CH, EE},
    41: {CH, SH}, 42: {CH, EE, NST}, 43: {CH, SH, HRR}, 44: {CH, HRR}, 45: {CH}, 47: {CH, CR}, 48: {CR},
    49: {CH}, 50: {CH, CR}, 51: {CH, SH, HRR}, 52: {CH, CR, CT}, 54: {CH, SH}, 55: {CH, EE}, 56: {CH, EE},
    58: {CH, EE}, 59: {CH, CT}, 60: {CH, SH, HRR}, 61: {CH, SH}, 62: {CH, SH, HRR, EE, CT, CR, NST},
    63: {CR, CT}, 51764: {CH, EE, CR, CT}, 0xFD00: {CH}, 0xFE0D: {CH, HRR, EE}, 0xFF01: None,
}
#: The DTLS-only types: ``use_srtp`` (RFC 5764 section 9), ``connection_id`` and ``rrc`` (the IANA
#: registry's ``DTLS-Only`` column), and ``sequence_number_encryption_algorithms``
#: (draft-pismenny-tls-dtls-plaintext-sequence-number-02 section 5).
DTLS_ONLY = (14, 54, 60, 61)
#: A body of each type TLS 1.3 defines, as its structure lays it out, or none for a type it leaves empty.
BODIES = {
    0: bytes.fromhex('0007000004612e696f'), 5: bytes.fromhex('0100000000'), 10: bytes.fromhex('0002001d'),
    13: bytes.fromhex('00020403'), 16: bytes.fromhex('0003026832'), 18: b'', 21: bytes(2),
    27: bytes.fromhex('020001'), 28: bytes.fromhex('4000'), 41: bytes.fromhex('0000'),
    42: bytes.fromhex('00004000'), 43: bytes.fromhex('0304'), 44: bytes.fromhex('0002abcd'),
    45: bytes.fromhex('0101'), 49: b'', 51: bytes.fromhex('001d0020') + bytes(range(32)),
    54: bytes.fromhex('02aabb'), 0xFE0D: bytes(8),
    1: b'\x04', 14: bytes.fromhex('0002000100'), 15: b'\x01', 19: bytes.fromhex('020200'),
    20: bytes.fromhex('020200'), 25: bytes.fromhex('00030101ab'), 29: bytes.fromhex('01ab'),
    30: bytes.fromhex('0466726564'), 31: bytes.fromhex('0001ab'), 32: bytes.fromhex('00030001ab'), 33: b'',
    34: bytes.fromhex('00020804'), 39: bytes.fromhex('0101'), 47: bytes.fromhex('000400023000'),
    48: bytes.fromhex('000603551d250000'), 50: bytes.fromhex('00020403'), 52: b'', 55: b'\x00',
    56: b'\x14' + bytes(20), 58: bytes.fromhex('0201'), 59: bytes.fromhex('01bb'), 60: bytes.fromhex('000001'),
    61: b'', 63: bytes.fromhex('0161'), 51764: bytes.fromhex('00020101'), 0xFD00: bytes.fromhex('02000a'),
}
#: The messages of :data:`NAMES` each type's ``case`` in Wireshark's ``ssl_dissect_hnd_extension``
#: reads a structure in, of those its row leaves out (``epan/dissectors/packet-tls-utils.c``).
WIRESHARK_READS = {10: set(NAMES), 13: set(NAMES), 16: set(NAMES), 21: set(NAMES), 28: set(NAMES),
                   44: set(NAMES), 45: set(NAMES), 18: {SH, EE}, 1: set(NAMES), 15: set(NAMES), 34: set(NAMES),
                   47: set(NAMES), 48: set(NAMES), 50: set(NAMES), 0xFD00: set(NAMES), 14: {SH}, 19: {SH, CT},
                   20: {SH, CT}}
#: The types of :data:`ROWS` with a row that ``ssl_dissect_hnd_extension`` has no ``case`` for, whose
#: octets its ``default`` reads in every message.
WIRESHARK_DEFAULT = {25, 29, 30, 31, 32, 33, 39, 52, 55, 56, 58, 59, 60, 61, 62, 63, 51764}


def record(msg_type: int, body: bytes, *, dtls: bool) -> bytes:
    """A TLS 1.2 record, or a DTLS 1.2 one of epoch 0 holding an unfragmented message (RFC 9147
    section 5.2), of a handshake message ``msg_type`` (``hello_retry_request`` a ``ServerHello``)."""
    code = SH if msg_type == HRR else msg_type
    if dtls:
        header = bytes([code]) + len(body).to_bytes(3, 'big') + bytes(5) + len(body).to_bytes(3, 'big')
        return b'\x16\xfe\xfd' + bytes(8) + vec(header + body)
    return b'\x16\x03\x03' + vec(bytes([code]) + len(body).to_bytes(3, 'big') + body)


def server_hello(*extensions: bytes, dtls: bool, random: bytes = bytes(range(32))) -> bytes:
    """A ``ServerHello`` body of TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.3) carrying ``extensions``."""
    return (b'\xfe\xfd' if dtls else b'\x03\x03') + random + vec(b'', 1) + b'\x13\x01\x00' + vec(b''.join(extensions))


def selected(*, dtls: bool, version: 'Optional[int]' = None) -> bytes:
    """A ``supported_versions`` selecting ``version``, TLS 1.3 or DTLS 1.3 by default."""
    return ext(43, (version or (0xFEFC if dtls else 0x0304)).to_bytes(2, 'big'))


def wire(msg_type: int, extension: bytes, *, dtls: bool) -> bytes:
    """A record of the message ``msg_type`` of :data:`RECORDS` carrying ``extension`` last, a hello
    after a ``supported_versions`` selecting TLS 1.3 or DTLS 1.3."""
    if msg_type == EE:
        return record(EE, vec(extension), dtls=dtls)
    random = HRR_RANDOM if msg_type == HRR else bytes(range(32))
    return record(msg_type, server_hello(selected(dtls=dtls), extension, dtls=dtls, random=random), dtls=dtls)


def pattern(code: int, msg_type: int, *, dtls: bool) -> str:
    """The pattern of the report of type ``code`` in ``msg_type``."""
    where = f'{NAMES[msg_type]} in {"DTLS" if dtls else "TLS"} 1\\.3'
    return rf'\[Extension {code}\] invalid placement: not specified for {where}$'


def expect(value: 'Optional[str]', code: int, msg_type: int, body: bytes, *, dtls: bool) -> 'Optional[str]':
    """What ``value`` does with the placement: ``'warn'`` as unset, ``'refuse'``, or :data:`None` where it
    reads it on silently."""
    if value in ('dpkt', 'scapy') and dtls:
        value = None
    if value is None:
        return 'warn'
    if value == 'wireshark':
        if msg_type in WIRESHARK_READS.get(code, ()) or code in WIRESHARK_DEFAULT:
            return None
        if body:
            return 'warn'
        return 'refuse' if code == 54 else None
    if value == 'scapy' and (code == 51 or msg_type == CT and code in (41, 42, 43)):
        return 'refuse'
    return None


def unlisted(code: int) -> int:
    """The first message besides a hello that the row of type ``code`` leaves out."""
    return next(msg_type for msg_type in (HRR, EE, CT, CR, NST) if msg_type not in ROWS[code])


def placements(*, listed: bool = False) -> 'Iterator[tuple[int, int, bytes, bool]]':
    """Each type of :data:`BODIES` in each message of :data:`NAMES` its row leaves out, or names where
    ``listed`` is set, with an empty body and its own, in TLS and DTLS: a DTLS-only type in DTLS alone."""
    for code, body in BODIES.items():
        for msg_type in NAMES:
            if (msg_type in ROWS[code]) != listed:
                continue
            for dtls in (False, True):
                if code in DTLS_ONLY and not dtls:
                    continue
                for octets in sorted({b'', body}):
                    yield code, msg_type, octets, dtls


@contextlib.contextmanager
def built(how: 'Optional[str]') -> 'Iterator[None]':
    """Read as a layer built ``how`` is: :data:`None` parsed, ``'fields'`` constructed
    (:data:`pcapkit.utilities.contextvars.constructing`)."""
    from pcapkit.utilities.contextvars import constructing

    token = constructing.set(how)
    try:
        yield
    finally:
        constructing.reset(token)


@contextlib.contextmanager
def warned() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            yield messages
        finally:
            messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


@contextlib.contextmanager
def unchecked() -> 'Iterator[None]':
    """Read with the placement left unchecked, as before #3528, where there is no check to leave."""
    from pcapkit.protocols.application.ssl.protocol import SSL

    with mock.patch.object(SSL, '_check_placement', create=True):
        yield


def _proto(*, dtls: bool) -> 'Any':
    """A parsed TLS or DTLS layer, whose extension-list reader a message not of :data:`RECORDS` is read by."""
    from pcapkit.protocols.application.dtls.protocol import DTLS
    from pcapkit.protocols.application.tls.protocol import TLS

    octets = record(SH, server_hello(dtls=dtls), dtls=dtls)
    return (DTLS if dtls else TLS)(octets, len(octets))


class _Case(unittest.TestCase):
    """Shared reads."""

    def read(self, code: int, msg_type: int, body: bytes, *, dtls: bool) -> 'tuple[Any, ...]':
        """Read type ``code`` of ``body`` in ``msg_type``, checking it rebuilds exactly with the same
        reports: ``('read', data, reports, refusal)``, the refusal of a construction :data:`None` where
        it builds, or ``('refused', refusal, reports)`` where the parse is refused."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        proto = DTLS if dtls else TLS
        refused = None  # type: Optional[str]
        if msg_type not in RECORDS:
            layer = _proto(dtls=dtls)
            octets = ext(code, body)
            with warned() as reports:
                try:
                    found = layer._read_tls_extensions(octets, msg_type=msg_type)  # pylint: disable=protected-access
                except ProtocolError as error:
                    refused = str(error)
            if refused is not None:
                return 'refused', refused, reports
            made = layer._make_tls_extensions(found, msg_type=msg_type)  # pylint: disable=protected-access
            self.assertEqual(made, octets)
            try:
                with built('fields'), warned():
                    layer._read_tls_extensions(octets, msg_type=msg_type)  # pylint: disable=protected-access
            except ProtocolError as error:
                return 'read', found[0].data, reports, str(error)
            return 'read', found[0].data, reports, None
        octets = wire(msg_type, ext(code, body), dtls=dtls)
        with warned() as reports:
            try:
                parsed = proto(octets, len(octets))
            except ProtocolError as error:
                refused = str(error)
        if refused is not None:
            return 'refused', refused, reports
        with warned() as again:
            self.assertEqual(proto.from_data(parsed.info).data, octets)
        self.assertEqual(again, reports)
        message, = parsed.info.content
        data = message.body.extensions[-1].data
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        try:
            with warned():
                self.assertEqual(proto.from_fields(**{key: parsed.info[key] for key in keys
                                                      if key in parsed.info}).data, octets)
        except ProtocolError as error:
            return 'read', data, reports, str(error)
        return 'read', data, reports, None

    @staticmethod
    def placed(code: int, msg_type: int, *, dtls: bool) -> int:
        """The placement reports of an empty type ``code`` in ``msg_type`` unset, read by the list
        reader, a ``ServerHello``'s after a ``supported_versions`` selecting TLS 1.3 or DTLS 1.3."""
        octets = (selected(dtls=dtls) if msg_type == SH else b'') + ext(code, b'')
        with mimic(None), warned() as reports:
            _proto(dtls=dtls)._read_tls_extensions(octets, msg_type=msg_type)  # pylint: disable=protected-access
        return len([item for item in reports if 'invalid placement' in item])


class RowTests(unittest.TestCase):
    """Each type's ``tls13`` row is the IANA column's."""

    def test_each_row(self) -> None:
        """Each but ``oid_filters``' and ``dane_clientid``'s names a ``ClientHello``, so one reports none
        of them, whatever it offers."""
        from pcapkit.protocols.application.ssl.const import _WIRESHARK_DEFAULT
        from pcapkit.protocols.application.ssl.schema import Extension

        rows = {int(code): schema.__structure__.tls13 for code, schema in Extension.registry.items()
                if getattr(schema, '__structure__', None) is not None}
        self.assertEqual(rows, {code: None if row is None else frozenset(row) for code, row in ROWS.items()})
        self.assertTrue(all(CH in row for code, row in ROWS.items() if row is not None and code not in (48, 63)))
        self.assertEqual((ROWS[48], ROWS[63]), ({CR}, {CR, CT}))
        self.assertEqual({code for code in WIRESHARK_DEFAULT},
                         {int(code) for code in _WIRESHARK_DEFAULT if ROWS[int(code)] is not None})


class PlacementTests(_Case):
    """Each placement TLS 1.3 does not list, under each value."""

    def test_each_value(self) -> None:
        """Read as it was but for the report: a parse another rule refuses first is refused so still."""
        for code, msg_type, body, dtls in placements():
            regex = pattern(code, msg_type, dtls=dtls)
            for value in VALUES:
                want = expect(value, code, msg_type, body, dtls=dtls)
                with self.subTest(code=code, message=msg_type, body=body.hex(), dtls=dtls, mimic=value, act=want), \
                        mimic(value):
                    with unchecked():
                        before = self.read(code, msg_type, body, dtls=dtls)
                    after = self.read(code, msg_type, body, dtls=dtls)
                    if before[0] == 'refused':
                        self.assertEqual(after, before)
                        continue
                    if want == 'refuse':
                        self.assertEqual(after[0], 'refused', after)
                        self.assertRegex(after[1], regex)
                        self.assertEqual([item for item in after[2] if 'invalid placement' in item], [])
                        continue
                    kind, data, reports, refusal = after
                    self.assertEqual((kind, data), before[:2])
                    self.assertEqual([item for item in reports if 'invalid placement' not in item], before[2])
                    placed = [item for item in reports if 'invalid placement' in item]
                    self.assertEqual(len(placed), want == 'warn', reports)
                    if want is None:
                        self.assertEqual(refusal, before[3])
                        continue
                    self.assertRegex(placed[0], regex)
                    self.assertIsNotNone(refusal)
                    if before[3] is None:
                        self.assertRegex(refusal, regex)

    def test_a_listed_placement_is_the_control(self) -> None:
        """Each reads as it does unchecked, where an empty one of its type in a message its row leaves
        out is reported."""
        for code, msg_type, body, dtls in placements(listed=True):
            for value in VALUES:
                with self.subTest(code=code, message=msg_type, body=body.hex(), dtls=dtls, mimic=value), \
                        mimic(value):
                    with unchecked():
                        before = self.read(code, msg_type, body, dtls=dtls)
                    self.assertEqual(self.read(code, msg_type, body, dtls=dtls), before)
        for code in BODIES:
            for dtls in (False, True) if code not in DTLS_ONLY else (True,):
                with self.subTest(code=code, message=unlisted(code), dtls=dtls):
                    self.assertEqual(self.placed(code, unlisted(code), dtls=dtls), 1)

    def test_a_record_after_a_tcp_header_reads_as_raw_where_refused(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        header = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)
        octets = wire(EE, ext(51, BODIES[51]), dtls=False)
        with mimic('scapy'), warned() as reports:
            parsed = TCP(header + octets, len(header + octets))
            self.assertIsInstance(parsed.payload, Raw)
            self.assertRegex(parsed.payload.info.error, pattern(51, EE, dtls=False))
            self.assertEqual(TCP.from_data(parsed.info).data, header + octets)
        self.assertEqual(reports, [])


class TLS13Tests(_Case):
    """A message is TLS 1.3's by its type, or a hello by its ``supported_versions``."""

    def hello(self, *extensions: bytes, dtls: bool = False) -> 'tuple[list[str], Optional[str]]':
        """Read a ``ServerHello`` carrying ``extensions``; return its reports and the refusal of a construction."""
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        proto = DTLS if dtls else TLS
        octets = record(SH, server_hello(*extensions, dtls=dtls), dtls=dtls)
        with mimic(None), warned() as reports:
            parsed = proto(octets, len(octets))
            self.assertEqual(proto.from_data(parsed.info).data, octets)
            try:
                keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
                proto.from_fields(**{key: parsed.info[key] for key in keys if key in parsed.info})
            except ProtocolError as error:
                return reports, str(error)
        return reports, None

    def test_a_server_hello_by_the_version_it_selects(self) -> None:
        """An empty ``server_name`` is a TLS 1.2 server's (RFC 6066 section 3), but no TLS 1.3 one's."""
        name = ext(0, b'')
        for dtls, version, placed in ((False, None, True), (False, 0x0303, False), (True, None, True),
                                      (True, 0x0304, False), (True, 0xFEFD, False)):
            regex = pattern(0, SH, dtls=dtls)
            with self.subTest(dtls=dtls, version=version):
                reports, refusal = self.hello(selected(dtls=dtls, version=version), name, dtls=dtls)
                self.assertEqual(len(reports), 2 * placed, reports)
                for item in reports:
                    self.assertRegex(item, regex)
                if placed:
                    self.assertRegex(refusal, regex)
                else:
                    self.assertIsNone(refusal)
            with self.subTest(dtls=dtls, version='none'):
                self.assertEqual(self.hello(name, dtls=dtls), ([], None))

    def test_a_client_hello_reports_none(self) -> None:
        """Each type the column lists, in a ``ClientHello`` offering TLS 1.3, where a ``ServerHello``
        selecting it reports each its row leaves out, on the parse and the rebuild; ``oid_filters``,
        whose row leaves out a ``ClientHello``, is reported there too."""
        from pcapkit.protocols.application.tls.protocol import TLS

        offer = ext(43, vec(b'\x03\x04', 1))
        body = b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
        for code, octets in BODIES.items():
            if code == 43 or code in DTLS_ONLY:
                continue
            hello = record(CH, body + vec(offer + ext(code, octets)), dtls=False)
            with self.subTest(code=code), mimic(None), warned() as reports:
                TLS(hello, len(hello))
            self.assertEqual(len([item for item in reports if 'invalid placement' in item]), CH not in ROWS[code])
            with self.subTest(code=code, message=SH):
                reports, _ = self.hello(selected(dtls=False), ext(code, octets))
                placed = [item for item in reports if 'invalid placement' in item]
                self.assertEqual(len(placed), 2 * (SH not in ROWS[code]), reports)

    def test_what_is_left_as_it_is(self) -> None:
        """A type TLS 1.2 alone carries, a ``connection_id`` in a TLS record, and a message the table does
        not name, each beside the placement it differs from by that alone, which is reported."""
        # NOTE: The type is psk_key_exchange_modes, the record DTLS, the message one the row leaves out.
        pairs = [((code, msg_type, False), (45, msg_type, False))
                 for code, row in ROWS.items() if row is None for msg_type in NAMES]
        pairs += [((code, msg_type, False), (code, msg_type, True)) for code in DTLS_ONLY
                  for msg_type in NAMES if msg_type not in ROWS[code]]
        pairs += [((code, msg_type, dtls), (code, unlisted(code), dtls)) for code in BODIES
                  for msg_type in (15, 16, 20) for dtls in (False, True) if dtls or code not in DTLS_ONLY]
        for left, contrast in pairs:
            with self.subTest(left=left, contrast=contrast):
                self.assertEqual((self.placed(left[0], left[1], dtls=left[2]),
                                  self.placed(contrast[0], contrast[1], dtls=contrast[2])), (0, 1))

    def test_a_fresh_construction_takes_an_enum_or_an_int(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import Extension, Handshake, ServerHello
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        octets = wire(HRR, ext(41, BODIES[41]), dtls=False)
        for typed in (False, True):
            extensions = (Extension(type=ExtensionType.supported_versions if typed else 43, data=b'\x03\x04'),
                          Extension(type=ExtensionType.pre_shared_key if typed else 41, data=BODIES[41]))
            made = ServerHello(version=0x0303, random=HRR_RANDOM, session_id=b'', cipher_suite=0x1301,
                               compression_method=0, extensions=extensions)
            fields = {'content_type': 22, 'version': 0x0303, 'content': (
                Handshake(msg_type=HandshakeType.server_hello if typed else 2, length=0, body=made),)}
            for value in (None, 'wireshark'):
                with self.subTest(typed=typed, mimic=value), mimic(value), \
                        self.assertRaisesRegex(ProtocolError, pattern(41, HRR, dtls=False)):
                    TLS.from_fields(**fields)
            for value in ('dpkt', 'scapy'):
                with self.subTest(typed=typed, mimic=value), mimic(value), warned() as reports:
                    self.assertEqual(TLS.from_fields(**fields).data, octets)
                self.assertEqual(reports, [])


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:  # pylint: disable=redefined-outer-name
        self.records.append(record)


class EngineAgreementTests(_Case):
    """An installed dpkt and Scapy read each TLS placement as pcapkit reads it under their mimic."""

    @staticmethod
    def message(msg_type: int, extension: bytes, *, certificate: bytes = b'\x30\x00') -> bytes:
        """A TLS 1.3 ``EncryptedExtensions``, ``Certificate``, ``CertificateRequest`` or
        ``NewSessionTicket`` record carrying ``extension``."""
        block = vec(extension)
        bodies = {EE: block, CT: vec(b'', 1) + vec(vec(certificate, 3) + block, 3), CR: vec(b'', 1) + block,
                  NST: bytes(8) + vec(b'', 1) + vec(b'tk') + block}
        return record(msg_type, bodies[msg_type], dtls=False)

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_dpkt(self) -> None:
        """``parse_extensions`` keeps a hello's octets, ``TLSCertificate`` reads no extension, and
        ``TLSHandshake.unpack`` has no class for the rest but an ``EncryptedExtensions``, which it refuses:
        ``dpkt`` reads each silently, where unset reports it."""
        import dpkt

        kinds = {CT: 'TLSCertificate', CR: 'TLSUnknownHandshake', NST: 'TLSUnknownHandshake'}
        for code, msg_type, body, dtls in placements():
            if dtls or not body:
                continue
            with self.subTest(code=code, message=msg_type):
                for value, count in (('dpkt', 0), (None, 1)):
                    with mimic(value):
                        kind, *_, reports = self.read(code, msg_type, body, dtls=False)[:3]
                    self.assertEqual(kind, 'read')
                    self.assertEqual(len([item for item in reports if 'invalid placement' in item]), count)
                if msg_type in (SH, HRR):
                    rec = dpkt.ssl.TLSRecord(wire(msg_type, ext(code, body), dtls=False))
                    self.assertEqual(dpkt.ssl.TLSHandshake(rec.data).data.extensions,
                                     [(43, b'\x03\x04'), (code, body)])
                elif msg_type == EE:
                    rec = dpkt.ssl.TLSRecord(wire(EE, ext(code, body), dtls=False))
                    with self.assertRaisesRegex(dpkt.ssl.SSL3Exception, 'handshake type 8'):
                        dpkt.ssl.TLSHandshake(rec.data)
                else:
                    rec = dpkt.ssl.TLSRecord(self.message(msg_type, ext(code, body)))
                    self.assertEqual(type(dpkt.ssl.TLSHandshake(rec.data).data).__name__, kinds[msg_type])

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_scapy(self) -> None:
        """In a session whose ``ClientHello`` offers TLS 1.3, each reads as its class does, but a
        ``key_share``'s message, and a ``Certificate``'s entry, kept as ``Raw`` where ``scapy`` refuses it."""
        import datetime

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID
            from scapy import VERSION
            from scapy.layers.tls.record import TLS
            from scapy.layers.tls.session import tlsSession
            from scapy.packet import Raw

        skip_unless_pinned(self, 'scapy', VERSION)
        handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')])
        start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        der = x509.CertificateBuilder(issuer_name=name, subject_name=name, public_key=key.public_key(),
                                      serial_number=1, not_valid_before=start,
                                      not_valid_after=start + datetime.timedelta(days=1)).sign(
                                          key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        offer = record(CH, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                       + vec(ext(43, vec(b'\x03\x04', 1))), dtls=False)
        hello = record(SH, server_hello(selected(dtls=False), dtls=False), dtls=False)
        for code, msg_type, body, dtls in placements():
            if dtls:
                continue
            with mimic('scapy'):
                refused = self.read(code, msg_type, body, dtls=False)[0] == 'refused'
            session = TLS(offer, tls_session=tlsSession()).tls_session
            with self.subTest(code=code, message=msg_type, body=body.hex()):
                if msg_type in (SH, HRR):
                    message, = TLS(wire(msg_type, ext(code, body), dtls=False), tls_session=session).msg
                    self.assertEqual(isinstance(message, Raw), refused)
                    continue
                first = TLS(hello + self.message(msg_type, ext(code, body), certificate=der), tls_session=session)
                message, = first.payload.msg
                if msg_type == CT:
                    self.assertNotIsInstance(message, Raw)
                    self.assertEqual(isinstance(message.certs[0], Raw), refused)
                else:
                    self.assertEqual(isinstance(message, Raw), refused)
        self.assertEqual(handler.records, [])


if __name__ == '__main__':
    unittest.main()
