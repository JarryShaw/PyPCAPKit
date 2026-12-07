# -*- coding: utf-8 -*-
"""With ``PCAPKIT_MIMIC=wireshark``, a TLS or DTLS value Wireshark reads on but flags is as unset (#3316).

Wireshark 4.6.10's ``epan/dissectors/packet-tls-utils.c``, ``packet-tls.c`` and ``packet-dtls.c``,
confirmed with tshark 4.6.10:

* ``ssl_check_record_length`` flags a record past ``2 ** 14 + 2048`` with ``record_length_invalid``,
  and bounds one by ``2 ** 14 + 256`` only once an earlier hello has made the session TLS 1.3, so a
  hello record read as TLS 1.3 or DTLS 1.3 is bounded by ``2 ** 14 + 2048``; a ``tls12_cid`` record
  too, from ``dissect_dtls_record``;
* it flags an empty ``handshake``, ``alert`` or ``change_cipher_spec`` record that octets follow, but
  ``dissect_ssl3_record`` and ``dissect_dtls_record`` read the octet after the header, so one ending
  the octets is refused;
* ``tls_dissect_hnd_certificate_status`` reads an ``ocsp_multi`` ``ocsp_response_list`` through
  ``ssl_add_vector``, which flags an empty one; an empty ``OCSPResponse`` in it, which RFC 6961
  section 2.2 allows, is read as unset reads it, silently;
* ``ssl_dissect_hnd_hello_ext_alpn`` flags an empty ``ProtocolName``, but reads a ``ClientHello``'s
  first name's first octet for the JA4 fingerprint, so an empty first name ending the hello, as in a
  last extension listing ``[""]``, throws, which tshark reports as ``Malformed Packet``.

As unset, a flagged value warns on a parse and reads on, rebuilds byte-exactly, and is refused on a
construction. Every case builds its octets in memory and reads no capture.

"""
from __future__ import annotations

import contextlib
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): pure-Python record and extension checks under a process variable.
__tier__ = 'LATEST'

#: The longest fragment a legacy record header may declare.
LIMIT = 2 ** 14 + 2048
#: The longest fragment of a TLS 1.3 record.
LIMIT13 = 2 ** 14 + 256
#: Record content types, and the handshake message codes of a ``Certificate``.
HANDSHAKE, ALERT, CCS, CT = 22, 21, 20, 11


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def reported() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


def vec(data: bytes, width: int) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body, 2)


def tls(fragment: bytes, content_type: int = 23) -> bytes:
    """A TLS 1.2 record."""
    return bytes([content_type]) + b'\x03\x03' + vec(fragment, 2)


def dtls(fragment: bytes, content_type: int = 23) -> bytes:
    """A DTLS 1.2 record of epoch 0."""
    return bytes([content_type]) + b'\xfe\xfd' + bytes(2) + (1).to_bytes(6, 'big') + vec(fragment, 2)


def cid(fragment: bytes) -> bytes:
    """A ``tls12_cid`` record of a 4-octet connection ID (RFC 9146 section 4)."""
    return b'\x19\xfe\xfd' + (1).to_bytes(2, 'big') + (1).to_bytes(6, 'big') + b'\xc1\xc2\xc3\xc4' + vec(fragment, 2)


def hello(size: int, *, dtls_: bool) -> bytes:
    """A record of one ``ClientHello`` offering TLS 1.3 or DTLS 1.3, its fragment ``size`` octets long."""
    def build(pad: int) -> bytes:
        versions = ext(43, vec(b'\xfe\xfc' if dtls_ else b'\x03\x04\x03\x03', 1))
        body = (b'\xfe\xfd' if dtls_ else b'\x03\x03') + bytes(32) + vec(b'', 1)
        body += (vec(b'', 1) if dtls_ else b'') + vec(b'\x13\x01', 2) + vec(b'\x00', 1)
        body += vec(versions + (ext(23, b'') if dtls_ else b'') + ext(21, bytes(pad)), 2)
        header = bytes([1]) + len(body).to_bytes(3, 'big')
        if dtls_:
            header += bytes(5) + len(body).to_bytes(3, 'big')
        return dtls(header + body, HANDSHAKE) if dtls_ else tls(header + body, HANDSHAKE)

    blank = build(0)
    return build(size - (len(blank) - (13 if dtls_ else 5)))


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def klass(name: str) -> 'Any':
        from pcapkit.protocols.application.dtls.protocol import DTLS
        from pcapkit.protocols.application.tls.protocol import TLS
        return {'TLS': TLS, 'DTLS': DTLS}[name]

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a legacy-format record parsed as ``info``."""
        keywords = {'content_type': info.content_type, 'version': info.version, 'content': info.content}
        if 'epoch' in info:
            keywords.update(epoch=info.epoch, sequence_number=info.sequence_number)
        return keywords


class RecordTests(_Case):
    """A record's length and emptiness, as ``ssl_check_record_length`` flags them."""

    def test_an_empty_record_that_octets_follow_warns(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (name, record, after) in (('TLS', tls, tls(b'\x01\x00', ALERT)),
                                      ('DTLS', dtls, dtls(b'\x01\x00', ALERT))):
            klass = self.klass(name)
            for (content_type, label) in ((HANDSHAKE, 'handshake'), (ALERT, 'alert'), (CCS, 'change_cipher_spec')):
                wire = record(b'', content_type) + after
                with self.subTest(record=name, type=label), mimic('wireshark'):
                    with reported() as messages:
                        parsed = klass(wire, len(wire))
                    self.assertEqual(len(messages), 1, messages)
                    self.assertRegex(messages[0], f': invalid {label} record: empty$')
                    self.assertEqual((parsed.data, type(parsed.payload).__name__), (wire, name))
                    with reported() as messages:
                        rebuilt = klass.from_data(parsed.info)
                    self.assertEqual((rebuilt.data, len(messages)), (wire, 1))
                    with self.assertRaisesRegex(ProtocolError, f'invalid {label} record: empty'):
                        klass.from_fields(**self.fields(parsed.info))

    def test_an_empty_record_ending_the_octets_is_refused(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        alert = tls(b'\x01\x00', ALERT)
        for value in (None, 'wireshark'):
            wire = alert + tls(b'', HANDSHAKE)
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                parsed = self.klass('TLS')(wire, len(wire))
            self.assertIs(type(parsed.payload), Raw if value else self.klass('TLS'))
            self.assertEqual(len(messages), 0 if value else 1)

    def test_a_hello_record_is_bounded_by_2_14_plus_2048(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (name, dtls_) in (('TLS', False), ('DTLS', True)):
            klass = self.klass(name)
            for size in (LIMIT13 + 1, LIMIT):
                wire = hello(size, dtls_=dtls_)
                with self.subTest(record=name, size=size), mimic('wireshark'), reported() as messages:
                    parsed = klass(wire, len(wire))
                    self.assertEqual(klass.from_fields(**self.fields(parsed.info)).data, wire)
                self.assertEqual((len(wire) - (13 if dtls_ else 5), parsed.alias, messages),
                                 (size, f'{name} 1.3', []))
            wire = hello(LIMIT + 1, dtls_=dtls_)
            with self.subTest(record=name, size=LIMIT + 1), mimic('wireshark'):
                with reported() as messages:
                    parsed = klass(wire, len(wire))
                self.assertEqual(len(messages), 1, messages)
                self.assertRegex(messages[0], f'invalid record length {LIMIT + 1}: exceeds 16640')
                with self.assertRaisesRegex(ProtocolError, 'record_overflow'):
                    klass.from_fields(**self.fields(parsed.info))

    def test_unset_bounds_a_hello_record_by_2_14_plus_256(self) -> None:
        for (name, dtls_) in (('TLS', False), ('DTLS', True)):
            wire = hello(LIMIT13 + 1, dtls_=dtls_)
            with self.subTest(record=name), mimic(None), reported() as messages:
                self.klass(name)(wire, len(wire))
            self.assertEqual(len(messages), 1, messages)

    def test_a_tls12_cid_record_past_its_bound_warns(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLSContext
        from pcapkit.utilities.exceptions import ProtocolError

        klass = self.klass('DTLS')
        wire = cid(b'\xa5' * (LIMIT + 1))
        with mimic('wireshark'):
            with reported() as messages:
                parsed = klass(wire, context=DTLSContext(cid_length=4))
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], f'record length {LIMIT + 1}: exceeds {LIMIT}')
            with reported():
                self.assertEqual(klass.from_data(parsed.info, context=DTLSContext(cid_length=4)).data, wire)
            with self.assertRaisesRegex(ProtocolError, 'record_overflow'):
                klass.from_fields(content_type=25, epoch=1, sequence_number=1, cid=b'\xc1\xc2\xc3\xc4',
                                  data=b'\xa5' * (LIMIT + 1), context=DTLSContext(cid_length=4))
        with mimic('dpkt'), reported() as messages:
            klass(wire, context=DTLSContext(cid_length=4))
        self.assertEqual(len(messages), 1, messages)


class OCSPMultiTests(_Case):
    """An ``ocsp_multi`` ``OCSPResponseList`` in a TLS ``Certificate``, as Wireshark reads it."""

    @staticmethod
    def read(body: bytes, *, fields: bool = False) -> 'Any':
        """Read a ``status_request`` of ``body`` in a ``Certificate``, as a construction if ``fields``."""
        from pcapkit.utilities.contextvars import constructing

        wire = tls(b'\x01\x00', ALERT)
        proto = _Case.klass('TLS')(wire, len(wire))
        token = constructing.set('fields') if fields else None
        try:
            data, = proto._read_tls_extensions(ext(5, body), msg_type=CT)  # pylint: disable=protected-access
        finally:
            if token is not None:
                constructing.reset(token)
        return data.data

    def test_an_empty_list_warns_and_is_refused_on_a_construction(self) -> None:
        from pcapkit.protocols.application.ssl.data import OCSPResponseList
        from pcapkit.utilities.exceptions import ProtocolError

        body = b'\x02' + vec(b'', 3)
        with mimic('wireshark'):
            with reported() as messages:
                data = self.read(body)
            self.assertEqual(data.response, OCSPResponseList(ocsp_response_list=()))
            self.assertEqual(messages, ['TLS 1.2: [Extension 5] invalid ocsp_response_list: empty'])
            with self.assertRaisesRegex(ProtocolError, 'invalid ocsp_response_list: empty$'):
                self.read(body, fields=True)
        with mimic(None), reported() as messages:
            self.assertEqual(self.read(body), body)
        self.assertEqual(messages, [])

    def test_an_empty_response_in_the_list_is_quiet(self) -> None:
        body = b'\x02' + vec(vec(b'\x30\x00', 3) + vec(b'', 3), 3)
        with mimic('wireshark'), reported() as messages:
            data = self.read(body)
            self.read(body, fields=True)
        self.assertEqual((data.response.ocsp_response_list, messages), ((b'\x30\x00', b''), []))


def alpn(*names: bytes) -> bytes:
    """An ``application_layer_protocol_negotiation`` extension listing ``names``."""
    return ext(16, vec(b''.join(vec(name, 1) for name in names), 2))


def hello_with(extensions: bytes, *, msg_type: int = 1, dtls_: bool = False) -> bytes:
    """A record of one ``ClientHello``, or ``ServerHello``, carrying ``extensions``."""
    body = (b'\xfe\xfd' if dtls_ else b'\x03\x03') + bytes(32) + vec(b'', 1)
    if msg_type == 1:
        body += (vec(b'', 1) if dtls_ else b'') + vec(b'\x13\x01', 2) + vec(b'\x00', 1)
    else:
        body += b'\x13\x01\x00'
    body += vec(extensions, 2)
    header = bytes([msg_type]) + len(body).to_bytes(3, 'big')
    if dtls_:
        header += bytes(5) + len(body).to_bytes(3, 'big')
    return dtls(header + body, HANDSHAKE) if dtls_ else tls(header + body, HANDSHAKE)


class ALPNTests(_Case):
    """An empty first ``ProtocolName`` under ``wireshark``: refused where it ends a ``ClientHello``."""

    EMPTY = 'invalid ProtocolName: empty'
    SHORT = 'invalid protocol_name_list: shorter than 2 octets'

    def test_one_ending_a_client_hello_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for (name, dtls_) in (('TLS', False), ('DTLS', True)):
            klass = self.klass(name)
            for wire in (hello_with(alpn(b''), dtls_=dtls_),
                         hello_with(alpn(b''), dtls_=dtls_) + (dtls if dtls_ else tls)(b'\x01\x00', ALERT)):
                with self.subTest(record=name, wire=wire.hex()):
                    with mimic('wireshark'), reported() as messages, \
                            self.assertRaisesRegex(ProtocolError, self.EMPTY + '$'):
                        klass(wire, len(wire))
                    self.assertEqual(messages, [])
                    with mimic(None), reported() as messages:
                        parsed = klass(wire, len(wire))
                    self.assertEqual([item.split('] ')[-1] for item in messages], [self.EMPTY, self.SHORT])
                    self.assertEqual(parsed.data, wire)

    def test_one_octets_follow_or_in_another_message_warns(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        cases = (
            ('ClientHello, another extension after', hello_with(alpn(b'') + ext(23, b'')), [self.EMPTY, self.SHORT]),
            ('ClientHello, another name after', hello_with(alpn(b'', b'h2')), [self.EMPTY]),
            ('ServerHello', hello_with(alpn(b''), msg_type=2), [self.EMPTY, self.SHORT]),
        )
        klass = self.klass('TLS')
        for (label, wire, expected) in cases:
            with self.subTest(case=label), mimic('wireshark'):
                with reported() as messages:
                    parsed = klass(wire, len(wire))
                self.assertEqual([item.split('] ')[-1] for item in messages], expected)
                with reported() as messages:
                    self.assertEqual(klass.from_data(parsed.info).data, wire)
                self.assertEqual(len(messages), len(expected))
                with self.assertRaisesRegex(ProtocolError, self.EMPTY):
                    klass.from_fields(**self.fields(parsed.info))

    def test_dpkt_and_scapy_read_it_silently(self) -> None:
        klass = self.klass('TLS')
        wire = hello_with(alpn(b''))
        for value in ('dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), reported() as messages:
                parsed = klass(wire, len(wire))
                self.assertEqual(klass.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(messages, [])


class RuleTests(unittest.TestCase):
    """Each extension rule names the engines that flag it, as Wireshark's dissector for its type does."""

    def test_the_rules_name_wireshark_or_none(self) -> None:
        from pcapkit.protocols.application.ssl.protocol import _NONEMPTY

        self.assertEqual({flagged_by for (_, _, flagged_by) in _NONEMPTY}, {(), ('wireshark',)})
        self.assertEqual([field for (_, field, flagged_by) in _NONEMPTY if not flagged_by], ['ec_point_format_list'])


if __name__ == '__main__':
    unittest.main()
