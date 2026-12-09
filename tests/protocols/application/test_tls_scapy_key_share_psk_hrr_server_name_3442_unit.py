# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, the hello extension bodies Scapy 2.8.0 fails on are refused.

GitHub issue #3442, after #3408 and #3425. Scapy 2.8.0's class for each body below fails on it, so
``_TLSMsgListField.m2i`` (``scapy/layers/tls/record.py``) keeps the hello and the messages after it
in its record as one ``Raw``. ``Field.getfield`` (``scapy/fields.py``) reads a length or field past
the body: ``TLS_Ext_KeyShare_CH``'s ``client_shares_len``, ``TLS_Ext_KeyShare_HRR``'s
``selected_group``, ``KeyShareEntry``'s ``group`` or ``kxlen``, ``TLS_Ext_PreSharedKey_CH``'s
``identities_len`` or ``binders_len``, ``TLS_Ext_PreSharedKey_SH``'s ``selected_identity``
(``scapy/layers/tls/keyexchange_tls13.py``) and ``TLS_Ext_ServerName``'s ``servernameslen``
(``scapy/layers/tls/extensions.py``). ``TLS_Ext_KeyShare_CH.post_dissection`` fails on the ``Raw``
item ``PacketListField.getfield`` keeps the rest of ``client_shares`` as, from an entry of under 4
octets. And where ``cryptography`` is installed, ``KeyShareEntry.post_dissection`` fails on a key
``_tls_named_groups_import`` cannot import (``scapy/layers/tls/crypto/groups.py``).

Under ``scapy``, such a TLS hello is refused there alone (#3296), quietly: a record read on its own
raises, and one after a TCP header reads as ``Raw`` with all after it. A rebuild of one parsed unset
passes, warning once, and a construction is refused. Unset, ``wireshark`` and ``dpkt`` read each
hello on silently, as does a DTLS record under ``scapy``, as Scapy dissects no DTLS, but for a body
too short for its first field (#3447), or whose leading vector's length disagrees with it (#3490),
or whose ``binders`` length it cuts (#3509), which unset and ``wireshark`` report and their own
modules test under them, or that TLS 1.3 does not list in its message, as a ``HelloRetryRequest``'s
``pre_shared_key`` or ``server_name``, which unset reports (#3528). Scapy reads a
``HelloRetryRequest`` as a ``TLSServerHello`` where no ``ClientHello`` offering TLS 1.3 came first in
its session; it refuses each case here either way. Where Scapy is installed, it reads each case as
the mimic does, on the release CI pins alone (#3404). Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import logging
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class, skip_unless_pinned
from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Callable, Iterator, Optional

#: Test tier (#1958): one process variable's switch at one site, pure Python.
__tier__ = 'LATEST'

HAS_SCAPY = importlib.util.find_spec('scapy') is not None
HAS_CRYPTOGRAPHY = importlib.util.find_spec('cryptography') is not None

#: The values that read each hello on.
OTHERS = (None, 'wireshark', 'dpkt')

#: The hellos whose body is too short for its first field, by case, and what ``wireshark`` does
#: with each, which #3447 has unset warn of and tests in its own module.
SHORT = {
    'HelloRetryRequest, 0-octet key_share': 'accept', 'HelloRetryRequest, 1-octet key_share': 'refuse',
    'ClientHello, 0-octet key_share': 'accept', 'ClientHello, 1-octet key_share': 'warn',
    'ClientHello, 0-octet pre_shared_key': 'warn', 'ClientHello, 1-octet pre_shared_key': 'warn',
    'ServerHello, 0-octet pre_shared_key': 'refuse', 'ServerHello, 1-octet pre_shared_key': 'refuse',
    'TLS 1.2 ClientHello, empty key_share': 'accept', 'ServerHello, 1-octet key_share': 'refuse',
}


#: The hellos whose leading vector's length disagrees with the body (#3490), or whose ``binders``
#: length it cuts (#3509), which unset and ``wireshark`` warn of and their own modules test.
MISMATCHED = frozenset({
    'ClientHello, client_shares past its octets', 'ClientHello, client_shares short of its entry',
    'ClientHello, identities past its octets', 'ServerHello, 2-octet key_share', 'ServerHello, 3-octet key_share',
    'ServerHello, a key past its octets', 'ClientHello, 2-octet pre_shared_key', 'ClientHello, 3-octet pre_shared_key',
    'ClientHello, half a binders length',
})


#: The hellos whose message the ``TLS 1.3`` column of the IANA ExtensionType registry does not list
#: for the type (RFC 9846 section 4.3), which #3528 reports, by case, and whether ``wireshark``
#: reads one on, as it does a body of no octets its ``case`` reads as empty.
UNLISTED = {
    'HelloRetryRequest, 0-octet pre_shared_key': True, 'HelloRetryRequest, 1-octet pre_shared_key': False,
    'HelloRetryRequest, server_name 00': False, 'HelloRetryRequest, server_name 01': False,
    'HelloRetryRequest, server_name ff': False,
}


def placed(value: 'Optional[str]', hello: str, *, dtls: bool = False) -> 'Optional[str]':
    """The pattern of the #3528 report of ``hello`` where ``value`` reports it, else :data:`None`:
    ``dpkt`` and Scapy read each on in TLS."""
    if hello not in UNLISTED or value in ('dpkt', 'scapy') and not dtls or value == 'wireshark' and UNLISTED[hello]:
        return None
    code = HELLOS[hello][0]
    where = f'hello_retry_request in {"DTLS" if dtls else "TLS"}'
    return rf'\[Extension {code}\] invalid placement: not specified for {where} 1\.3$'


def reports(value: 'Optional[str]', hello: str, *, dtls: bool = False) -> bool:
    """Whether ``value`` reports ``hello`` as too short for its first field (#3447), or a vector's
    length as disagreeing with it (#3490, #3509): a DTLS record under ``dpkt`` or ``scapy`` reads as
    unset."""
    if (hello not in SHORT and hello not in MISMATCHED) or (value == 'dpkt' and not dtls):
        return False
    return value != 'wireshark' or SHORT.get(hello) != 'accept'

#: The ``random`` of a ``HelloRetryRequest`` (RFC 9846 section 4.2.3).
HRR_RANDOM = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')


def vec(data: bytes, width: int = 2) -> bytes:
    """A TLS vector of ``data`` with a ``width``-octet length."""
    return len(data).to_bytes(width, 'big') + data


def ext(code: int, body: bytes) -> bytes:
    """An extension of type ``code``."""
    return code.to_bytes(2, 'big') + vec(body)


def handshake(msg_type: int, body: bytes) -> bytes:
    """A handshake message of ``msg_type``."""
    return bytes([msg_type]) + len(body).to_bytes(3, 'big') + body


def tls_record(*messages: bytes) -> bytes:
    """A TLS 1.2 ``handshake`` record of ``messages``."""
    return b'\x16\x03\x03' + vec(b''.join(messages))


def client_hello(*extensions: bytes) -> bytes:
    """A ``ClientHello`` offering TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.2) carrying ``extensions``."""
    return handshake(1, b'\x03\x03' + bytes(range(32)) + vec(b'', 1) + vec(b'\x13\x01') + vec(b'\x00', 1)
                     + vec(b''.join(extensions)))


def server_hello(*extensions: bytes, random: bytes = bytes(range(32, 64))) -> bytes:
    """A ``ServerHello`` of TLS_AES_128_GCM_SHA256 (RFC 9846 section 4.2.3) carrying ``extensions``."""
    return handshake(2, b'\x03\x03' + random + vec(b'', 1) + b'\x13\x01\x00' + vec(b''.join(extensions)))


def retry(*extensions: bytes) -> bytes:
    """A ``HelloRetryRequest`` carrying ``extensions``."""
    return server_hello(*extensions, random=HRR_RANDOM)


#: A ``supported_versions`` offering TLS 1.3, and one selecting it (RFC 9846 section 4.3.1).
OFFER = ext(43, vec(b'\x03\x04', 1))
SELECT = ext(43, b'\x03\x04')
#: An empty ``EncryptedExtensions``, and a record of it.
ENCRYPTED = handshake(8, vec(b''))
LATER = tls_record(ENCRYPTED)
#: An X25519 ``KeyShareEntry`` (RFC 7748 section 6.1), and one of the uncompressed secp256r1
#: generator, a point on its curve (SEC 2 section 2.4.2).
X25519 = b'\x00\x1d' + vec(bytes(range(32)))
P256 = b'\x00\x17' + vec(bytes.fromhex(
    '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296'
    '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'))


def client(extension: bytes) -> bytes:
    """A ``ClientHello`` offering TLS 1.3 and carrying ``extension`` last."""
    return client_hello(OFFER, extension)


def server(extension: bytes) -> bytes:
    """A ``ServerHello`` selecting TLS 1.3 and carrying ``extension`` last."""
    return server_hello(SELECT, extension)


def retried(extension: bytes) -> bytes:
    """A ``HelloRetryRequest`` selecting TLS 1.3 and carrying ``extension`` last."""
    return retry(SELECT, extension)


def _hellos() -> 'Iterator[tuple[str, tuple[int, bytes, Callable[[bytes], bytes], str, str, bool]]]':
    """Each hello of :data:`HELLOS`."""
    cut, short = 'length cut', 'shorter than 2 octets'
    for size in (0, 1):
        body = b'\x00'[:size]
        yield f'HelloRetryRequest, {size}-octet key_share', (
            51, body, retried, f'invalid selected_group: {short}', 'bytes', False)
        yield f'ClientHello, {size}-octet key_share', (
            51, body, client, f'invalid client_shares: {cut}', 'bytes', False)
        yield f'ClientHello, {size}-octet pre_shared_key', (
            41, body, client, f'invalid identities: {cut}', 'bytes', False)
        yield f'ServerHello, {size}-octet pre_shared_key', (
            41, body, server, f'invalid selected_identity: {short}', 'bytes', False)
        yield f'HelloRetryRequest, {size}-octet pre_shared_key', (
            41, body, retried, f'invalid selected_identity: {short}', 'bytes', False)
    yield 'TLS 1.2 ClientHello, empty key_share', (51, b'', client_hello, f'invalid client_shares: {cut}', 'bytes',
                                                   False)
    entries = {
        'a 1-octet KeyShareEntry': b'\x00\x01\x00',
        'a 3-octet KeyShareEntry after an X25519 one': vec(X25519 + b'\x00\x1d\x00'),
        'client_shares past its octets': b'\x00\x06\x00\x1d',
        'client_shares short of its entry': b'\x00\x02' + X25519,
    }
    for name, body in entries.items():
        yield f'ClientHello, {name}', (51, body, client, 'invalid KeyShareEntry: shorter than 4 octets', 'bytes',
                                       False)
    binders = {
        '2-octet pre_shared_key': b'\x00\x00',
        '3-octet pre_shared_key': b'\x00\x00\x00',
        'identities past its octets': b'\x00\x10' + bytes(6),
        'half a binders length': vec(vec(b'\x01') + bytes(4)) + b'\x00',
    }
    for name, body in binders.items():
        yield f'ClientHello, {name}', (41, body, client, f'invalid binders: {cut}', 'bytes', False)
    for size in (1, 2, 3):
        yield f'ServerHello, {size}-octet key_share', (
            51, b'\x00\x1d\x00'[:size], server, 'invalid server_share: shorter than 4 octets', 'bytes', False)
    for body in (b'\x00', b'\x01', b'\xff'):
        yield f'HelloRetryRequest, server_name {body.hex()}', (
            0, body, retried, 'invalid server_name_list: one octet', 'bytes', False)
    keys = {
        'ServerHello, a 1-octet X25519 key': (b'\x00\x1d\x00\x01\x00', server, 'KeyShareServerHello'),
        'ServerHello, a 2-octet secp256r1 key': (b'\x00\x17\x00\x02\x04\x00', server, 'KeyShareServerHello'),
        'ServerHello, a key past its octets': (b'\x00\x1d\x00\x20' + bytes(4), server, 'bytes'),
        'ClientHello, a 31-octet X25519 key': (vec(b'\x00\x1d' + vec(bytes(31))), client, 'KeyShareClientHello'),
        'ClientHello, a secp256r1 key off its curve': (vec(b'\x00\x17' + vec(b'\x04' + bytes(64))), client,
                                                       'KeyShareClientHello'),
        'ClientHello, a 55-octet X448 key': (vec(b'\x00\x1e' + vec(bytes(55))), client, 'KeyShareClientHello'),
        'ClientHello, a key past its octets': (b'\x00\x06\x00\x1d\x00\x20\x00\x00', client, 'bytes'),
    }
    for name, (body, make, model) in keys.items():
        yield name, (51, body, make, 'invalid key_exchange: not a public key of its group', model, True)


#: Each hello Scapy refuses, by case: the ``(type, body)`` it carries, the hello of it, the refusal
#: as :meth:`SSL._check_extension` words it, the data model unset reads the body as, and whether the
#: refusal is the key's, which Scapy imports through ``cryptography`` where it is installed.
HELLOS = dict(_hellos())


def cases(*, keys: bool = HAS_CRYPTOGRAPHY) -> 'Iterator[tuple[tuple[str, str], int, bytes, bytes, tuple[bytes, ...], str, str]]':  # pylint: disable=line-too-long
    """Each record of each hello, by ``(hello, record)``: the type, the body, the record, the messages
    before the hello in it, the refusal's pattern, and the data model unset reads it as, with the
    key's refusals where ``keys`` is set."""
    for hello, (code, body, make, refusal, model, key) in HELLOS.items():
        if key and not keys:
            continue
        message = make(ext(code, body))
        records = {
            'alone': (tls_record(message), ()),
            'a message after it': (tls_record(message, ENCRYPTED), ()),
            'a message before it': (tls_record(ENCRYPTED, message), (ENCRYPTED,)),
        }
        for name, (wire, before) in records.items():
            yield (hello, name), code, body, wire, before, rf'\[Extension {code}\] {refusal}$', model


#: Bodies of the same types that Scapy reads, by case: the type, the hello's record, the data model
#: it decodes as under ``scapy``, the classes Scapy reads the hello and the extension as, and the
#: octets Scapy keeps as the extension's payload.
CONTROLS = {
    'HelloRetryRequest, a selected_group': (
        51, tls_record(retried(ext(51, b'\x00\x1d'))), 'KeyShareHelloRetryRequest',
        ('TLS13HelloRetryRequest', 'TLS_Ext_KeyShare_HRR'), b''),
    'HelloRetryRequest, a 3-octet key_share': (
        51, tls_record(retried(ext(51, b'\x00\x1d\x00'))), 'bytes',
        ('TLS13HelloRetryRequest', 'TLS_Ext_KeyShare_HRR'), b'\x00'),
    'ClientHello, no client_shares': (
        51, tls_record(client(ext(51, b'\x00\x00'))), 'KeyShareClientHello', ('TLSClientHello', 'TLS_Ext_KeyShare_CH'),
        b''),
    'ClientHello, an X25519 and a secp256r1 share': (
        51, tls_record(client(ext(51, vec(X25519 + P256)))), 'KeyShareClientHello',
        ('TLSClientHello', 'TLS_Ext_KeyShare_CH'), b''),
    'ClientHello, an X448 share': (
        51, tls_record(client(ext(51, vec(b'\x00\x1e' + vec(bytes(range(56))))))), 'KeyShareClientHello',
        ('TLSClientHello', 'TLS_Ext_KeyShare_CH'), b''),
    'ClientHello, a signed_certificate_timestamp of one octet': (
        18, tls_record(client(ext(18, b'\x00'))), 'bytes', ('TLSClientHello', 'TLS_Ext_Unknown'), b''),
    'ClientHello, a 1-octet FFDHE key': (
        51, tls_record(client(ext(51, vec(b'\x01\x00' + vec(b'\x02'))))), 'KeyShareClientHello',
        ('TLSClientHello', 'TLS_Ext_KeyShare_CH'), b''),
    "ClientHello, an unknown group's key past its octets": (
        51, tls_record(client(ext(51, b'\x00\x06\x12\x34\x00\x20\x00\x00'))), 'bytes',
        ('TLSClientHello', 'TLS_Ext_KeyShare_CH'), b''),
    'ServerHello, an X25519 server_share': (
        51, tls_record(server(ext(51, X25519))), 'KeyShareServerHello', ('TLSServerHello', 'TLS_Ext_KeyShare_SH'), b''),
    'ServerHello, a secp256r1 server_share': (
        51, tls_record(server(ext(51, P256))), 'KeyShareServerHello', ('TLSServerHello', 'TLS_Ext_KeyShare_SH'), b''),
    "ServerHello, an unknown group's key past its octets": (
        51, tls_record(server(ext(51, b'\x12\x34\x00\x05\x00'))), 'bytes', ('TLSServerHello', 'TLS_Ext_KeyShare_SH'),
        b''),
    'ServerHello, a selected_identity': (
        41, tls_record(server(ext(41, b'\x00\x00'))), 'PreSharedKeyServerHello',
        ('TLSServerHello', 'TLS_Ext_PreSharedKey_SH'), b''),
    'ServerHello, a 3-octet pre_shared_key': (
        41, tls_record(server(ext(41, b'\x00\x00\x00'))), 'bytes', ('TLSServerHello', 'TLS_Ext_PreSharedKey_SH'),
        b'\x00'),
    'ClientHello, an OfferedPsks': (
        41, tls_record(client(ext(41, vec(vec(b'\x01') + bytes(4)) + vec(vec(bytes(32), 1))))), 'OfferedPsks',
        ('TLSClientHello', 'TLS_Ext_PreSharedKey_CH'), b''),
    'ClientHello, no identities and no binders': (
        41, tls_record(client(ext(41, bytes(4)))), 'OfferedPsks', ('TLSClientHello', 'TLS_Ext_PreSharedKey_CH'), b''),
    'HelloRetryRequest, no server_name_list': (
        0, tls_record(retried(ext(0, b''))), 'Empty', ('TLS13HelloRetryRequest', 'TLS_Ext_ServerName'), b''),
    'HelloRetryRequest, an empty server_name_list': (
        0, tls_record(retried(ext(0, b'\x00\x00'))), 'ServerNameList',
        ('TLS13HelloRetryRequest', 'TLS_Ext_ServerName'), b''),
}

#: The departure: a ``ClientHello`` repeating a group before a key Scapy cannot import, which Scapy
#: stops checking at. Octets after a ``ServerHello``'s ``KeyShareEntry`` are #3443's.
REPEATED = tls_record(client(ext(51, vec(X25519 + X25519 + b'\x00\x1d' + vec(bytes(31))))))

#: A TCP segment from port 50000 to 443 (RFC 9293 section 3.1), whose payload follows.
TCP_HEADER = b'\xc3\x50\x01\xbb' + bytes(8) + b'\x50\x18\xff\xff' + bytes(4)


def dtls_record(hello: str) -> bytes:
    """A DTLS 1.2 record of epoch 0 carrying the hello of ``hello``, as a DTLS one."""
    code, body, make = HELLOS[hello][:3]
    tls = make(ext(code, body))
    msg_type, fields = tls[0], b'\xfe\xfd' + tls[6:]
    if msg_type == 1:  # a ClientHello's empty cookie (RFC 6347 section 4.2.1)
        fields = fields[:35] + vec(b'', 1) + fields[35:]
    message = bytes([msg_type]) + len(fields).to_bytes(3, 'big') + bytes(5) + len(fields).to_bytes(3, 'big')
    return b'\x16\xfe\xfd' + bytes(8) + vec(message + fields)


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def blocked(name: str) -> 'Iterator[None]':
    """Make importing the module ``name`` fail, restoring :data:`sys.modules` by that key alone."""
    import sys

    saved = sys.modules.get(name)
    sys.modules[name] = None  # type: ignore[assignment]
    try:
        yield
    finally:
        if saved is None:
            del sys.modules[name]
        else:
            sys.modules[name] = saved


@contextlib.contextmanager
def warned() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues."""
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


class _Case(unittest.TestCase):
    """Shared checks."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @staticmethod
    def fields(info: 'Any') -> 'dict[str, Any]':
        """Construction keywords for a record parsed as ``info``."""
        keys = ('content_type', 'version', 'epoch', 'sequence_number', 'content')
        return {key: info[key] for key in keys if key in info}

    @staticmethod
    def data(info: 'Any', code: int) -> 'Any':
        """The body of the extension of type ``code`` that the hello ``info`` holds carries."""
        from pcapkit.protocols.application.ssl.data import ClientHello, ServerHello

        hello, = (message.body for message in info.content if isinstance(message.body, (ClientHello, ServerHello)))
        data, = (extension.data for extension in hello.extensions if int(extension.type) == code)
        return data

    def placement(self, proto: 'Any', wire: bytes, pattern: str) -> 'Any':
        """Parse ``wire`` reporting its placement alone (#3528), rebuild it exactly with that, and
        refuse a construction; return the parsed layer."""
        from pcapkit.utilities.exceptions import ProtocolError

        with warned() as messages:
            parsed = proto(wire, len(wire))
        self.assertEqual(len(messages), 1, messages)
        self.assertRegex(messages[0], pattern)
        with warned() as again:
            self.assertEqual(proto.from_data(parsed.info).data, wire)
        self.assertEqual(again, messages)
        with self.assertRaisesRegex(ProtocolError, pattern):
            proto.from_fields(**self.fields(parsed.info))
        return parsed

    def segment(self, payload: bytes) -> 'tuple[Any, list[str]]':
        """``payload`` after :data:`TCP_HEADER`, parsed and rebuilt exactly, and what the parse reported."""
        from pcapkit.protocols.transport.tcp.protocol import TCP

        wire = TCP_HEADER + payload
        with reported() as messages:
            parsed = TCP(wire, len(wire))
        self.assertEqual(TCP.from_data(parsed.info).data, wire)
        return parsed, messages


class ScapyTests(_Case):
    """Under ``scapy``, each TLS hello is refused."""

    def test_a_record_read_on_its_own_is_refused(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for case, _, _, wire, _, pattern, _ in cases():
            with self.subTest(case=case), mimic('scapy'), warned() as messages:
                with self.assertRaisesRegex(ProtocolError, pattern):
                    TLS(wire, len(wire))
            self.assertEqual(messages, [])

    def test_a_segment_reads_as_raw_from_the_record_on(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for case, _, _, wire, _, pattern, _ in cases():
            for before, after in ((b'', b''), (b'', LATER), (LATER, b''), (LATER, LATER)):
                with self.subTest(case=case, before=bool(before), after=bool(after)), mimic('scapy'):
                    parsed, messages = self.segment(before + wire + after)
                    self.assertEqual(messages, [])
                    self.assertEqual(str(parsed.protochain), 'TCP:TLS 1.2:Raw' if before else 'TCP:Raw')
                    raw = parsed.payload.payload if before else parsed.payload
                    self.assertIsInstance(raw, Raw)
                    self.assertEqual(raw.data, wire + after)
                    self.assertRegex(raw.info.error, pattern)

    def test_a_rebuild_of_one_parsed_unset_warns_once(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, _, _, wire, _, pattern, _ in cases():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(case=case), mimic('scapy'), warned() as messages:
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(len(messages), 1, messages)
            self.assertRegex(messages[0], r'^TLS 1\.[23]: ' + pattern)

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        for case, _, _, wire, _, pattern, _ in cases():
            with mimic(None):
                parsed = TLS(wire, len(wire))
            with self.subTest(case=case), mimic('scapy'), self.assertRaisesRegex(ProtocolError, pattern):
                TLS.from_fields(**self.fields(parsed.info))

    def test_a_fresh_construction_is_refused_by_enum_or_int(self) -> None:
        """A hello built from data models, its types given as members or as codes."""
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import (ClientHello, Extension, Handshake, KeyShareClientHello,
                                                            KeyShareEntry, ServerHello)
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        def made(code: 'Any', body: 'Any', msg_type: 'Any', random: bytes) -> 'dict[str, Any]':
            if int(msg_type) == 1:
                hello = ClientHello(version=0x0303, random=random, session_id=b'', cookie=None,
                                    cipher_suites=(0x1301,), compression_methods=(0,),
                                    extensions=(Extension(type=code, data=body),))  # type: Any
            else:
                hello = ServerHello(version=0x0303, random=random, session_id=b'', cipher_suite=0x1301,
                                    compression_method=0, extensions=(Extension(type=code, data=body),))
            content = (Handshake(msg_type=msg_type, length=0, body=hello),)
            return {'content_type': 22, 'version': 0x0303, 'content': content}

        builds = {
            'HelloRetryRequest, 1-octet key_share': (51, b'\x00', 2, HRR_RANDOM,
                                                     'invalid selected_group: shorter than 2 octets'),
            'ClientHello, empty key_share': (51, b'', 1, bytes(range(32)), 'invalid client_shares: length cut'),
            'ClientHello, a 1-octet KeyShareEntry': (51, b'\x00\x01\x00', 1, bytes(range(32)),
                                                     'invalid KeyShareEntry: shorter than 4 octets'),
            'ClientHello, 2-octet pre_shared_key': (41, b'\x00\x00', 1, bytes(range(32)),
                                                    'invalid binders: length cut'),
            'ServerHello, 1-octet pre_shared_key': (41, b'\x00', 2, bytes(range(32, 64)),
                                                    'invalid selected_identity: shorter than 2 octets'),
            'ServerHello, 3-octet key_share': (51, b'\x00\x1d\x00', 2, bytes(range(32, 64)),
                                               'invalid server_share: shorter than 4 octets'),
            'HelloRetryRequest, server_name 01': (0, b'\x01', 2, HRR_RANDOM, 'invalid server_name_list: one octet'),
        }  # type: dict[str, tuple[int, Any, int, bytes, str]]
        if HAS_CRYPTOGRAPHY:
            builds['ClientHello, a 31-octet X25519 key'] = (
                51, KeyShareClientHello(client_shares=(KeyShareEntry(group=0x1d, key_exchange=bytes(31)),)), 1,
                bytes(range(32)), 'invalid key_exchange: not a public key of its group')
        for name, (code, body, msg_type, random, refusal) in builds.items():
            for typed in (False, True):
                ext_type = ExtensionType(code) if typed else code
                hs_type = HandshakeType(msg_type) if typed else msg_type
                fields = made(ext_type, body, hs_type, random)
                with self.subTest(case=name, typed=typed):
                    with mimic('scapy'), self.assertRaisesRegex(ProtocolError, rf'\[Extension {code}\] {refusal}$'):
                        TLS.from_fields(**fields)
                    # NOTE: unset refuses a body too short for its first field (#3447); dpkt builds each.
                    with mimic('dpkt'), reported() as messages:
                        built = TLS.from_fields(**fields).data
                        self.assertEqual(self.data(TLS(built, len(built)).info, code), body)
                    self.assertEqual(messages, [])

    def test_without_cryptography_a_key_reads_on(self) -> None:
        """Without ``cryptography`` the key check is skipped, a conservative choice: Scapy then dissects
        no TLS record at all, failing on the ``HMAC`` it lacks, so no reading is there to follow."""
        from pcapkit.protocols.application.ssl import protocol
        from pcapkit.protocols.application.tls.protocol import TLS

        for case, code, body, wire, _, _, model in cases(keys=True):
            if not HELLOS[case[0]][5] or case[1] != 'alone':
                continue
            with self.subTest(case=case), mimic('scapy'), mock.patch.object(protocol, '_CRYPTO', NotImplemented), \
                    blocked('cryptography.exceptions'), reported() as messages:
                parsed = TLS(wire, len(wire))
                data = self.data(parsed.info, code)
                self.assertEqual(data if model == 'bytes' else type(data).__name__, body if model == 'bytes' else model)
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
            self.assertEqual(messages, [])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, 'cryptography not installed')
    def test_the_private_curve_table_holds(self) -> None:
        """``_scapy_imports`` reads ``cryptography``'s private ``ec._CURVE_TYPES``, as Scapy does, so a
        rename would refuse every such key; the curves a release ships vary, and a name it lacks fails
        Scapy's lookup too."""
        from cryptography.hazmat.primitives.asymmetric import ec

        from pcapkit.protocols.application.ssl import protocol
        from pcapkit.protocols.application.ssl.const import _SCAPY_CURVE_NAMES

        table = getattr(ec, '_CURVE_TYPES', None)
        self.assertIsInstance(table, dict)
        held = {name for name in _SCAPY_CURVE_NAMES.values() if name in table}
        self.assertLessEqual({'secp256r1', 'secp384r1', 'secp521r1'}, held)
        for name in held:
            with self.subTest(name=name):
                curve = table[name]
                self.assertIsInstance(curve() if isinstance(curve, type) else curve, ec.EllipticCurve)
        self.assertTrue(protocol._scapy_imports(0x17, P256[4:]))  # pylint: disable=protected-access

    def test_a_backend_lacking_a_curve(self) -> None:
        """An X25519 or X448 key reads on, as Scapy's ``crypto_valid_advanced`` skips its import there,
        and another curve's is refused, as its import raises."""
        import types

        from pcapkit.protocols.application.ssl import protocol

        class Unsupported(Exception):
            """The backend's refusal."""

        def refuse(*args: 'Any') -> 'Any':
            raise Unsupported(args)

        key = types.SimpleNamespace(from_public_bytes=refuse, from_encoded_point=refuse)
        fake = types.SimpleNamespace(x25519=types.SimpleNamespace(X25519PublicKey=key),
                                     x448=types.SimpleNamespace(X448PublicKey=key),
                                     ec=types.SimpleNamespace(EllipticCurvePublicKey=key,
                                                              _CURVE_TYPES={'secp256r1': object}),
                                     unsupported=Unsupported)
        with mock.patch.object(protocol, '_CRYPTO', fake):
            self.assertTrue(protocol._scapy_imports(0x1d, bytes(31)))  # pylint: disable=protected-access
            self.assertTrue(protocol._scapy_imports(0x1e, bytes(55)))  # pylint: disable=protected-access
            self.assertFalse(protocol._scapy_imports(0x17, bytes(65)))  # pylint: disable=protected-access
            self.assertTrue(protocol._scapy_imports(0x0100, b''))  # pylint: disable=protected-access

    def test_a_key_share_in_another_message_is_refused(self) -> None:
        """Scapy fails on the message, not the octets, there, a placement TLS 1.3 does not list,
        which is refused (#3528)."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        refusal = r'\[Extension 51\] invalid placement: not specified for encrypted_extensions in TLS 1\.3$'
        for body in (b'\x00', X25519):
            wire = tls_record(handshake(8, vec(ext(51, body))))
            with self.subTest(body=body.hex()), mimic('scapy'), warned() as messages:
                with self.assertRaisesRegex(ProtocolError, refusal):
                    TLS(wire, len(wire))
            self.assertEqual(messages, [])

    def test_the_bodies_scapy_reads_are_the_controls(self) -> None:
        from pcapkit.protocols.application.tls.protocol import TLS

        for name, (code, wire, model, _, _) in CONTROLS.items():
            with self.subTest(case=name), mimic('scapy'), reported() as messages:
                parsed = TLS(wire, len(wire))
                self.assertEqual(type(self.data(parsed.info, code)).__name__, model)
                self.assertEqual(TLS.from_data(parsed.info).data, wire)
                self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
            self.assertEqual(messages, [])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, 'cryptography not installed')
    def test_the_departure(self) -> None:
        """A repeated group is checked on past."""
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('scapy'), self.assertRaisesRegex(ProtocolError, r'invalid key_exchange: not a public key'):
            TLS(REPEATED, len(REPEATED))

    def test_a_dtls_record_reads_as_unset(self) -> None:
        from pcapkit.protocols.application.dtls.protocol import DTLS

        for hello, (code, *_) in HELLOS.items():
            wire = dtls_record(hello)
            for value in (*OTHERS, 'scapy'):
                if reports(value, hello, dtls=True):
                    continue
                pattern = placed(value, hello, dtls=True)
                with self.subTest(case=hello, mimic=value), mimic(value):
                    if pattern is not None:
                        self.placement(DTLS, wire, pattern)
                        continue
                    with reported() as messages:
                        parsed = DTLS(wire, len(wire))
                        self.assertEqual(DTLS.from_data(parsed.info).data, wire)
                        self.assertEqual(DTLS.from_fields(**self.fields(parsed.info)).data, wire)
                        if value == 'scapy':
                            with mimic(None):
                                unset = DTLS(wire, len(wire))
                            self.assertEqual(self.data(parsed.info, code), self.data(unset.info, code))
                    self.assertEqual(messages, [])


class OtherValueTests(_Case):
    """Unset, ``wireshark`` and ``dpkt`` read each hello on, silently, but those of :data:`SHORT`
    and :data:`MISMATCHED`."""

    def check(self, value: 'Optional[str]', hello: str, data: 'Any', body: bytes, model: str) -> None:
        """``data`` is ``body`` as ``value`` reads it: as its octets, or decoded as ``model``.
        Wireshark's ``case`` for ``pre_shared_key`` reads an empty one in a ``HelloRetryRequest``
        as empty."""
        from pcapkit.protocols.application.ssl.data import Empty

        if value == 'wireshark' and hello == 'HelloRetryRequest, 0-octet pre_shared_key':
            self.assertEqual(data, Empty())
        elif model == 'bytes':
            self.assertEqual(data, body)
        else:
            self.assertEqual(type(data).__name__, model)

    def test_each_reads_rebuilds_and_builds_it(self) -> None:
        """Those TLS 1.3 does not list in their message report that alone, and are refused on a
        construction (#3528)."""
        from pcapkit.protocols.application.tls.protocol import TLS

        for (hello, name), code, body, wire, _, _, model in cases(keys=True):
            for value in OTHERS:
                if reports(value, hello):
                    continue
                pattern = placed(value, hello)
                with self.subTest(case=(hello, name), mimic=value), mimic(value):
                    if pattern is not None:
                        parsed = self.placement(TLS, wire, pattern)
                        self.check(value, hello, self.data(parsed.info, code), body, model)
                        continue
                    with reported() as messages:
                        parsed = TLS(wire, len(wire))
                        self.check(value, hello, self.data(parsed.info, code), body, model)
                        self.assertEqual(TLS.from_data(parsed.info).data, wire)
                        self.assertEqual(TLS.from_fields(**self.fields(parsed.info)).data, wire)
                    self.assertEqual(messages, [])

    def test_a_segment_reads_on(self) -> None:
        for (hello, name), code, body, wire, _, _, model in cases(keys=True):
            for value in OTHERS:
                if reports(value, hello):
                    continue
                pattern = placed(value, hello)
                with self.subTest(case=(hello, name), mimic=value), mimic(value):
                    parsed, messages = self.segment(wire + LATER)
                    # NOTE: The placement is logged and warned of, once each.
                    self.assertEqual([item.split(': ', 1)[0] for item in messages],
                                     [] if pattern is None else ['logged', 'warned'], messages)
                    for item in messages:
                        self.assertRegex(item, pattern)
                    chain = str(parsed.protochain).split(':')
                    self.assertEqual((chain[0], chain[-1], len(chain)), ('TCP', 'TLS 1.2', 3))
                    self.check(value, hello, self.data(parsed.payload.info, code), body, model)


class _Collect(logging.Handler):
    """Collect the records of any level."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


@unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy itself reads each case as the mimic does, and logs nothing of it but a repeated group."""

    def setUp(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.config import conf
            from scapy.layers.tls import record  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)
        if not conf.crypto_valid:  # Scapy then dissects no TLS record, failing on the HMAC it lacks
            self.skipTest('cryptography not installed')
        self.handler = _Collect()
        logger = logging.getLogger('scapy')
        logger.addHandler(self.handler)
        self.addCleanup(logger.removeHandler, self.handler)
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.DEBUG)

    @staticmethod
    def offered() -> 'Any':
        """A fresh session after a ``ClientHello`` offering TLS 1.3, as before a ``HelloRetryRequest``."""
        from scapy.layers.tls.record import TLS
        from scapy.layers.tls.session import tlsSession

        return TLS(tls_record(client_hello(OFFER, ext(51, vec(b'')))), tls_session=tlsSession()).tls_session

    def test_the_hello_and_the_rest_of_its_record_are_raw(self) -> None:
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for case, _, _, wire, before, _, _ in cases(keys=True):
            for session in (False, True):
                with self.subTest(case=case, offered=session):
                    messages = (TLS(wire, tls_session=self.offered()) if session else TLS(wire)).msg
                    self.assertEqual([type(message).__name__ for message in messages[:-1]],
                                     ['TLSEncryptedExtensions'] * len(before))
                    self.assertIs(type(messages[-1]), Raw)
                    self.assertEqual(messages[-1].load.hex(), wire[5 + sum(map(len, before)):].hex())
        self.assertEqual(self.handler.records, [])

    def test_a_record_after_it_reads_on(self) -> None:
        from scapy.layers.tls.handshake import TLSEncryptedExtensions
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for (hello, name), _, _, wire, _, _, _ in cases(keys=True):
            if name != 'alone':
                continue
            with self.subTest(case=hello):
                first = TLS(wire + LATER)
                self.assertEqual([type(message) for message in first.msg], [Raw])
                self.assertEqual([type(message) for message in first.payload.msg], [TLSEncryptedExtensions])
        self.assertEqual(self.handler.records, [])

    def test_the_bodies_scapy_reads_are_the_controls(self) -> None:
        from scapy.layers.tls.record import TLS

        for name, (_, wire, _, expected, payload) in CONTROLS.items():
            with self.subTest(case=name):
                session = self.offered() if name.startswith('HelloRetryRequest') else None
                hello, = (TLS(wire, tls_session=session) if session else TLS(wire)).msg
                self.assertEqual((type(hello).__name__, type(hello.ext[-1]).__name__), expected)
                self.assertEqual(bytes(hello.ext[-1].payload), payload)
        self.assertEqual(self.handler.records, [])

    def test_a_key_share_in_another_message_fails_the_lookup(self) -> None:
        """``_ExtensionsField.m2i`` reads a ``random_bytes`` an ``EncryptedExtensions`` lacks,
        whatever the octets, which the mimic refuses (#3528)."""
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        for body in (b'\x00', X25519):
            with self.subTest(body=body.hex()):
                message, = TLS(tls_record(handshake(8, vec(ext(51, body))))).msg
                self.assertIs(type(message), Raw)
        self.assertEqual(self.handler.records, [])

    def test_the_curve_names_are_scapys(self) -> None:
        from scapy.layers.tls.crypto.groups import _tls_named_curves

        from pcapkit.protocols.application.ssl.const import _SCAPY_CURVE_NAMES, _SCAPY_CURVES

        self.assertEqual(_SCAPY_CURVE_NAMES, _tls_named_curves)
        self.assertEqual(_SCAPY_CURVES, frozenset(_tls_named_curves))

    def test_a_hello_retry_request_with_no_client_hello_first_is_a_server_hello(self) -> None:
        """The departure: with no ``ClientHello`` offering TLS 1.3 first, a lone ``selected_group`` fails."""
        from scapy.layers.tls.handshake import TLSServerHello
        from scapy.layers.tls.record import TLS
        from scapy.packet import Raw

        wire = CONTROLS['HelloRetryRequest, a selected_group'][1]
        self.assertEqual([type(message) for message in TLS(wire).msg], [Raw])
        hello, = TLS(CONTROLS['HelloRetryRequest, no server_name_list'][1]).msg
        self.assertIs(type(hello), TLSServerHello)
        self.assertEqual(len(hello.random_bytes), 28)
        self.assertEqual(self.handler.records, [])

    def test_the_departure(self) -> None:
        """Scapy stops checking shares at a repeated group, logging it."""
        from scapy.layers.tls.handshake import TLSClientHello
        from scapy.layers.tls.record import TLS

        self.assertEqual([type(message) for message in TLS(REPEATED).msg], [TLSClientHello])
        self.assertEqual([record.getMessage().split(' [')[0] for record in self.handler.records],
                         ['TLS: group 29 used twice in the same ClientHello'])


if __name__ == '__main__':
    unittest.main()
