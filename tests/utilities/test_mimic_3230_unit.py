# -*- coding: utf-8 -*-
"""Mimic mode, :data:`pcapkit.utilities.config.MIMIC` (GitHub issues #3224 and #3230).

Each site where an engine departs from an RFC that pcapkit honours follows the RFC with
the variable unset, and the engine it names otherwise:

* SCTP reassembly stops at an unrecognized chunk type whose top bits are 00 or 01
  (RFC 9260, section 3.2); ``wireshark`` and ``dpkt`` read every chunk, as Wireshark's
  ``dissect_sctp_chunks`` and dpkt's ``SCTP.unpack`` do (#3214), and ``scapy`` stops at
  any type Scapy has no class for, as ``scapy/layers/sctp.py`` does;
* IPv6 reassembly reassembles an atomic fragment in isolation (RFC 6946, section 4);
  ``wireshark`` ignores it as Wireshark's ``dissect_fraghdr`` does, and ``scapy`` has it
  join the buffer its BUFID names, as Scapy's ``defragment6`` does, abandoning it as an
  overlap where it ends the datagram before a fragment already merged (#3257);
* IPv4 and IPv6 reassembly abandon a buffer 60 seconds after its first fragment
  (RFC 1122, section 3.3.2; RFC 8200, section 4.5), and under ``wireshark`` and
  ``scapy`` never, as Wireshark's ``fragment_add_check`` and Scapy's ``_defrag_ip_pkt``
  and ``defragment6`` abandon none (#3257), unless the caller gives a timeout;
* TLS keeps a ``connection_id`` extension's octets, a DTLS-only type (RFC 9146,
  section 10.2), and ``wireshark`` decodes it as Wireshark's
  ``ssl_dissect_hnd_hello_ext_connection_id`` does;
* POP3 warns of a status line over 512 octets and a command line over 255 on a parse and
  refuses them on a construction (RFC 2449, section 4; #3269), and ``wireshark`` reads and
  builds them silently, as Wireshark's ``dissect_pop`` does.

``dpkt`` leaves every site here but SCTP's on its RFC, ``scapy`` every site but SCTP's
and IP reassembly's, and an unknown value every site, with a warning. A whole IPv4
datagram's site is pinned under #3231, and #3257's sites through an extraction too.
Every case builds its octets in memory and reads no capture. The value is patched
where the readers look it up, as ``config.MIMIC``.

"""
from __future__ import annotations

import contextlib
import importlib
import importlib.util
import io
import math
import os
import struct
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a process variable's switches, pure Python on every interpreter;
#: each site's own module carries its round trips on every leg.
__tier__ = 'LATEST'

HAS_DPKT = importlib.util.find_spec('dpkt') is not None
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Each value of the variable, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: The chunk types Scapy 2.8.0 dissects with a class of their own, written out rather
#: than read back, so a changed set fails.
SCAPY_CHUNKS = frozenset({0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 15, 64, 128, 130, 132,
                          192, 193, 194})

#: The direction the SCTP chunks below travel, and its verification tag.
SRC, DST = ip_address('192.0.2.1'), ip_address('198.51.100.1')
SPORT, DPORT, VTAG = 2905, 38412, 0x1234ABCD


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


def data(tsn: int, payload: bytes, *, B: bool = False, E: bool = False) -> bytes:  # pylint: disable=invalid-name
    """A DATA chunk (RFC 9260, section 3.3.1) on stream 1 with SSN 7 and PPID 60, padded."""
    chunk = struct.pack('!BBHIHHI', 0, (B << 1) | E, 16 + len(payload), tsn, 1, 7, 60) + payload
    return chunk + bytes(-len(chunk) % 4)


def chunk(kind: int) -> bytes:
    """A chunk of type ``kind`` with no value (RFC 9260, section 3.2)."""
    return struct.pack('!BBH', kind, 0, 4)


def sctp_frame(*chunks: bytes) -> bytes:
    """An Ethernet frame of an IPv4 datagram carrying SCTP, its checksums left zero."""
    packet = struct.pack('!HHII', SPORT, DPORT, VTAG, 0) + b''.join(chunks)
    datagram = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(packet), 1, 0, 64, 132, 0,
                           SRC.packed, DST.packed) + packet
    return b'\xbb' * 6 + b'\xaa' * 6 + b'\x08\x00' + datagram


def pcap(frame: bytes) -> bytes:
    """A microsecond little-endian Ethernet PCAP holding ``frame``."""
    return (struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 0xFFFF, 1)
            + struct.pack('<IIII', 1500000000, 0, len(frame), len(frame)) + frame)


def tsns(records: 'Any') -> 'Optional[list[int]]':
    return None if records is None else [record.tsn for record in records]


#: An unrecognized chunk type whose top bits are 00, reserved for IETF extensions,
#: between two DATA fragments.
RESERVED = sctp_frame(data(1, b'abcd', B=True), chunk(0x3F), data(2, b'efgh', E=True))

#: A chunk type whose top bits are 10, reserved for IETF extensions, which RFC 9260
#: section 3.2 skips and Scapy has no class for, between two DATA fragments.
SKIPPED = sctp_frame(data(1, b'abcd', B=True), chunk(0xBF), data(2, b'efgh', E=True))

#: The TSNs each value reads of :data:`RESERVED` and :data:`SKIPPED`.
SCTP_EXPECTED = {
    None: ([1], [1, 2]),
    'wireshark': ([1, 2], [1, 2]),
    'dpkt': ([1, 2], [1, 2]),
    'scapy': ([1], [1]),
}


def default_tsns(frame: bytes) -> 'Optional[list[int]]':
    """The TSNs the default engine's adapter reads of ``frame``."""
    from pcapkit import extract
    from pcapkit.toolkit.pcap import sctp_reassembly

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        extractor = extract(fin=io.BytesIO(pcap(frame)), store=True)
    try:
        return tsns(sctp_reassembly(extractor.frame[0]))
    finally:
        close_extractor(extractor)


class SCTPStopTests(unittest.TestCase):
    """:func:`pcapkit.toolkit.pcap._sctp_stops`, which every engine's SCTP adapter reads."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_an_unrecognized_00_or_01_type_stops_the_chunks(self) -> None:
        from pcapkit.toolkit.pcap import _sctp_stops

        with mimic(None):
            self.assertTrue(_sctp_stops(0x3F) and _sctp_stops(0x7F))
            # NOTE: a type whose top bit is set is skipped rather than stopping.
            self.assertFalse(_sctp_stops(0xBF) or _sctp_stops(0xFF))
            self.assertEqual((default_tsns(RESERVED), default_tsns(SKIPPED)), SCTP_EXPECTED[None])

    def test_wireshark_and_dpkt_read_every_chunk(self) -> None:
        from pcapkit.toolkit.pcap import _sctp_stops

        for value in ('wireshark', 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                self.assertEqual([code for code in range(256) if _sctp_stops(code)], [])
                self.assertEqual((default_tsns(RESERVED), default_tsns(SKIPPED)), SCTP_EXPECTED[value])

    def test_scapy_stops_at_a_type_scapy_has_no_class_for(self) -> None:
        from pcapkit.toolkit.pcap import _sctp_stops

        with mimic('scapy'):
            self.assertEqual({code for code in range(256) if not _sctp_stops(code)}, SCAPY_CHUNKS)
            self.assertEqual((default_tsns(RESERVED), default_tsns(SKIPPED)), SCTP_EXPECTED['scapy'])

    @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
    def test_the_dpkt_adapter_follows_the_value(self) -> None:
        import dpkt

        from pcapkit.toolkit.dpkt import attach_buffer, sctp_reassembly

        for value in VALUES:
            got = []
            with self.subTest(mimic=value), mimic(value):
                for frame in (RESERVED, SKIPPED):
                    packet = dpkt.ethernet.Ethernet(frame)
                    attach_buffer(packet, frame)
                    got.append(tsns(sctp_reassembly(packet, 1.0, count=1)))
                self.assertEqual(tuple(got), SCTP_EXPECTED[value])

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_scapy_adapter_agrees_under_scapy(self) -> None:
        # NOTE: importing the layers binds them to Ethernet and IP, as the engine's ``scapy.all`` does.
        import scapy.layers.inet  # pylint: disable=unused-import
        import scapy.layers.sctp  # pylint: disable=unused-import
        from scapy.layers.l2 import Ether

        from pcapkit.toolkit.scapy import sctp_reassembly

        # NOTE: Scapy reads no chunk past one it has no class for, whatever the value.
        with mimic('scapy'):
            got = tuple(tsns(sctp_reassembly(Ether(frame), count=1)) for frame in (RESERVED, SKIPPED))
            self.assertEqual(got, SCTP_EXPECTED['scapy'])

    def test_the_set_is_scapy_2_8_0s(self) -> None:
        from pcapkit.toolkit.pcap import _SCAPY_SCTP_CHUNKS

        self.assertEqual(_SCAPY_SCTP_CHUNKS, SCAPY_CHUNKS)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        import scapy
        from scapy.config import conf
        from scapy.layers.sctp import SCTP

        from pcapkit.toolkit.pcap import _SCAPY_SCTP_CHUNKS

        # NOTE: Scapy is only floored, so a release dissecting another set skips here rather than
        # failing every pull request, as test_pyshark_encap_map.py's RealSweepTests skips off 4.6.9.
        known = {code for code in range(256)
                 if SCTP().default_payload_class(chunk(code)) is not conf.raw_layer}
        if known != _SCAPY_SCTP_CHUNKS:
            self.skipTest(f'Scapy {scapy.__version__} dissects SCTP chunk types {sorted(known)}, adding '
                          f'{sorted(known - _SCAPY_SCTP_CHUNKS)} and dropping {sorted(_SCAPY_SCTP_CHUNKS - known)}; '
                          'refresh _SCAPY_SCTP_CHUNKS in pcapkit/toolkit/pcap.py and its version (#3230)')


def fragment(*, v6: bool, num: int, fo: int, mf: bool, payload: bytes, timestamp: float) -> 'Any':
    """A fragment of the one BUFID every case shares."""
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.foundation.reassembly.ip.data import Packet

    if v6:
        src, dst, ihl = ip_address('2001:db8::1'), ip_address('2001:db8::2'), 40
    else:
        src, dst, ihl = ip_address('192.0.2.1'), ip_address('192.0.2.2'), 20
    header = b'H' * ihl
    if v6:
        # NOTE: the Payload Length declares the Fragment header and the payload whole,
        # as PCAPKIT_MIMIC=wireshark reads it to see a cut (#3288).
        header = header[:4] + (8 + len(payload)).to_bytes(2, 'big') + header[6:]
    return Packet((src, dst, 9, TransType.UDP), num, fo, ihl, mf, ihl + len(payload),
                  header, bytearray(payload), timestamp)


def reassemble(v6: bool, packets: 'list[Any]', **kwargs: 'Any') -> 'tuple[Any, list[Any]]':
    """The IPv4 or IPv6 reassembler fed ``packets``, and its datagrams' indices and completions."""
    from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
    from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

    reasm = (IPv6 if v6 else IPv4)(**kwargs)
    for packet in packets:
        reasm(packet)
    return reasm, [(datagram.index, datagram.completed) for datagram in reasm.datagram]


def atomic(case: 'unittest.TestCase', v6: bool) -> 'list[Any]':
    """What reassembly reports of an atomic fragment beside a fragmented datagram."""
    reasm, got = reassemble(v6, [fragment(v6=v6, num=1, fo=0, mf=True, payload=b'A' * 16, timestamp=1.0),
                                 fragment(v6=v6, num=2, fo=0, mf=False, payload=b'B' * 16, timestamp=2.0),
                                 fragment(v6=v6, num=3, fo=16, mf=False, payload=b'C' * 16, timestamp=3.0)])
    case.assertEqual(reasm._buffer, {})  # pylint: disable=protected-access
    return got


def expiry(v6: bool, **kwargs: 'Any') -> 'tuple[float, list[Any]]':
    """The timeout, and what reassembly reports of a datagram whose fragments are 61 seconds apart."""
    reasm, got = reassemble(v6, [fragment(v6=v6, num=1, fo=0, mf=True, payload=b'A' * 16, timestamp=1000.0),
                                 fragment(v6=v6, num=2, fo=16, mf=False, payload=b'C' * 16, timestamp=1061.0)],
                            **kwargs)
    return reasm.timeout, got


class IPReassemblyTests(unittest.TestCase):
    """IPv6's atomic fragment and the IPv4 and IPv6 reassembly timeout."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_wireshark_ignores_an_atomic_fragment(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        fragmented = [((1, 3), Completion.COMPLETE)]
        for value in (None, 'wireshark', 'dpkt'):
            with self.subTest(mimic=value), mimic(value):
                # NOTE: RFC 6946 section 4 reports the atomic fragment alone.
                isolated = [((2,), Completion.COMPLETE)] if value != 'wireshark' else []
                self.assertEqual(atomic(self, True), isolated + fragmented)

    def test_scapy_joins_an_atomic_fragment_to_its_buffer(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        # NOTE: frame 2 overlaps no octet of frame 1, and its M clear would end the datagram before it.
        packets = [fragment(v6=True, num=1, fo=16, mf=False, payload=b'C' * 16, timestamp=1.0),
                   fragment(v6=True, num=2, fo=0, mf=False, payload=b'B' * 16, timestamp=2.0)]
        for value in VALUES:
            for strict in (True, False):
                with self.subTest(mimic=value, strict=strict), mimic(value):
                    reasm, _ = reassemble(True, packets, strict=strict)
                    held = list(reasm._buffer)  # pylint: disable=protected-access
                    if value != 'scapy':
                        self.assertEqual(held, [packets[0].bufid])
                        continue
                    # joined, it ends the datagram no sooner than frame 1, so the two complete it (#3306)
                    datagram, = reasm.datagram
                    self.assertEqual((held, datagram.index, datagram.completed), ([], (1, 2), Completion.COMPLETE))
                    self.assertEqual(datagram.payload, b'B' * 16 + b'C' * 16)

    def test_wireshark_and_scapy_lift_the_timeout(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion

        expired = (60.0, [((2,), Completion.PARTIAL), ((1,), Completion.TIMEOUT)])
        for value in VALUES:
            for v6 in (False, True):
                with self.subTest(mimic=value, v6=v6), mimic(value):
                    lifted = (math.inf, [((1, 2), Completion.COMPLETE)])
                    self.assertEqual(expiry(v6), lifted if value in ('wireshark', 'scapy') else expired)
                    if value == 'scapy' and not v6:
                        # NOTE: ``_defrag_ip_pkt`` drops frame 2's buffer, a gap below its tail (#3306).
                        self.assertEqual(expiry(v6, timeout=60.0),
                                         (60.0, [((1,), Completion.TIMEOUT), ((2,), Completion.OVERLAP)]))
                        continue
                    self.assertEqual(expiry(v6, timeout=60.0), expired)


def _ext(code: int, body: bytes) -> bytes:
    return code.to_bytes(2, 'big') + len(body).to_bytes(2, 'big') + body


def _vec(body: bytes, width: int = 2) -> bytes:
    return len(body).to_bytes(width, 'big') + body


def _hello(msg_type: int, *extensions: bytes) -> bytes:
    """A TLS 1.2 record of a ``ClientHello`` or ``ServerHello`` carrying ``extensions``."""
    if msg_type == 1:
        body = b'\x03\x03' + bytes(range(32)) + b'\x00' + _vec(b'\x13\x01') + _vec(b'\x00', 1)
    else:
        body = b'\x03\x03' + bytes(range(32, 64)) + b'\x00' + b'\x13\x01' + b'\x00'
    body += _vec(b''.join(extensions))
    message = bytes([msg_type]) + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x03' + len(message).to_bytes(2, 'big') + message


#: A ``connection_id`` extension (RFC 9146, section 3) of the connection ID 0102.
CID = _ext(54, _vec(b'\x01\x02', 1))


def check_the_octets_are_kept(case: 'unittest.TestCase') -> None:
    """A TLS hello keeps a ``connection_id`` extension's octets, and refuses to build one."""
    from pcapkit.const.tls.handshake_type import HandshakeType
    from pcapkit.protocols.application.tls.protocol import TLS
    from pcapkit.utilities.exceptions import ProtocolError

    for msg_type in (HandshakeType.client_hello, HandshakeType.server_hello):
        with case.subTest(message=msg_type.name):
            wire = _hello(msg_type, CID)
            parsed = TLS(wire, len(wire))
            ext, = parsed.info.content[0].body.extensions
            case.assertEqual(ext.data, CID[4:])
            case.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
            with case.assertRaises(ProtocolError):
                parsed._make_tls_extensions([(54, {'cid': b'\x01\x02'})], msg_type=msg_type)  # pylint: disable=protected-access


class TLSConnectionIdTests(unittest.TestCase):
    """``connection_id`` in a TLS hello, which RFC 9146 defines for DTLS alone."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_dpkt_and_scapy_keep_the_octets(self) -> None:
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                check_the_octets_are_kept(self)

    def test_wireshark_decodes_and_builds_it(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ConnectionId
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        with mimic('wireshark'):
            for msg_type in (HandshakeType.client_hello, HandshakeType.server_hello):
                with self.subTest(message=msg_type.name):
                    wire = _hello(msg_type, CID)
                    parsed = TLS(wire, len(wire))
                    ext, = parsed.info.content[0].body.extensions
                    self.assertEqual((ext.type, ext.data), (ExtensionType.connection_id,
                                                            ConnectionId(cid=b'\x01\x02')))
                    self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                    made = parsed._make_tls_extensions([(54, {'cid': b'\x01\x02'})], msg_type=msg_type)  # pylint: disable=protected-access
                    self.assertEqual(made.hex(), CID.hex())
            # NOTE: Wireshark reads it in the two hellos alone too, so another message keeps its octets.
            ext, = parsed._read_tls_extensions(CID, msg_type=HandshakeType.encrypted_extensions)  # pylint: disable=protected-access
            self.assertEqual(ext.data, CID[4:])
            with self.assertRaises(ProtocolError):
                parsed._make_tls_extensions([(54, {'cid': b'\x01\x02'})],  # pylint: disable=protected-access
                                            msg_type=HandshakeType.encrypted_extensions)


#: A status line and a command line one octet over RFC 2449 section 4's caps, CRLF included.
LONG_STATUS = b'+OK ' + b'x' * 507 + b'\r\n'
LONG_COMMAND = b'USER ' + b'x' * 249 + b'\r\n'


def check_the_lines_follow_the_rfc(case: 'unittest.TestCase') -> None:
    """POP3 warns as it reads :data:`LONG_STATUS` and :data:`LONG_COMMAND`, and refuses to build them."""
    from pcapkit.protocols.application.pop3.protocol import POP3
    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import ProtocolWarning

    for raw in (LONG_STATUS, LONG_COMMAND):
        with case.subTest(raw=raw[:8]), case.assertWarns(ProtocolWarning):
            case.assertEqual(POP3(raw).data, raw)
    with case.assertRaises(ProtocolError):
        POP3.from_fields(status='+OK', text='x' * 507)
    with case.assertRaises(ProtocolError):
        POP3.from_fields(cmmd='USER', args='x' * 249)


class POP3LineLengthTests(unittest.TestCase):
    """A POP3 line past the 512 and 255 octets RFC 2449 section 4 allows."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_dpkt_and_scapy_warn_and_refuse_to_build(self) -> None:
        self.assertEqual((len(LONG_STATUS), len(LONG_COMMAND)), (513, 256))
        for value in (None, 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                check_the_lines_follow_the_rfc(self)

    def test_wireshark_reads_and_builds_them(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3, Status, Type
        from pcapkit.utilities.warnings import ProtocolWarning

        with mimic('wireshark'), warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            status = POP3(LONG_STATUS)
            self.assertEqual((status.info.type, status.info.status, status.info.text),
                             (Type.RESPONSE, Status.OK, 'x' * 507))
            command = POP3(LONG_COMMAND)
            self.assertEqual((command.info.type, command.info.cmmd, command.info.args),
                             (Type.COMMAND, 'USER', ('x' * 249,)))
            for (layer, raw) in ((status, LONG_STATUS), (command, LONG_COMMAND)):
                with self.subTest(raw=raw[:8]):
                    self.assertEqual(POP3.from_data(layer.info).data, raw)
            self.assertEqual(POP3.from_fields(status='+OK', text='x' * 507).data, LONG_STATUS)
            self.assertEqual(POP3.from_fields(cmmd='USER', args='x' * 249).data, LONG_COMMAND)


class UnknownValueTests(unittest.TestCase):
    """``PCAPKIT_MIMIC`` naming no engine, read at import."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_an_unknown_value_warns_and_every_site_follows_its_rfc(self) -> None:
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ConfigWarning

        env = {key: value for key, value in os.environ.items() if key != 'PCAPKIT_MIMIC'}
        try:
            with mock.patch.dict(os.environ, {**env, 'PCAPKIT_MIMIC': 'tshark'}, clear=True), \
                    warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                importlib.reload(config)
            messages = [str(item.message) for item in caught if issubclass(item.category, ConfigWarning)]
            self.assertEqual(messages, ["PCAPKIT_MIMIC='tshark' is not one of wireshark, dpkt, scapy; "
                                        'treating it as unset (every site follows its RFC)'])
            self.assertIsNone(config.MIMIC)

            from pcapkit.toolkit.pcap import _sctp_stops

            self.assertTrue(_sctp_stops(0x3F))
            self.assertEqual((default_tsns(RESERVED), default_tsns(SKIPPED)), SCTP_EXPECTED[None])
            self.assertEqual(expiry(True)[0], 60.0)
            self.assertEqual(len(atomic(self, True)), 2)
            check_the_octets_are_kept(self)
            check_the_lines_follow_the_rfc(self)
        finally:
            with mock.patch.dict(os.environ, env, clear=True), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                importlib.reload(config)


if __name__ == '__main__':
    unittest.main()
