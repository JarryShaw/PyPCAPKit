# -*- coding: utf-8 -*-
"""Wireshark mode, :data:`pcapkit.utilities.config.WIRESHARK` (GitHub issue #3224).

Each site where Wireshark departs from an RFC that pcapkit honours follows the RFC with
the flag unset and Wireshark with it set:

* SCTP reassembly stops at an unrecognized chunk type whose top bits are 00 or 01
  (RFC 9260, section 3.2), and reads on past it as Wireshark's ``dissect_sctp_chunks``
  does (#3214);
* IPv6 reassembly reassembles an atomic fragment in isolation (RFC 6946, section 4),
  and ignores it as Wireshark's ``dissect_fraghdr`` does;
* IPv4 and IPv6 reassembly abandon a buffer 60 seconds after its first fragment
  (RFC 1122, section 3.3.2; RFC 8200, section 4.5), and never, as Wireshark's
  ``fragment_add_check`` does, unless the caller gives a timeout;
* TLS keeps a ``connection_id`` extension's octets, a DTLS-only type (RFC 9146,
  section 10.2), and decodes it as Wireshark's
  ``ssl_dissect_hnd_hello_ext_connection_id`` does;
* POP3 refuses a status line over 512 octets and a command line over 255 (RFC 2449,
  section 4), and reads them as Wireshark's ``dissect_pop`` does.

Every case builds its octets in memory and reads no capture. The flag is patched where
the readers look it up, as ``config.WIRESHARK``.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import struct
import unittest
import warnings
from ipaddress import ip_address
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): a process flag's switches, pure Python on every interpreter; each
#: site's own module carries its round trips on every leg.
__tier__ = 'LATEST'

#: The direction the SCTP chunks below travel, and its verification tag.
SRC, DST = ip_address('192.0.2.1'), ip_address('198.51.100.1')
SPORT, DPORT, VTAG = 2905, 38412, 0x1234ABCD


@contextlib.contextmanager
def wireshark(on: bool) -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.WIRESHARK` to ``on``."""
    from pcapkit.utilities import config

    with mock.patch.object(config, 'WIRESHARK', on):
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


#: An unrecognized chunk type whose top bits are 00, between two DATA fragments.
STOPPED = sctp_frame(data(1, b'abcd', B=True), chunk(0x3F), data(2, b'efgh', E=True))


class SCTPStopTests(unittest.TestCase):
    """:func:`pcapkit.toolkit.pcap._sctp_stops`, which every engine's SCTP adapter reads."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def records(self) -> 'Optional[list[int]]':
        """The TSNs the default engine's adapter reads of :data:`STOPPED`."""
        from pcapkit import extract
        from pcapkit.toolkit.pcap import sctp_reassembly

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(pcap(STOPPED)), store=True)
        self.addCleanup(close_extractor, extractor)
        return tsns(sctp_reassembly(extractor.frame[0]))

    def test_unset_an_unrecognized_type_stops_the_chunks(self) -> None:
        from pcapkit.toolkit.pcap import _sctp_stops

        with wireshark(False):
            self.assertTrue(_sctp_stops(0x3F) and _sctp_stops(0x7F))
            self.assertEqual(self.records(), [1])

    def test_set_no_type_stops_the_chunks(self) -> None:
        from pcapkit.toolkit.pcap import _sctp_stops

        with wireshark(True):
            self.assertEqual([code for code in range(256) if _sctp_stops(code)], [])
            self.assertEqual(self.records(), [1, 2])

    @unittest.skipUnless(importlib.util.find_spec('dpkt') is not None, 'dpkt not installed')
    def test_the_dpkt_adapter_reads_the_flag_too(self) -> None:
        import dpkt

        from pcapkit.toolkit.dpkt import attach_buffer, sctp_reassembly

        for (on, expected) in ((False, [1]), (True, [1, 2])):
            with self.subTest(wireshark=on), wireshark(on):
                packet = dpkt.ethernet.Ethernet(STOPPED)
                attach_buffer(packet, STOPPED)
                self.assertEqual(tsns(sctp_reassembly(packet, 1.0, count=1)), expected)


class IPReassemblyTests(unittest.TestCase):
    """IPv6's atomic fragment and the IPv4 and IPv6 reassembly timeout."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def packet(self, *, v6: bool, num: int, fo: int, mf: bool, payload: bytes, timestamp: float) -> 'Any':
        """A fragment of the one BUFID every case shares."""
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.reassembly.ip.data import Packet

        if v6:
            src, dst, ihl = ip_address('2001:db8::1'), ip_address('2001:db8::2'), 40
        else:
            src, dst, ihl = ip_address('192.0.2.1'), ip_address('192.0.2.2'), 20
        return Packet((src, dst, 9, TransType.UDP), num, fo, ihl, mf, ihl + len(payload),
                      b'H' * ihl, bytearray(payload), timestamp)

    def reassemble(self, cls: 'Any', packets: 'list[Any]', **kwargs: 'Any') -> 'tuple[Any, list[Any]]':
        reasm = cls(**kwargs)
        for packet in packets:
            reasm(packet)
        return reasm, [(datagram.index, datagram.completed) for datagram in reasm.datagram]

    def test_an_atomic_fragment_is_reassembled_unset_and_ignored_set(self) -> None:
        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        for (cls, v6) in ((IPv4, False), (IPv6, True)):
            packets = [self.packet(v6=v6, num=1, fo=0, mf=True, payload=b'A' * 16, timestamp=1.0),
                       self.packet(v6=v6, num=2, fo=0, mf=False, payload=b'B' * 16, timestamp=2.0),
                       self.packet(v6=v6, num=3, fo=16, mf=False, payload=b'C' * 16, timestamp=3.0)]
            for on in (False, True):
                with self.subTest(cls=cls.__name__, wireshark=on), wireshark(on):
                    reasm, got = self.reassemble(cls, packets)
                    # NOTE: RFC 6946 section 4 reports the atomic fragment alone; a whole IPv4 datagram is none.
                    atomic = [((2,), Completion.COMPLETE)] if v6 and not on else []
                    self.assertEqual(got, atomic + [((1, 3), Completion.COMPLETE)])
                    self.assertEqual(reasm._buffer, {})  # pylint: disable=protected-access

    def test_a_buffer_times_out_unset_and_never_set(self) -> None:
        import math

        from pcapkit.foundation.reassembly.data import Completion
        from pcapkit.foundation.reassembly.ipv4.reassembly import IPv4
        from pcapkit.foundation.reassembly.ipv6.reassembly import IPv6

        for (cls, v6) in ((IPv4, False), (IPv6, True)):
            # NOTE: the second fragment arrives a second past the default 60-second timeout.
            packets = [self.packet(v6=v6, num=1, fo=0, mf=True, payload=b'A' * 16, timestamp=1000.0),
                       self.packet(v6=v6, num=2, fo=16, mf=False, payload=b'C' * 16, timestamp=1061.0)]
            for (on, kwargs, timeout, expected) in (
                    (False, {}, 60.0, [((2,), Completion.PARTIAL), ((1,), Completion.TIMEOUT)]),
                    (True, {}, math.inf, [((1, 2), Completion.COMPLETE)]),
                    (True, {'timeout': 60.0}, 60.0, [((2,), Completion.PARTIAL), ((1,), Completion.TIMEOUT)]),
            ):
                with self.subTest(cls=cls.__name__, wireshark=on, **kwargs), wireshark(on):
                    reasm, got = self.reassemble(cls, packets, **kwargs)
                    self.assertEqual(reasm.timeout, timeout)
                    self.assertEqual(got, expected)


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


class TLSConnectionIdTests(unittest.TestCase):
    """``connection_id`` in a TLS hello, which RFC 9146 defines for DTLS alone."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_a_tls_hello_keeps_the_octets(self) -> None:
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        with wireshark(False):
            for msg_type in (HandshakeType.client_hello, HandshakeType.server_hello):
                with self.subTest(message=msg_type.name):
                    wire = _hello(msg_type, CID)
                    parsed = TLS(wire, len(wire))
                    ext, = parsed.info.content[0].body.extensions
                    self.assertEqual(ext.data, CID[4:])
                    self.assertEqual(bytes(TLS.from_data(parsed.info)).hex(), wire.hex())
                    with self.assertRaises(ProtocolError):
                        parsed._make_tls_extensions([(54, {'cid': b'\x01\x02'})], msg_type=msg_type)  # pylint: disable=protected-access

    def test_set_a_tls_hello_decodes_and_builds_it(self) -> None:
        from pcapkit.const.tls.extension_type import ExtensionType
        from pcapkit.const.tls.handshake_type import HandshakeType
        from pcapkit.protocols.application.ssl.data import ConnectionId
        from pcapkit.protocols.application.tls.protocol import TLS
        from pcapkit.utilities.exceptions import ProtocolError

        with wireshark(True):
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


class POP3LineLengthTests(unittest.TestCase):
    """A POP3 line past the 512 and 255 octets RFC 2449 section 4 allows."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_unset_the_lines_are_refused(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertEqual((len(LONG_STATUS), len(LONG_COMMAND)), (513, 256))
        with wireshark(False):
            for raw in (LONG_STATUS, LONG_COMMAND):
                with self.subTest(raw=raw[:8]), self.assertRaises(ProtocolError):
                    POP3(raw)
            with self.assertRaises(ProtocolError):
                POP3.from_fields(status='+OK', text='x' * 507)
            with self.assertRaises(ProtocolError):
                POP3.from_fields(cmmd='USER', args='x' * 249)

    def test_set_the_lines_are_read_and_built(self) -> None:
        from pcapkit.protocols.application.pop3.protocol import POP3, Status, Type

        with wireshark(True):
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


if __name__ == '__main__':
    unittest.main()
