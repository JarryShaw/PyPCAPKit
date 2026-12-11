# -*- coding: utf-8 -*-
"""SSH over TCP port 22 (#2967).

A layer reads as a cleartext binary packet (RFC 4253, section 6) or a protocol
version exchange (RFC 4253, section 4.2), and rebuilds byte for byte. Further
cleartext packets in a segment chain as further layers, until
``SSH_MSG_NEWKEYS``; encrypted packets stay raw.

"""
from __future__ import annotations

import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): hand-picked round-trip cases, not a sweep.
__tier__ = 'ALL'

#: RFC 4253, section 4.2: the example identification string.
BILLS = b'SSH-2.0-billsSSH_3.6.3q3\r\n'

#: An identification string with comments, as OpenSSH sends one.
OPENSSH = b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n'


def _packet(number: 'int', body: 'bytes' = b'', padding: 'int' = 4) -> 'bytes':
    """A binary packet of ``number`` and ``body``, padded with ``padding`` zeros."""
    return struct.pack('!IBB', 2 + len(body) + padding, padding, number) + body + bytes(padding)


#: A KEXINIT, its body cut short for the test, padded to 32 octets.
KEXINIT = _packet(20, bytes(16) + b'\x00\x00\x00\x02ab')
#: A NEWKEYS, padded to 16 octets.
NEWKEYS = _packet(21, padding=10)
#: An encrypted packet under AES-GCM: its packet_length is in clear, and the
#: rest is a multiple of 16 octets (RFC 5647, section 7.2), then its tag.
GCM = struct.pack('!I', 32) + bytes(range(32)) + bytes(16)


class SSHTestCase(unittest.TestCase):
    """Shared assertions."""

    def assertRoundTrip(self, raw: 'bytes') -> 'Any':  # pylint: disable=invalid-name
        """Parse ``raw``, check it rebuilds from its data model, and return the layer."""
        from pcapkit.protocols.application.ssh.protocol import SSH

        ssh = SSH(raw)
        self.assertEqual(SSH.from_data(ssh.info).data, raw)
        self.assertEqual(SSH.from_data(ssh.info.to_dict()).data, raw)
        return ssh

    def assertMakes(self, raw: 'bytes', **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make ``raw``, which parses and rebuilds as made."""
        from pcapkit.protocols.application.ssh.protocol import SSH

        self.assertEqual(SSH.from_fields(**fields).data, raw)
        self.assertRoundTrip(raw)

    def assertRefuses(self, **fields: 'Any') -> 'None':  # pylint: disable=invalid-name
        """Check ``fields`` make nothing."""
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.exceptions import ProtocolError

        with self.subTest(fields=fields), self.assertRaises(ProtocolError):
            SSH.from_fields(**fields)

    def assertReadsOn(self, raw: 'bytes', message: 'str') -> 'Any':  # pylint: disable=invalid-name
        """Check ``raw`` breaks the rule ``message`` names, so reads on with a warning."""
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.warnings import ProtocolWarning

        with self.subTest(raw=raw[:16]):
            with self.assertWarnsRegex(ProtocolWarning, message):
                ssh = SSH(raw)
            self.assertEqual(ssh.data, raw)
            with self.assertWarnsRegex(ProtocolWarning, message):
                self.assertEqual(SSH.from_data(ssh.info).data, raw)
        return ssh


class SSHVersionExchangeTests(SSHTestCase):
    """The lines before an identification string, and the string (RFC 4253, section 4.2)."""

    def test_identification_strings(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import Type

        for raw, softwareversion, comments in (
                (BILLS, 'billsSSH_3.6.3q3', None),
                (OPENSSH, 'OpenSSH_9.6p1', 'Ubuntu-3ubuntu13'),
                (b'SSH-2.0-x \r\n', 'x', ''),
                (b'SSH-2.0-x a  b\r\n', 'x', 'a  b'),
                (b'SSH-2.0-\r\n', '', None),
                (b'SSH-2.0-x \xe2\x9c\x93\r\n', 'x', '✓'),
                (b'SSH-2.0-x \xff\r\n', 'x', b'\xff')):
            with self.subTest(raw=raw), warnings.catch_warnings():
                warnings.simplefilter('error')
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.type, info.lines, info.protoversion, info.softwareversion,
                                  info.comments, info.crlf),
                                 (Type.VERSION_EXCHANGE, (), '2.0', softwareversion, comments, True))

    def test_lines_before_the_string(self) -> None:
        """A server may send lines before its string, each SHOULD end with CR LF."""
        raw = b'Welcome\r\nbanner \xff\n\r\n' + BILLS
        info = self.assertRoundTrip(raw).info
        self.assertEqual(info.lines, (b'Welcome\r\n', b'banner \xff\n', b'\r\n'))
        self.assertEqual(info.softwareversion, 'billsSSH_3.6.3q3')

    def test_compatibility_version(self) -> None:
        """RFC 4253, section 5.1: a server SHOULD send 1.99 and SHOULD NOT send the CR."""
        for raw, crlf in ((b'SSH-1.99-OpenSSH_3.9p1\n', False), (b'SSH-1.99-OpenSSH_3.9p1\r\n', True)):
            with self.subTest(raw=raw), warnings.catch_warnings():
                warnings.simplefilter('error')
                info = self.assertRoundTrip(raw).info
                self.assertEqual((info.protoversion, info.crlf), ('1.99', crlf))

    def test_string_length(self) -> None:
        """At most 255 octets, CR LF included."""
        from pcapkit.protocols.application.ssh.protocol import SSH

        longest = b'SSH-2.0-' + b'x' * 245 + b'\r\n'
        self.assertEqual(len(longest), 255)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            self.assertEqual(SSH(longest).data, longest)
        self.assertReadsOn(b'SSH-2.0-' + b'x' * 246 + b'\r\n', 'identification string length: 256')
        self.assertRefuses(softwareversion='x' * 246)

    def test_null_character(self) -> None:
        self.assertReadsOn(b'SSH-2.0-x a\x00b\r\n', 'null character')
        self.assertRefuses(softwareversion='x', comments='a\x00b')

    def test_software_version(self) -> None:
        """Printable US-ASCII, but for whitespace and the minus sign."""
        for raw, softwareversion in ((b'SSH-2.0-Foo-1.0\r\n', 'Foo-1.0'), (b'SSH-2.0-a\tb\r\n', 'a\tb'),
                                     (b'SSH-2.0-\xc3\xa9\r\n', b'\xc3\xa9')):
            with self.subTest(raw=raw):
                ssh = self.assertReadsOn(raw, 'software version')
                self.assertEqual(ssh.info.softwareversion, softwareversion)
        self.assertRefuses(softwareversion='Foo-1.0')
        self.assertRefuses(softwareversion=b'\xc3\xa9')

    def test_line_end(self) -> None:
        """The string MUST end with CR LF, but for protocol version 1.99."""
        ssh = self.assertReadsOn(b'SSH-2.0-x\n', 'not terminated by CR LF')
        self.assertFalse(ssh.info.crlf)
        self.assertRefuses(softwareversion='x', crlf=False)

    def test_refused(self) -> None:
        """No string, a string with no software version, or one of another layout."""
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (b'SSH-2.0-x', b'SSH-2.0-x\r', b'Welcome\r\n', b'SSH-2.0\r\n', b'SSH-1.5-x\r\n',
                    b'SSH-3.0-x\r\n', b'ssh-2.0-x\r\n', b'Welcome\r\nSSH-1.5-x\r\n', b' SSH-2.0-x\r\n'):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                SSH(raw)

    def test_make(self) -> None:
        self.assertMakes(BILLS, softwareversion='billsSSH_3.6.3q3')
        self.assertMakes(OPENSSH, softwareversion=b'OpenSSH_9.6p1', comments='Ubuntu-3ubuntu13', crlf=True)
        self.assertMakes(b'SSH-2.0-x \xff\r\n', softwareversion='x', comments=b'\xff')
        self.assertMakes(b'SSH-1.99-x\n', protoversion=b'1.99', softwareversion='x', crlf=False)
        self.assertMakes(b'hi\r\nyo\n' + BILLS, lines=[b'hi\r\n', bytearray(b'yo\n')],
                         softwareversion='billsSSH_3.6.3q3')

    def test_make_refuses_what_would_not_read_back(self) -> None:
        for fields in ({'softwareversion': 'a b'}, {'softwareversion': 'x', 'comments': 'a\nb'},
                       {'softwareversion': 'x', 'protoversion': '1.5'},
                       {'softwareversion': 'x', 'protoversion': '2-0'},
                       {'softwareversion': 'x', 'lines': [b'SSH-1.0\n']},
                       {'softwareversion': 'x', 'lines': [b'no line end']},
                       {'softwareversion': 'x', 'lines': [b'a\nb\n']},
                       {'softwareversion': 'x', 'lines': 5}, {'softwareversion': 'x', 'lines': ['str\n']},
                       {'softwareversion': 1}, {'softwareversion': '\ud800'},
                       # NOTE: lines that read as a binary packet, which is read first
                       {'softwareversion': 'x', 'lines': [struct.pack('!IBB', 12, 4, 1) + bytes(9) + b'\n']}):
            self.assertRefuses(**fields)


class SSHBinaryPacketTests(SSHTestCase):
    """A binary packet before the first key exchange ends (RFC 4253, section 6)."""

    def test_packets(self) -> None:
        from pcapkit.const.ssh.message_number import MessageNumber
        from pcapkit.protocols.application.ssh.protocol import Type

        for raw, length, number, body, padding in (
                (KEXINIT, 28, MessageNumber.SSH_MSG_KEXINIT, bytes(16) + b'\x00\x00\x00\x02ab', bytes(4)),
                (NEWKEYS, 12, MessageNumber.SSH_MSG_NEWKEYS, b'', bytes(10)),
                (_packet(5, b'\x00\x00\x00\x0cssh-userauth', 10), 28, MessageNumber.SSH_MSG_SERVICE_REQUEST,
                 b'\x00\x00\x00\x0cssh-userauth', bytes(10)),
                (_packet(0xC0, padding=10), 12, 0xC0, b'', bytes(10))):
            with self.subTest(raw=raw), warnings.catch_warnings():
                warnings.simplefilter('error')
                ssh = self.assertRoundTrip(raw)
                info = ssh.info
                self.assertEqual((info.type, info.packet_length, info.padding_length, info.number, info.body,
                                  info.padding), (Type.BINARY_PACKET, length, len(padding), number, body, padding))
                self.assertEqual(ssh.length, len(raw))

    def test_every_number_reads(self) -> None:
        from pcapkit.const.ssh.message_number import MessageNumber
        from pcapkit.protocols.application.ssh.protocol import SSH

        for number in range(256):
            with self.subTest(number=number):
                self.assertEqual(SSH(_packet(number, padding=10)).info.number, MessageNumber.get(number))

    def test_padding_length(self) -> None:
        """There MUST be at least four bytes of padding."""
        ssh = self.assertReadsOn(_packet(1, bytes(7), 3), 'padding length: 3')
        self.assertEqual(ssh.info.padding, bytes(3))
        self.assertRefuses(number=1, body=bytes(7), padding=bytes(3))

    def test_refused(self) -> None:
        """A packet cut short, not a multiple of 8 octets, or with no message number."""
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (KEXINIT[:-1], KEXINIT[:5], _packet(1, padding=5), struct.pack('!IB', 4, 3) + bytes(3),
                    struct.pack('!IB', 12, 11) + bytes(11), GCM):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                SSH(raw)

    def test_make(self) -> None:
        from pcapkit.const.ssh.message_number import MessageNumber

        self.assertMakes(_packet(21, padding=10), number=MessageNumber.SSH_MSG_NEWKEYS)
        self.assertMakes(_packet(21, padding=10), number=21)
        self.assertMakes(_packet(20, b'abc', 7), number=20, body=b'abc')
        self.assertMakes(_packet(20, b'abcd', 6), number=20, body=bytearray(b'abcd'))
        self.assertMakes(_packet(2, b'x', 17), number=2, body=b'x', padding=bytearray(b'\x00') * 17)
        self.assertMakes(_packet(94, bytes(240), 250), number=94, body=bytes(240), padding=bytes(250))

    def test_make_refuses(self) -> None:
        for fields in ({'number': 'SSH_MSG_KEXINIT'}, {'number': True}, {'number': 256}, {'number': -1},
                       {'number': 20, 'body': 'abc'}, {'number': 20, 'padding': 4},
                       {'number': 20, 'padding': bytes(5)}, {'number': 20, 'padding': bytes(258)}):
            self.assertRefuses(**fields)


class SSHRefusalTests(SSHTestCase):
    """What takes one kind of keywords, and what has none."""

    def test_make_takes_one_kind(self) -> None:
        for fields in ({}, {'number': 1, 'softwareversion': 'x'}, {'number': 1, 'crlf': True},
                       {'number': 1, 'lines': []}, {'softwareversion': 'x', 'body': b''},
                       {'softwareversion': 'x', 'padding': bytes(4)}, {'protoversion': '2.0'},
                       {'comments': 'x'}, {'body': b''}):
            self.assertRefuses(**fields)

    def test_from_data_without_a_type(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError):
            SSH.from_data({'body': b''})


class SSHChainTests(SSHTestCase):
    """Further cleartext packets in a segment, up to ``SSH_MSG_NEWKEYS``."""

    def test_packets_after_the_exchange(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH, Type

        raw = BILLS + KEXINIT + _packet(30, bytes(10), 8)
        ssh = self.assertRoundTrip(raw)
        self.assertEqual(str(ssh.protochain), 'SSH:SSH:SSH')
        self.assertEqual(ssh.length, len(BILLS))
        self.assertEqual(ssh.payload.info.type, Type.BINARY_PACKET)
        self.assertEqual(int(ssh.payload.payload.info.number), 30)
        self.assertEqual(SSH.from_fields(softwareversion='billsSSH_3.6.3q3',
                                         payload=KEXINIT + _packet(30, bytes(10), 8)).data, raw)

    def test_newkeys_ends_the_cleartext(self) -> None:
        """RFC 4253, section 7.3: the packets after NEWKEYS are encrypted."""
        raw = KEXINIT + NEWKEYS + NEWKEYS
        ssh = self.assertRoundTrip(raw)
        self.assertEqual(str(ssh.protochain), 'SSH:SSH:Raw')
        self.assertEqual(ssh.payload.payload.data, NEWKEYS)

    def test_what_opens_no_packet_stays_raw(self) -> None:
        for tail in (KEXINIT[:-1], GCM, b'\x8f\x12\xa0\x55' + bytes(40), BILLS):
            with self.subTest(tail=tail[:8]):
                ssh = self.assertRoundTrip(BILLS + tail)
                self.assertEqual(str(ssh.protochain), 'SSH:Raw')
                self.assertEqual(ssh.payload.data, tail)

    def test_a_stop_at_the_layer(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH

        ssh = SSH(BILLS + KEXINIT, layer='Application')
        self.assertEqual(str(ssh.protochain), 'SSH:Raw')


class SSHDispatchTests(SSHTestCase):
    """TCP port 22 (RFC 4253, section 4.1) dispatches to SSH."""

    @staticmethod
    def _segment(payload: 'bytes', port: 'int' = 22) -> 'bytes':
        return struct.pack('!HHIIBBHHH', 40000, port, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + payload

    def test_port(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload, chain in ((OPENSSH, 'TCP:SSH'), (KEXINIT, 'TCP:SSH'), (BILLS + KEXINIT, 'TCP:SSH:SSH'),
                               (NEWKEYS + GCM, 'TCP:SSH:Raw')):
            with self.subTest(payload=payload[:8]):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), chain)
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))

    def test_encrypted_segment_keeps_the_error(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for payload in (GCM, b'\x8f\x12\xa0\x55' + bytes(40), KEXINIT[:20]):
            with self.subTest(payload=payload[:8]):
                tcp = TCP(self._segment(payload))
                self.assertEqual(str(tcp.protochain), 'TCP:Raw')
                self.assertIn('SSH', str(tcp.payload.info.error))
                self.assertEqual(TCP.from_data(tcp.info).data, self._segment(payload))


class SSHMimicTests(SSHTestCase):
    """The rules under :data:`~pcapkit.utilities.config.MIMIC`."""

    #: A packet length of 32772, which Wireshark flags.
    LONG = _packet(2, bytes(32766), 4)

    #: Each identification string and packet breaking a rule.
    BROKEN = (b'SSH-2.0-' + b'x' * 246 + b'\r\n', b'SSH-2.0-x a\x00b\r\n', b'SSH-2.0-Foo-1.0\r\n',
              b'SSH-2.0-x\n', _packet(1, bytes(7), 3))

    def test_wireshark_and_scapy_read_and_build_them(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.warnings import ProtocolWarning

        for value in ('wireshark', 'scapy'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('error', ProtocolWarning)
                for raw in self.BROKEN:
                    self.assertRoundTrip(raw)
                self.assertEqual(SSH.from_fields(softwareversion='Foo-1.0').data, b'SSH-2.0-Foo-1.0\r\n')
                self.assertEqual(SSH.from_fields(number=1, body=bytes(7), padding=bytes(3)).data,
                                 _packet(1, bytes(7), 3))

    def test_dpkt_is_as_unset(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        with mimic('dpkt'):
            for raw in self.BROKEN:
                with self.subTest(raw=raw[:16]), self.assertWarns(ProtocolWarning):
                    SSH(raw)
            with self.assertRaises(ProtocolError):
                SSH.from_fields(softwareversion='Foo-1.0')

    def test_wireshark_flags_a_long_packet(self) -> None:
        """RFC 4253, section 6.1 allows it, so it warns and is built."""
        from pcapkit.protocols.application.ssh.protocol import SSH
        from pcapkit.utilities.warnings import ProtocolWarning

        for value in (None, 'scapy'):
            with self.subTest(mimic=value), mimic(value), warnings.catch_warnings():
                warnings.simplefilter('error', ProtocolWarning)
                self.assertRoundTrip(self.LONG)
        with mimic('wireshark'):
            with self.assertWarnsRegex(ProtocolWarning, 'overly large packet length: 32772'):
                ssh = SSH(self.LONG)
            with self.assertWarnsRegex(ProtocolWarning, 'overly large'):
                self.assertEqual(SSH.from_data(ssh.info).data, self.LONG)
            with self.assertWarnsRegex(ProtocolWarning, 'overly large'):
                self.assertEqual(SSH.from_fields(number=2, body=bytes(32766)).data, self.LONG)


class SSHProtocolTests(unittest.TestCase):
    """The class's own members, and its enumerations."""

    def test_members(self) -> None:
        from pcapkit.protocols.application.ssh.protocol import SSH, Type

        ssh = SSH(BILLS)
        self.assertEqual((ssh.name, ssh.alias, ssh.layer, ssh.length, SSH.id(), SSH.__index__()),
                         ('Secure Shell Transport Layer Protocol', 'SSH', 'Application', len(BILLS), ('SSH',), 22))
        self.assertEqual([(member.name, member.value) for member in Type],
                         [('VERSION_EXCHANGE', 'version_exchange'), ('BINARY_PACKET', 'binary_packet')])
        self.assertEqual((ssh.packet.header, ssh.packet.payload), (BILLS, b''))

    def test_schema_packs_without_its_match(self) -> None:
        from pcapkit.protocols.application.ssh.schema import SSH as Schema_SSH

        self.assertEqual(Schema_SSH(data=BILLS, payload=KEXINIT).pack(), BILLS + KEXINIT)


if __name__ == '__main__':
    unittest.main()
