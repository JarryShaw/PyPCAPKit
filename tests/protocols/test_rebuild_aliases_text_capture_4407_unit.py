# -*- coding: utf-8 -*-
"""#4407: the text protocols, TLS, HTTP, MQTT and the capture formats declare their rebuilds.

FTP, TLS, SSLv2 and HTTP/1.* rebuild from ``__rebuild_aliases__`` alone; HTTP/2, the
PCAP global header and frame, and PCAP-NG add one row the table cannot name over
``super()._make_data(data)``. A rebuild that picks its keywords by message type stays
hand-written, with a ``# NOTE:`` saying why.

"""

import inspect
import unittest
import warnings

#: Test tier (#1958): pure-Python control flow over octets built here, the same on every interpreter.
__tier__ = 'LATEST'

#: The protocols whose rebuild is their table alone.
DECLARED = {
    'pcapkit.protocols.application.ftp.protocol': 'FTP',
    'pcapkit.protocols.application.httpv1.protocol': 'HTTPv1',
    'pcapkit.protocols.application.sslv2.protocol': 'SSLv2',
    'pcapkit.protocols.application.tls.protocol': 'TLS',
}

#: The protocols adding one row over the table, with the row each adds.
OVERRIDDEN = {
    'pcapkit.protocols.application.httpv2.protocol': ('HTTPv2', 'frame'),
    'pcapkit.protocols.misc.pcap.frame.protocol': ('Frame', 'packet'),
    'pcapkit.protocols.misc.pcap.header.protocol': ('Header', 'version_major'),
    'pcapkit.protocols.misc.pcapng.protocol': ('PCAPNG', 'block'),
}

#: The rebuilds that pick their keywords by message type, and stay hand-written.
OUTLIERS = {
    'pcapkit.protocols.application.dtls.protocol': 'DTLS',
    'pcapkit.protocols.application.http.protocol': 'HTTP',
    'pcapkit.protocols.application.imap.protocol': 'IMAP',
    'pcapkit.protocols.application.mqttv311.protocol': 'MQTTv311',
    'pcapkit.protocols.application.mqttv5.protocol': 'MQTTv5',
    'pcapkit.protocols.application.nntp.protocol': 'NNTP',
    'pcapkit.protocols.application.pop3.protocol': 'POP3',
    'pcapkit.protocols.application.smtp.protocol': 'SMTP',
    'pcapkit.protocols.application.ssh.protocol': 'SSH',
}


def klass(module: 'str', name: 'str') -> 'type':
    """Import ``name`` from ``module``."""
    import importlib

    return getattr(importlib.import_module(module), name)


class DeclarationTests(unittest.TestCase):
    """Which classes declare a table, which add a row over it, and which stay hand-written."""

    def test_a_table_replaces_the_override(self) -> 'None':
        for module, name in DECLARED.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                self.assertNotIn('_make_data', vars(cls))

    def test_a_row_the_table_cannot_name_stays_over_it(self) -> 'None':
        for module, (name, row) in OVERRIDDEN.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertIn('__rebuild_aliases__', vars(cls))
                source = inspect.getsource(vars(cls)['_make_data'])
                self.assertIn('super()._make_data(data)', source)
                self.assertIn(repr(row), source)

    def test_a_rebuild_by_message_type_stays_hand_written(self) -> 'None':
        for module, name in OUTLIERS.items():
            with self.subTest(name=name):
                cls = klass(module, name)
                self.assertNotIn('__rebuild_aliases__', vars(cls))
                source = inspect.getsource(vars(cls)['_make_data'])
                self.assertIn('# NOTE: Hand-written rather than a table, as the keywords it gives', source)


class TextRebuildTests(unittest.TestCase):
    """FTP gives only the keywords its command or reply holds."""

    def test_a_command_and_a_reply(self) -> 'None':
        from pcapkit.protocols.application.ftp.protocol import FTP

        for octets, given, absent in ((b'USER anonymous\r\n', 'cmmd', 'code'),
                                      (b'220 Ready\r\n', 'code', 'cmmd')):
            with self.subTest(octets=octets):
                parsed = FTP(octets)
                made = FTP._make_data(parsed.info)
                self.assertEqual(made[given], parsed.info[given])
                self.assertNotIn(absent, made)
                self.assertNotIn('type', made)
                self.assertEqual(bytes(FTP.from_fields(**made)), octets)
                self.assertEqual(bytes(FTP.from_data(parsed.info.to_dict())), octets)


class TLSRebuildTests(unittest.TestCase):
    """The record's own keywords, never its derived lengths."""

    def test_tls_and_sslv3(self) -> 'None':
        from pcapkit.protocols.application.sslv3.protocol import SSLv3
        from pcapkit.protocols.application.tls.protocol import TLS

        octets = bytes.fromhex('1703030005') + b'hello'
        for cls in (TLS, SSLv3):
            with self.subTest(cls=cls.__name__):
                parsed = cls(octets)
                made = cls._make_data(parsed.info)
                self.assertEqual(sorted(made), ['content', 'content_type', 'payload', 'version'])
                self.assertEqual(bytes(cls.from_data(parsed.info)), octets)

    def test_sslv2_carries_a_chained_record(self) -> 'None':
        from pcapkit.protocols.application.sslv2.protocol import SSLv2
        from pcapkit.utilities.warnings import UnknownFieldWarning

        first = bytes(SSLv2.from_fields(msg_type=1, body=b'\x00\x02'))
        octets = first + bytes(SSLv2.from_fields(msg_type=1, body=b'\x00\x03'))
        parsed = SSLv2(octets)
        made = SSLv2._make_data(parsed.info)
        self.assertNotIn('record_length', made)
        self.assertNotIn('header_len', made)
        self.assertEqual(bytes(made['payload']), octets[len(first):])
        with warnings.catch_warnings():
            warnings.simplefilter('error', UnknownFieldWarning)
            self.assertEqual(bytes(SSLv2.from_data(parsed.info)), octets)


class HTTPRebuildTests(unittest.TestCase):
    """HTTP/1.* spreads its start line, and HTTP/2 adds its frame over the table."""

    def test_a_start_line_gives_only_its_own_keywords(self) -> 'None':
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1

        request = b'GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\nbody'
        reply = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
        for octets, given, absent in ((request, ('method', 'uri'), ('status', 'message')),
                                      (reply, ('status', 'message'), ('method', 'uri'))):
            with self.subTest(octets=octets):
                parsed = HTTPv1(octets, len(octets))
                made = HTTPv1._make_data(parsed.info)
                self.assertEqual(made['http_version'], parsed.info.receipt.version)
                self.assertIs(made['headers'], parsed.info.header)
                for name in given:
                    self.assertEqual(made[name], parsed.info.receipt[name])
                for name in (*absent, 'receipt', 'header', 'type'):
                    self.assertNotIn(name, made)
                self.assertEqual(bytes(HTTPv1.from_data(parsed.info)), octets)

    def test_an_empty_body_is_given_as_octets(self) -> 'None':
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1

        octets = b'HTTP/1.1 204 No Content\r\n\r\n'
        parsed = HTTPv1(octets, len(octets))
        self.assertIsNone(parsed.info.body)
        self.assertEqual(HTTPv1._make_data(parsed.info)['body'], b'')

    def test_a_frame_gives_its_flags_octet_and_itself(self) -> 'None':
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        frame = bytes.fromhex('00000400010000000162796520')
        for octets, preface in ((frame, None), (b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + frame, True)):
            with self.subTest(preface=preface):
                parsed = HTTPv2(octets, len(octets))
                made = HTTPv2._make_data(parsed.info)
                self.assertIsInstance(made['flags'], int)
                self.assertEqual(int(made['flags']), 0x01)
                self.assertIs(made['frame'], parsed.info)
                self.assertNotIn('length', made)
                self.assertEqual(made.get('preface'), preface)
                self.assertEqual(bytes(HTTPv2.from_data(parsed.info)), octets)

    def test_a_member_rebuilds_from_its_table_not_the_dispatch(self) -> 'None':
        from pcapkit.protocols.application.http.protocol import HTTP
        from pcapkit.protocols.application.httpv1.protocol import HTTPv1
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        request = b'GET / HTTP/1.1\r\n\r\n'
        frame = bytes.fromhex('00000400010000000162796520')
        for member, octets, version in ((HTTPv1, request, 1), (HTTPv2, frame, 2)):
            with self.subTest(member=member.__name__):
                info = member(octets, len(octets)).info
                own = member._make_data(info)
                self.assertNotIn('version', own)
                self.assertEqual(HTTP._make_data(info), {'version': version, 'preface': False, **own}
                                 if version == 2 else {'version': version, **own})
                self.assertEqual(bytes(HTTP.from_data(info)), octets)


class CaptureRebuildTests(unittest.TestCase):
    """The PCAP global header and frame, and a PCAP-NG block."""

    def test_the_global_header_spreads_its_magic_number(self) -> 'None':
        from pcapkit.protocols.misc.pcap.header.protocol import Header

        header = Header.from_fields(byteorder='big', nanosecond=True, version_major=2, version_minor=3)
        made = Header._make_data(header.info)
        self.assertEqual((made['byteorder'], made['nanosecond']), ('big', True))
        self.assertEqual((made['version_major'], made['version_minor']), (2, 3))
        for name in ('magic_number', 'version'):
            self.assertNotIn(name, made)
        self.assertEqual(bytes(Header.from_data(header.info)), bytes(header))

    def test_a_global_header_without_its_magic_number_takes_the_default(self) -> 'None':
        from pcapkit.protocols.misc.pcap.header.protocol import Header

        header = Header.from_fields(byteorder='big', snaplen=1500)
        data = {key: value for key, value in header.info.to_dict().items() if key != 'magic_number'}
        self.assertEqual(bytes(Header.from_data(data)), bytes(Header.from_fields(snaplen=1500)))

    def test_a_frame_leaves_its_absent_lengths_to_make(self) -> 'None':
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.misc.pcap.frame.data import Frame as Data_Frame
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcap.header.protocol import Header

        header = Header.from_fields(network=1)
        frame = Frame.from_fields(ts_sec=1, ts_usec=2, packet=b'abcd', num=1, header=header.info)
        made = Frame._make_data(frame.info)
        self.assertEqual((made['ts_sec'], made['ts_usec'], made['incl_len'], made['orig_len']), (1, 2, 4, 4))
        self.assertEqual(bytes(made['packet']), b'abcd')
        self.assertNotIn('frame_info', made)
        cut = Data_Frame.from_dict({**frame.info.to_dict(), 'frame_info': Info(ts_sec=1, ts_usec=2)})
        made = Frame._make_data(cut)
        self.assertNotIn('incl_len', made)
        self.assertNotIn('orig_len', made)
        self.assertEqual(bytes(Frame.from_data(cut, num=1, header=header.info)), bytes(frame))

    def test_a_block_gives_its_type_and_itself(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        # A little-endian Section Header Block of no options and an unknown section length.
        shb = bytes.fromhex('0a0d0d0a' '1c000000' '4d3c2b1a' '0100' '0000' 'ffffffffffffffff' '1c000000')
        block = PCAPNG(shb, len(shb), num=1, sct=1, ctx=None)
        made = PCAPNG._make_data(block.info)
        self.assertEqual(sorted(made), ['block', 'type'])
        self.assertIs(made['block'], block.info)
        self.assertEqual(made['type'], BlockType.Section_Header_Block)
        self.assertEqual(PCAPNG.from_data(block.info, num=1, sct=1, ctx=None).data, shb)


if __name__ == '__main__':
    unittest.main()
