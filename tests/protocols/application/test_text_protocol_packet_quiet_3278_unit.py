# -*- coding: utf-8 -*-
"""GitHub issue #3278: a layer with no header length is parsed without logging.

FTP, SMTP and POP3 lines have no header, so the ``length`` of each raises
:exc:`~pcapkit.utilities.exceptions.UnsupportedCall`, which
:attr:`Protocol.packet <pcapkit.protocols.protocol.Protocol.packet>` catches to take
the whole segment as the payload. Extracting a stream of each logs nothing at
``CRITICAL`` and leaves :data:`sys.excepthook` and :data:`threading.excepthook` as
they were; reading ``length`` itself stays loud, and so does an ``UnsupportedCall`` from
the split past it, which still falls back. Each stream is written to a PCAP file here,
between a client and the protocol's port.

"""
from __future__ import annotations

import os
import struct
import sys
import tempfile
import threading
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, install_hook_sentinels, reimport_once_per_class
from tests.utilities._harness import capture

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): exercises threading, locking or warning and exception hooks, which
#: differ by interpreter.
__tier__ = 'ALL'

#: Each protocol's name, port, and segments as ``(from_client, octets)``: a greeting, a
#: command and a reply, worded after RFC 959, section 4.2.2, RFC 5321, appendix D.1, and
#: RFC 1939, section 7.
STREAMS = (
    ('FTP', 21, ((False, b'220 Service ready for new user.\r\n'), (True, b'USER anonymous\r\n'),
                 (False, b'331 User name okay, need password.\r\n'))),
    ('SMTP', 25, ((False, b'220 foo.com Simple Mail Transfer Service Ready\r\n'),
                  (True, b'EHLO bar.com\r\n'), (False, b'250 OK\r\n'))),
    ('POP3', 110, ((False, b'+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n'),
                   (True, b'USER mrose\r\n'), (False, b'+OK mrose is a real hoopy frood\r\n'))),
)


def checksum(data: 'bytes') -> 'int':
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def write_stream(path: 'str', port: 'int', segments: 'tuple[tuple[bool, bytes], ...]') -> 'None':
    """Write ``segments`` as one Ethernet/IPv4/TCP stream between a client and ``port``."""
    client, server = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 1])
    seq = {True: 1000, False: 5000}
    with open(path, 'wb') as file:
        file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for index, (from_client, payload) in enumerate(segments):
            src, dst = (client, server) if from_client else (server, client)
            ports = (40000, port) if from_client else (port, 40000)
            tcp = struct.pack('!HHIIBBHHH', *ports, seq[from_client], seq[not from_client],
                              5 << 4, 0x18, 65535, 0, 0) + payload
            pseudo = src + dst + struct.pack('!BBH', 0, 6, len(tcp))
            tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
            seq[from_client] += len(payload)
            ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), index, 0x4000, 64, 6, 0, src, dst)
            ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
            frame = bytes.fromhex('020000000002' '020000000001' '0800') + ip + tcp
            file.write(struct.pack('<IIII', index, 0, len(frame), len(frame)) + frame)


class TestLengthlessLayerIsQuiet(unittest.TestCase):
    """Pin that parsing a layer whose ``length`` raises logs nothing and hooks nothing."""

    def setUp(self) -> None:
        # A loud error here installs pcapkit's hooks over the sentinels and saves
        # them in ``pcapkit.utilities.exceptions``' ``_previous_*`` globals, so the
        # class takes an import of its own and puts the earlier one back after it.
        reimport_once_per_class(self, restore=True)
        # NOTE: Imported before the sentinels go in, since importing pcapkit
        # outside development mode installs tbtrim's hook itself.
        import pcapkit  # pylint: disable=import-outside-toplevel,unused-import
        self.sentinels = install_hook_sentinels(self)
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-3278-')
        self.addCleanup(tmpdir.cleanup)
        self.tmpdir = tmpdir.name

    def extract(self, name: 'str', port: 'int',
                segments: 'tuple[tuple[bool, bytes], ...]') -> 'tuple[list[Any], list[tuple[str, str]]]':
        """The stream's frames, and the ``CRITICAL`` records its extraction logs."""
        import pcapkit
        from pcapkit.utilities.logging import logger
        from pcapkit.utilities.warnings import ExtractionWarning

        path = os.path.join(self.tmpdir, f'{name}.pcap')
        write_stream(path, port, segments)
        with capture(logger) as recorder, warnings.catch_warnings():
            warnings.simplefilter('ignore', ExtractionWarning)
            extraction = pcapkit.extract(fin=path)
            self.addCleanup(close_extractor, extraction)
            frames = list(extraction.frame)
        return frames, [message for message in recorder.messages if message[0] == 'CRITICAL']

    def test_extraction_logs_nothing(self) -> None:
        """Each frame reads as the protocol, takes its segment as the payload, and logs nothing."""
        for name, port, segments in STREAMS:
            with self.subTest(protocol=name):
                frames, critical = self.extract(name, port, segments)
                self.assertEqual(critical, [])
                self.assertIs(sys.excepthook, self.sentinels[0])
                self.assertIs(threading.excepthook, self.sentinels[1])

                self.assertEqual([str(frame.protochain) for frame in frames],
                                 [f'Ethernet:IPv4:TCP:{name}'] * len(segments))
                for frame, (_, octets) in zip(frames, segments):
                    layer = frame[name]
                    self.assertEqual((layer.packet.header, layer.packet.payload), (b'', octets))
                    self.assertEqual(layer.info.packet, octets)

    def test_reading_length_stays_loud(self) -> None:
        """``length`` itself raises, logs at ``CRITICAL`` and, outside devmode, hooks."""
        from pcapkit.protocols.application.ftp.protocol import FTP
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.protocols.application.smtp.protocol import SMTP
        from pcapkit.utilities.exceptions import UnsupportedCall
        from pcapkit.utilities.logging import DEVMODE, logger

        for klass, (_, _, segments) in zip((FTP, SMTP, POP3), STREAMS):
            layer = klass(segments[-1][1])
            error = f"'{klass.__name__}' object has no attribute 'length'"
            with self.subTest(protocol=klass.__name__), capture(logger) as recorder:
                with self.assertRaises(UnsupportedCall) as context:
                    layer.length  # pylint: disable=pointless-statement
                self.assertEqual(str(context.exception), error)
                self.assertEqual(recorder.messages, [('CRITICAL', f'UnsupportedCall: {error}')])
        if not DEVMODE:
            self.assertIsNot(sys.excepthook, self.sentinels[0])
            self.assertIsNot(threading.excepthook, self.sentinels[1])

    def test_a_split_error_stays_loud_and_falls_back(self) -> None:
        """With ``length`` read, an ``UnsupportedCall`` from the split logs at ``CRITICAL`` and falls back."""
        from pcapkit.protocols.application.pop3.protocol import POP3
        from pcapkit.utilities.exceptions import UnsupportedCall
        from pcapkit.utilities.logging import logger

        octets = STREAMS[-1][2][-1][1]
        layer = POP3(octets)
        del layer.packet
        read = layer._read_packet  # pylint: disable=protected-access
        calls = []  # type: list[dict[str, Any]]

        def split(*args: 'Any', **kwargs: 'Any') -> 'Any':
            """Raise on the first call, the header split; read for real after it."""
            calls.append(kwargs)
            if len(calls) == 1:
                raise UnsupportedCall('split')
            return read(*args, **kwargs)

        with mock.patch.object(POP3, 'length', new_callable=mock.PropertyMock, return_value=1), \
                mock.patch.object(layer, '_read_packet', side_effect=split), capture(logger) as recorder:
            packet = layer.packet
        self.assertEqual(recorder.messages, [('CRITICAL', 'UnsupportedCall: split')])
        self.assertEqual(calls, [{'header': 1}, {}])
        self.assertEqual((packet.header, packet.payload), (b'', octets))


if __name__ == '__main__':
    unittest.main()
