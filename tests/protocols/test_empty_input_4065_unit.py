# -*- coding: utf-8 -*-
"""A protocol given no octets refuses them with ProtocolError, as a family base does.

This guards against GitHub issue #4065, where a member such as ``TCP(b'')`` raised
the :exc:`~pcapkit.utilities.exceptions.StreamEOFError` of
:func:`~pcapkit.corekit.decorators.prepare`, which a caller catching
:exc:`~pcapkit.utilities.exceptions.ProtocolError` missed.
:meth:`Protocol.unpack <pcapkit.protocols.protocol.Protocol.unpack>` refuses such
input. The capture readers keep :exc:`~pcapkit.utilities.exceptions.StreamEOFError`
as their end-of-file signal, so a capture read to its end, or cut short, reads as
before.

Every case builds its own octets and reads no capture. Classes are imported
inside each test.

"""

import collections
import inspect
import io
import struct
import unittest
import warnings

from tests._support import reimport_once_per_class

#: Little-endian PCAP global header: v2.4, snaplen 65535, Ethernet.
PCAP_HEADER = bytes.fromhex('d4c3b2a1' '0200' '0400' '00000000' '00000000' 'ffff0000' '01000000')
#: A PCAP record of four octets of packet data.
PCAP_RECORD = struct.pack('<4I', 1, 2, 4, 4) + b'\xde\xad\xbe\xef'
#: A PCAP record the snaplen cut to no octets of its 60.
PCAP_RECORD_EMPTY = struct.pack('<4I', 1, 2, 0, 60)

#: Little-endian PCAP-NG Section Header Block, of no section length.
PCAPNG_SHB = struct.pack('<II', 0x0A0D0D0A, 28) + struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1) + struct.pack('<I', 28)
#: PCAP-NG Interface Description Block: Ethernet, snaplen 65535.
PCAPNG_IDB = struct.pack('<IIHHII', 1, 20, 1, 0, 65535, 20)
#: PCAP-NG Enhanced Packet Block of four octets of packet data.
PCAPNG_EPB = struct.pack('<7I', 6, 36, 0, 0, 1, 4, 4) + b'\xde\xad\xbe\xef' + struct.pack('<I', 36)

#: Registry classes that take no part in the refusal, and why.
EXEMPT = {
    # abstract, so never instantiated to parse anything
    'AP': 'abstract', 'IPSEC': 'abstract', 'RSERPOOL': 'abstract', 'SSL': 'abstract', 'VLAN': 'abstract',
    # the capture readers, whose StreamEOFError tells the extractor the file has ended
    'FRAME': 'reader', 'PCAPNG': 'reader',
    # hold the octets as given, none included, with no header to read
    'FTP_DATA': 'octets', 'NOPAYLOAD': 'octets', 'RAW': 'octets',
}


class NamedBuffer(io.BytesIO):
    """An in-memory capture the extractor takes as a file."""

    name = 'capture'


def extract(data: bytes) -> 'list[bytes]':
    """The packet data of each frame the default engine reads from ``data``."""
    from pcapkit.foundation.extraction import Extractor

    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        extractor = Extractor(NamedBuffer(data), store=True, engine='default')
    return [bytes(frame.info.packet) for frame in extractor.frame]  # type: ignore[attr-defined]


def pipe(data: bytes) -> 'io.RawIOBase':
    """The unbuffered read end of a pipe holding ``data``, a stream that cannot seek."""
    import os

    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return os.fdopen(read, 'rb', buffering=0)


class EmptyInputTests(unittest.TestCase):
    """Empty input is refused at a member as at a base."""

    def assertNamesItsFamily(self, error: 'BaseException', klass: 'type') -> None:  # pylint: disable=invalid-name
        """``error`` names ``klass``, or the member a family base parses the octets as."""
        from pcapkit.protocols.protocol import ProtocolBase

        # the BGP base hands them to BGPv4, or refuses them itself (#3948)
        entry = ProtocolBase._shipped_registry.get(str(error).split(':', 1)[0].upper())
        named = getattr(entry, 'klass', None)
        self.assertTrue(isinstance(named, type) and issubclass(named, klass), str(error))

    def test_the_issue_cases_refuse_naming_the_class(self) -> None:
        from pcapkit.protocols.application.bgp.protocol import BGP
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        for label, call, name in (("BGPv4(b'')", lambda: BGPv4(b''), 'BGPv4'),
                                  ("TCP(b'')", lambda: TCP(b''), 'TCP'),
                                  ("UDP(b'')", lambda: UDP(b''), 'UDP'),
                                  ("TCP(io.BytesIO(b''))", lambda: TCP(io.BytesIO(b'')), 'TCP')):
            with self.subTest(call=label):
                with self.assertRaisesRegex(ProtocolError, rf'^{name}: no octets to parse$'):
                    call()
        with self.subTest(call="BGP(b'', version=4)"):
            with self.assertRaises(ProtocolError) as caught:
                BGP(b'', version=4)
            self.assertNamesItsFamily(caught.exception, BGP)

    def test_a_length_of_zero_is_left_to_the_member(self) -> None:
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        # positional, as a parse refuses a ``length=`` keyword (public-signatures); as on develop,
        # TCP reads a short read cut at its first field, and BGP-4 refuses its header
        layer = TCP(b'', 0)
        self.assertEqual(layer.info.get('__short_read__'), ('srcport', 0))
        self.assertEqual(layer.data, b'')
        with self.assertRaisesRegex(ProtocolError, r'^BGP-4: invalid format: 0 octet\(s\) for the header$'):
            BGPv4(b'', 0)

    def test_a_stream_that_cannot_seek_is_read_as_before(self) -> None:
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        # the check reads the octets ``__post_init__`` took from the stream, never the stream
        with pipe(b'') as stream, self.assertRaisesRegex(ProtocolError, r'^UDP: no octets to parse$'):
            UDP(stream)
        with pipe(struct.pack('>4H', 1024, 53, 8, 0)) as stream:
            self.assertEqual(UDP(stream).info.dstport, 53)

    def test_every_registered_protocol_refuses_no_octets(self) -> None:
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import ProtocolError

        for name, entry in sorted(ProtocolBase._shipped_registry.items()):
            if name in EXEMPT:
                continue
            klass = getattr(entry, 'klass', entry)
            with self.subTest(protocol=name):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with self.assertRaises(ProtocolError) as caught:
                        klass(b'')
                self.assertNamesItsFamily(caught.exception, klass)

    def test_the_exempt_classes_are_as_listed(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcap.header.protocol import Header
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.utilities.exceptions import StreamEOFError

        readers = {'FRAME': lambda: Frame(io.BytesIO(b''), num=1, header=Header(PCAP_HEADER).info),
                   'PCAPNG': lambda: PCAPNG(b'', num=1, sct=1, ctx=None)}
        self.assertLessEqual(set(EXEMPT), set(ProtocolBase._shipped_registry))
        for name, reason in sorted(EXEMPT.items()):
            klass = getattr(ProtocolBase._shipped_registry[name], 'klass', None)
            with self.subTest(protocol=name, reason=reason):
                if reason == 'abstract':
                    self.assertTrue(inspect.isabstract(klass))
                elif reason == 'reader':
                    with self.assertRaises(StreamEOFError):
                        readers[name]()
                else:
                    self.assertEqual(klass(b'').data, b'')


class BuiltLayerTests(unittest.TestCase):
    """A layer built to no octets is not refused, as it has a header to read."""

    def setUp(self) -> None:
        # the test-local protocol adds itself to ProtocolBase.__registry__
        reimport_once_per_class(self, restore=True)

    def test_a_layer_built_to_no_octets_is_not_refused(self) -> None:
        from pcapkit.corekit.fields.misc import PayloadField
        from pcapkit.corekit.infoclass import info_final
        from pcapkit.corekit.protochain import ProtoChain
        from pcapkit.protocols.data import Data
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.protocol import Protocol
        from pcapkit.protocols.schema import Schema, schema_final
        from pcapkit.utilities.exceptions import ProtocolError

        @info_final
        class EmptyData(Data):
            value: int = 0

        @schema_final
        class EmptySchema(Schema):
            payload: bytes = PayloadField(length=lambda packet: packet['__length__'], default=b'')

        class Empty(Protocol[EmptyData, EmptySchema], schema=EmptySchema, data=EmptyData):
            __layer__ = 'Internet'
            __proto__ = collections.defaultdict(lambda: None)

            @property
            def name(self) -> str:
                return 'Empty'

            @property
            def length(self) -> int:
                return 0

            def read(self, length: 'int | None' = None, **kwargs: object) -> EmptyData:
                self._next = NoPayload.from_fields()
                self._protos = ProtoChain(self.__class__, self.alias, basis=self._next.protochain)
                return EmptyData(value=1)

            def make(self, **kwargs: object) -> EmptySchema:
                return EmptySchema(payload=b'')

            @classmethod
            def index_member(cls) -> int:
                return 0

        try:
            layer = Empty.from_fields()
        except ProtocolError as error:
            self.fail(f'a built layer of no octets was refused: {error}')
        self.assertEqual(layer.data, b'')
        self.assertIsInstance(layer.info, EmptyData)


class CaptureReaderTests(unittest.TestCase):
    """The capture readers still stop at the end of a file, and read a cut record."""

    def test_a_pcap_read_to_its_end_stops(self) -> None:
        self.assertEqual(extract(PCAP_HEADER + PCAP_RECORD * 2), [b'\xde\xad\xbe\xef'] * 2)
        self.assertEqual(extract(PCAP_HEADER), [])

    def test_a_pcap_iterated_to_its_end_stops(self) -> None:
        from pcapkit.foundation.extraction import Extractor

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = Extractor(NamedBuffer(PCAP_HEADER + PCAP_RECORD), auto=False, engine='default')
            self.assertEqual(bytes(next(extractor).info.packet), b'\xde\xad\xbe\xef')
            with self.assertRaises(StopIteration):
                next(extractor)

    def test_a_pcap_record_cut_short_reads_as_before(self) -> None:
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload

        # cut by the end of the file, inside the record header and inside its packet data
        self.assertEqual(extract(PCAP_HEADER + PCAP_RECORD + PCAP_RECORD[:10]), [b'\xde\xad\xbe\xef'])
        self.assertEqual(extract(PCAP_HEADER + PCAP_RECORD + PCAP_RECORD[:18]),
                         [b'\xde\xad\xbe\xef', b'\xde\xad'])
        # cut by the snaplen to no octets: the frame reads, holding no payload
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            from pcapkit.foundation.extraction import Extractor
            extractor = Extractor(NamedBuffer(PCAP_HEADER + PCAP_RECORD_EMPTY + PCAP_RECORD), store=True,
                                  engine='default')
        frames = extractor.frame  # type: ignore[attr-defined]
        self.assertEqual(len(frames), 2)
        self.assertIsInstance(frames[0].payload, NoPayload)
        self.assertEqual(bytes(frames[1].info.packet), b'\xde\xad\xbe\xef')

    def test_a_pcapng_read_to_its_end_stops(self) -> None:
        self.assertEqual(extract(PCAPNG_SHB + PCAPNG_IDB + PCAPNG_EPB * 2), [b'\xde\xad\xbe\xef'] * 2)
        self.assertEqual(extract(PCAPNG_SHB + PCAPNG_IDB), [])

    def test_a_pcapng_block_cut_short_reads_as_before(self) -> None:
        whole = PCAPNG_SHB + PCAPNG_IDB + PCAPNG_EPB * 2
        # a tail under the twelve octets of any block ends the file
        self.assertEqual(extract(whole[:-len(PCAPNG_EPB) + 11]), [b'\xde\xad\xbe\xef'])
        # a block the end of the file cuts is read as far as it goes
        self.assertEqual(len(extract(whole[:-4])), 2)


if __name__ == '__main__':
    unittest.main()
