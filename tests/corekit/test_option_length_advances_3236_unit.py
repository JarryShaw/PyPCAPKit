# -*- coding: utf-8 -*-
"""GitHub issue #3236: an option list ends each option where its Length says.

:class:`~pcapkit.corekit.fields.collections.OptionField`, given ``option_length``,
ends each option at the octets its Length declares, whatever its fields read, so
the options after one whose Length disagrees with its layout are read where they
begin. As ruled on #3234 and #3236:

* octets the Length declares past the fields are kept raw as the option's
  ``__remainder__``, which ``pack`` writes back, so the rebuild is byte-exact;
* a Length ending inside the fields reads the option as a short read, through the
  record ``Schema.unpack`` keeps (#2680), and the option packs back that far;
* either way the option breaks its format: through
  :func:`pcapkit.utilities.conformance.nonconforming`, a parse and a rebuild warn,
  once per option, and a construction is refused;
* the readers no longer refuse such a Length (#3258), so the layer stands, and a
  PCAP-NG block reads such an option on too, even where its Length pads to its
  fields but not to their value;
* a Length declaring no octet, more than the area has left, or an end inside the
  option's own header is structural, and refused as ``ProtocolError``, as is any
  disagreement in a list whose ``_accepts_length_mismatch`` refuses one.

Each wired list has a case, with the RFC's fixed Length beside it. Every octet
string is built here. The sweep extracting every PCAP-NG option whose reader
checks its Length is
:file:`tests/protocols/misc/test_pcapng_option_length_extraction_3236_unit.py`.

"""
from __future__ import annotations

import contextlib
import struct
import unittest
from typing import TYPE_CHECKING

from tests.protocols._rebuild import reported

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): hand-picked round trips of one field type.
__tier__ = 'ALL'


def tcp(options: bytes) -> bytes:
    """A TCP header (RFC 9293 Section 3.1) carrying ``options``, padded to a word."""
    options += bytes(-len(options) % 4)
    offset = (20 + len(options)) // 4
    return struct.pack('!HHIIBBH2sH', 1234, 80, 1, 0, offset << 4, 0x02, 1024, b'\x00\x00', 0) + options


def ipv4(options: bytes, payload: bytes = b'', proto: int = 253) -> bytes:
    """An IPv4 header (RFC 791 Section 3.1) carrying ``options`` and ``payload``."""
    ihl = 5 + len(options) // 4
    return struct.pack('!BBHHHBBH4s4s', 0x40 | ihl, 0, ihl * 4 + len(payload), 1, 0, 64, proto, 0,
                       b'\x01\x02\x03\x04', b'\x05\x06\x07\x08') + options + payload


def ipv6_opts(options: bytes) -> bytes:
    """An IPv6 Destination Options header (RFC 8200 Section 4.6) of one word, carrying ``options``."""
    return bytes([0x3B, 0]) + options


def block(type_: int, body: bytes) -> bytes:
    """A little-endian PCAP-NG block of ``type_`` around ``body``."""
    return struct.pack('<II', type_, len(body) + 12) + body + struct.pack('<I', len(body) + 12)


def idb(options: bytes) -> bytes:
    """A little-endian PCAP-NG Interface Description Block carrying ``options``."""
    return block(1, struct.pack('<HHI', 1, 0, 0x40000) + options)


def nrb(options: bytes) -> bytes:
    """A little-endian PCAP-NG Name Resolution Block of its end record alone, carrying ``options``."""
    return block(4, bytes(4) + options)


#: A TCP MSS option (RFC 9293 Section 3.2: Length 4) declaring 5, whose fifth octet is
#: Echo Reply's kind (RFC 1072), then three NOPs: the issue's example.
MSS_OVER = bytes([2, 5, 0x05, 0xB4, 5, 1, 1, 1])
#: The same option declaring 3, then three NOPs and an end of the list.
MSS_UNDER = bytes([2, 3, 0x05, 1, 1, 1, 0, 0])
#: What a parse of a header holding :data:`MSS_OVER` reports.
WARNED = 'Field options has an option whose Length disagrees with its fields: '


class OptionLengthTestCase(unittest.TestCase):
    """Helpers: unpack a schema, list its options, and check its rebuild."""

    @staticmethod
    def items(options: 'list[Any]') -> 'list[tuple[str, Optional[bytes], Optional[tuple[str, int]]]]':
        """Each option's schema name, kept surplus and short read."""
        return [(type(item).__name__, item.__dict__.get('__remainder__'), item.__dict__.get('__short_read__'))
                for item in options]

    def unpack(self, schema: 'Any', raw: bytes, packet: 'Optional[dict[str, Any]]' = None,
               expected: int = 1) -> 'Any':
        """``raw`` unpacked as ``schema``, which reports ``expected`` warnings and packs back as ``raw``."""
        with reported() as messages:
            parsed = schema.unpack(raw, len(raw), dict(packet or {}))
        warned = [message for message in messages if message.startswith('warned: ')]
        self.assertEqual(len(warned), expected, messages)
        self.assertEqual(bytes(parsed).hex(), raw.hex())
        self.assertEqual(parsed.pack(dict(packet or {})).hex(), raw.hex())
        return parsed

    @contextlib.contextmanager
    def built(self, how: 'Optional[str]') -> 'Iterator[None]':
        """Read as a layer built ``how`` is, through ``constructing``."""
        from pcapkit.utilities.contextvars import constructing

        token = constructing.set(how)  # type: ignore[arg-type]
        try:
            yield
        finally:
            constructing.reset(token)


class TCPOptionLengthTests(OptionLengthTestCase):
    """TCP's option list, RFC 9293 Section 3.2: the option-length counts kind and length."""

    def test_the_issue_example(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP

        parsed = self.unpack(TCP, tcp(MSS_OVER))
        self.assertEqual(self.items(parsed.options), [('MaximumSegmentSize', b'\x05', None)]
                         + [('NoOperation', None, None)] * 3)
        self.assertEqual((parsed.options[0].length, parsed.options[0].mss), (5, 1460))
        self.assertEqual(parsed.options[0].__dict__['__remainder_offset__'], 4)

    def test_the_warning(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP

        with reported() as messages:
            TCP.unpack(tcp(MSS_OVER))
        detail = '<Option.Maximum_Segment_Size: 2> at offset 0 of 8 declares 5 octet(s), more than its fields take (4)'
        self.assertEqual(messages, [f'logged: {WARNED}{detail}', f'warned: {WARNED}{detail}'])

    def test_a_short_length_is_a_short_read(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP

        parsed = self.unpack(TCP, tcp(MSS_UNDER))
        self.assertEqual(self.items(parsed.options), [('MaximumSegmentSize', None, ('mss', 1))]
                         + [('NoOperation', None, None)] * 3 + [('EndOfOptionList', None, None)])
        self.assertEqual(len(parsed.options[0]), 3)

    def test_a_length_its_fields_match_reads_as_before(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP

        parsed = self.unpack(TCP, tcp(bytes([2, 4, 0x05, 0xB4, 1, 1, 1, 0])), expected=0)
        self.assertEqual(self.items(parsed.options), [('MaximumSegmentSize', None, None)]
                         + [('NoOperation', None, None)] * 3 + [('EndOfOptionList', None, None)])

    def test_an_option_declaring_no_length_takes_its_fields(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.transport.tcp.schema import TCP, Option

        def measure(option: 'Any') -> int:
            return -1

        self.assertIsNotNone(TCP.__fields__['options'].option_length)
        field = OptionField(length=8, base_schema=Option, type_name='kind', registry=Option.registry,
                            eool=Enum_Option.End_of_Option_List, option_length=measure)
        self.assertIs(field.option_length, measure)
        with reported() as messages:
            options = field.unpack(MSS_OVER[:4] + bytes([1, 1, 1, 0]), {})
        self.assertEqual(([type(item).__name__ for item in options], messages),
                         (['MaximumSegmentSize'] + ['NoOperation'] * 3 + ['EndOfOptionList'], []))

    def test_a_list_refusing_a_mismatch_raises(self) -> None:
        from pcapkit.const.tcp.option import Option as Enum_Option
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.transport.tcp.schema import Option, option_length
        from pcapkit.utilities.exceptions import ProtocolError

        class Refusing(OptionField):
            """A list whose ``_accepts_length_mismatch`` refuses every disagreeing option."""

            def _accepts_length_mismatch(self, option: 'Any') -> bool:
                return False

        field = Refusing(length=8, base_schema=Option, type_name='kind', registry=Option.registry,
                         eool=Enum_Option.End_of_Option_List, option_length=option_length)
        field.name = 'options'
        for raw, detail in ((MSS_OVER, r'declares 5 octet\(s\), more than its fields take \(4\)'),
                            (MSS_UNDER, r'declares 3 octet\(s\), fewer than its fields take')):
            with self.subTest(raw=raw.hex()):
                with reported() as messages, self.assertRaisesRegex(ProtocolError, f'^{WARNED}.*{detail}$'):
                    field.unpack(raw, {})
                self.assertFalse([message for message in messages if message.startswith('warned: ')], messages)

    def test_a_length_is_read_whole_only_before_the_cut(self) -> None:
        from pcapkit.corekit.fields.collections import OptionField
        from pcapkit.protocols.transport.tcp.schema import TCP

        with reported():
            option = TCP.unpack(tcp(MSS_OVER)).options[0]
        # The fields a Length is read off, the field the data ends inside, and whether the
        # Length was read whole, so that the option is read within it (#3258).
        cases = (
            ({'length'}, 'mss', True),
            ({'length'}, 'length', False),
            ({'length', 'mss'}, 'mss', False),
            ({'length'}, 'padding', False),
        )
        for names, cut, whole in cases:
            with self.subTest(names=sorted(names), cut=cut):
                self.assertIs(OptionField._read_before(option, names, cut), whole)  # pylint: disable=protected-access

    def test_a_construction_is_refused_and_a_rebuild_warns(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (tcp(MSS_OVER), tcp(MSS_UNDER)):
            with self.subTest(raw=raw.hex()):
                with self.built('fields'), self.assertRaisesRegex(ProtocolError, f'^{WARNED}'):
                    TCP.unpack(raw)
                with self.built('data'):
                    self.unpack(TCP, raw)

    def test_a_structural_length_is_refused(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        cases = {
            0: 'whose Length declares no octet',
            1: 'whose Length ends inside its own header',
            9: 'whose Length runs past its area: .* declares 9 octet\\(s\\), with 8 left',
        }
        for length, message in cases.items():
            with self.subTest(length=length), self.assertRaisesRegex(ProtocolError, message):
                TCP.unpack(tcp(bytes([2, length, 0x05, 0xB4, 1, 1, 1, 0])))

    def test_a_length_the_cut_leaves_is_the_cuts(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP

        # Cut after the MSS kind, and inside its value: the Length is the cut's zero, or past
        # the cut, so the option stands as the short read records it (#2694, #2727).
        for cut in (21, 23):
            with self.subTest(cut=cut):
                parsed = self.unpack(TCP, tcp(MSS_OVER)[:cut], expected=0)
                self.assertEqual(type(parsed.options[0]).__name__, 'MaximumSegmentSize')
                self.assertIsNotNone(parsed.options[0].__dict__.get('__short_read__'))

    def test_behind_ipv4_the_layer_stands(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        with reported() as messages:
            layer = IPv4(ipv4(b'', tcp(MSS_OVER), proto=6))
        # TCP's reader no longer refuses an MSS Length other than 4 (#3258), so the layer
        # stands where it stayed raw (#2588), and the option list warns once.
        detail = '<Option.Maximum_Segment_Size: 2> at offset 0 of 8 declares 5 octet(s), more than its fields take (4)'
        self.assertEqual((type(layer.payload).__name__, messages),
                         ('TCP', [f'logged: {WARNED}{detail}', f'warned: {WARNED}{detail}']))
        self.assertEqual(layer.payload.info.options[2]['__declared__'], MSS_OVER[:5])

    def test_the_surplus_follows_the_option(self) -> None:
        from pcapkit.protocols.transport.tcp.schema import TCP, MaximumSegmentSize
        from pcapkit.utilities.exceptions import FieldValueError

        with reported():
            option = TCP.unpack(tcp(MSS_OVER)).options[0]
        field = TCP.__fields__['options']
        rebuilt = MaximumSegmentSize.from_dict(option.to_dict())
        self.assertEqual(field.pack([rebuilt], {}), bytes(MSS_OVER[:5]))

        # NOTE: Packing to a width other than the one the surplus was read at drops it.
        rebuilt.__dict__['__remainder_offset__'] = 3
        self.assertEqual(field.pack([rebuilt], {}), bytes(MSS_OVER[:4]))
        # NOTE: The list holds options alone, so octets are refused (#4256).
        with self.assertRaisesRegex(FieldValueError, 'octets, not a list of options'):
            field.pack(b'\x01\x01', {})


class IPv6OptsOptionLengthTests(OptionLengthTestCase):
    """IPv6-Opts' option list, RFC 8200 Section 4.2: ``Opt Data Len`` leaves out type and length."""

    def test_a_length_past_the_fields(self) -> None:
        from pcapkit.protocols.internet.ipv6_opts.schema import IPv6_Opts

        # Tunnel Encapsulation Limit, of Opt Data Len 1 (RFC 2473 Section 5.1), declaring 2:
        # its surplus octet is a Pad1's type, so ``PadN`` follows it, not ``Pad1``.
        parsed = self.unpack(IPv6_Opts, ipv6_opts(bytes.fromhex('040205000100')))
        self.assertEqual(self.items(parsed.options), [('TunnelEncapsulationLimitOption', b'\x00', None),
                                                      ('PadOption', None, None)])
        self.assertEqual((parsed.options[0].limit, parsed.options[1].len), (5, 0))

    def test_a_length_inside_the_fields(self) -> None:
        from pcapkit.protocols.internet.ipv6_opts.schema import IPv6_Opts

        # Router Alert, of Opt Data Len 2 (RFC 2711 Section 2.1), declaring 1.
        parsed = self.unpack(IPv6_Opts, ipv6_opts(bytes.fromhex('050100010100')))
        self.assertEqual(self.items(parsed.options), [('RouterAlertOption', None, ('alert', 1)),
                                                      ('PadOption', None, None)])
        self.assertEqual(parsed.options[1].len, 1)

    def test_pad1_takes_one_octet(self) -> None:
        from pcapkit.protocols.internet.ipv6_ext.schema import option_length
        from pcapkit.protocols.internet.ipv6_opts.schema import IPv6_Opts

        parsed = self.unpack(IPv6_Opts, ipv6_opts(bytes.fromhex('000001020000')), expected=0)
        self.assertEqual([option_length(item) for item in parsed.options], [1, 1, 4])


class PCAPNGOptionLengthTests(OptionLengthTestCase):
    """PCAP-NG options: a Length of value octets, padded to 32 bits after the type and Length.

    An area holding an option whose Length disagrees with its fields is read on, as the
    other lists read theirs, however the Length disagrees (#3258); one an option runs
    past is still kept as captured (#1325).

    """

    PACKET = {'byteorder': 'little'}

    #: ``if_tsresol``, of length 1, declaring 2: the end of the options is at offset 8.
    OVER = bytes.fromhex('09000200 06aa0000 00000000')
    #: ``if_MACaddr``, of length 6, declaring 4.
    UNDER = bytes.fromhex('06000400 01020304 00000000')
    #: ``ns_dnsIP4addr``, of length 4 and no padding, declaring 3: both take 8 octets.
    PADDED = bytes.fromhex('03000300 01020304 00000000')

    def assertReadOn(self, raw: bytes, detail: str) -> 'list[Any]':  # pylint: disable=invalid-name
        """``raw`` reads its options on, reporting ``detail`` of the first, and returns their items."""
        from pcapkit.protocols.misc.pcapng.schema import PCAPNG

        options = self.unpack(PCAPNG, raw, self.PACKET).block.options
        with reported() as messages:
            PCAPNG.unpack(raw, len(raw), dict(self.PACKET))
        self.assertEqual(messages, [f'logged: {WARNED}{detail}', f'warned: {WARNED}{detail}'])
        return self.items(options)

    def test_a_length_past_the_fields_reads_on(self) -> None:
        items = self.assertReadOn(idb(self.OVER), '<OptionType.if_tsresol: 9> at offset 0 of 12 declares '
                                                  '8 octet(s), more than its fields take (7)')
        self.assertEqual(items, [('IF_TSResolOption', b'\x00', None), ('EndOfOption', None, None)])

    def test_a_length_inside_the_fields_reads_on(self) -> None:
        items = self.assertReadOn(idb(self.UNDER), '<OptionType.if_MACaddr: 6> at offset 0 of 12 declares '
                                                   '8 octet(s), fewer than its fields take')
        self.assertEqual(items, [('IF_MACAddrOption', None, ('interface', 4)), ('EndOfOption', None, None)])

    def test_a_length_padding_to_the_fields_reads_on(self) -> None:
        items = self.assertReadOn(nrb(self.PADDED), '<OptionType.ns_dnsIP4addr: 3> at offset 0 of 12 '
                                                    'declares 3 octet(s) of value, where its fields read 4')
        self.assertEqual(items, [('NS_DNSIP4AddrOption', None, None), ('EndOfOption', None, None)])

    def test_a_construction_is_refused_and_a_rebuild_reads_on(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import PCAPNG
        from pcapkit.utilities.exceptions import ProtocolError

        for raw in (idb(self.OVER), idb(self.UNDER), nrb(self.PADDED)):
            with self.subTest(raw=raw.hex()):
                with self.built('fields'), self.assertRaisesRegex(ProtocolError, f'^{WARNED}'):
                    PCAPNG.unpack(raw, len(raw), dict(self.PACKET))
                with self.built('data'):
                    self.assertNotIsInstance(self.unpack(PCAPNG, raw, self.PACKET).block.options[0], bytes)

    def test_the_padded_length(self) -> None:
        from pcapkit.protocols.misc.pcapng.schema import option_length

        lengths = [option_length({'length': n}) for n in (0, 1, 4, 5)]  # type: ignore[arg-type]
        self.assertEqual(lengths, [4, 8, 8, 12])


class OtherListsOptionLengthTests(OptionLengthTestCase):
    """The other lists wired: IPv4, ICMPv6 Neighbor Discovery and SCTP chunks."""

    def test_ipv4(self) -> None:
        from pcapkit.protocols.internet.ipv4.schema import IPv4

        # Router Alert, of Length 4 (RFC 2113 Section 2.1), declaring 5.
        parsed = self.unpack(IPv4, ipv4(bytes.fromhex('9405000000010100')))
        self.assertEqual(self.items(parsed.options), [('RTRALTOption', b'\x00', None)]
                         + [('NOPOption', None, None)] * 2 + [('EOOLOption', None, None)])

    def test_icmpv6_nd(self) -> None:
        from pcapkit.protocols.internet.icmpv6.schema import ICMPv6

        # A Router Solicitation's MTU option, of Length 1 (RFC 4861 Section 4.6.4), declaring 2,
        # then a Source Link-layer Address option.
        raw = (bytes([133, 0, 0, 0]) + bytes(4) + bytes([5, 2]) + bytes(2) + struct.pack('!I', 1500) + bytes(8)
               + bytes([1, 1]) + bytes(6))
        parsed = self.unpack(ICMPv6, raw)
        self.assertEqual(self.items(parsed.data.options), [('MTUOption', bytes(8), None),
                                                           ('LinkLayerAddressOption', None, None)])
        self.assertEqual(parsed.data.options[0].mtu, 1500)

    def test_sctp(self) -> None:
        from pcapkit.protocols.transport.sctp.schema import SCTP

        # SHUTDOWN, of Length 8 (RFC 9260 Section 3.3.8), declaring 12, then SHUTDOWN COMPLETE.
        common = struct.pack('!HHII', 1, 2, 3, 0)
        raw = common + struct.pack('!BBHI', 7, 0, 12, 99) + bytes(4) + struct.pack('!BBH', 14, 0, 4)
        parsed = self.unpack(SCTP, raw)
        self.assertEqual(self.items(parsed.chunks), [('ShutdownChunk', bytes(4), None),
                                                     ('ShutdownCompleteChunk', None, None)])

        # Declaring 6, padded to 8, it ends with its Cumulative TSN Ack, so its padding reads none.
        raw = common + struct.pack('!BBH', 7, 0, 6) + bytes([0, 99, 0, 0]) + struct.pack('!BBH', 14, 0, 4)
        parsed = self.unpack(SCTP, raw)
        self.assertEqual(self.items(parsed.chunks), [('ShutdownChunk', None, ('padding', 0)),
                                                     ('ShutdownCompleteChunk', None, None)])


if __name__ == '__main__':
    unittest.main()
