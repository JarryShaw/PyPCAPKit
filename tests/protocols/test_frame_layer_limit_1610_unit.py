# -*- coding: utf-8 -*-
"""A frame is dissected to 64 layers, and no further.

This guards against GitHub issue #1610: each layer dissects the next one from
inside its own parse, so without a limit deep nesting of any protocol runs into
Python's recursion limit, and :func:`~pcapkit.corekit.decorators.beholder`
catches the ``RecursionError`` and leaves the rest raw, silently. From a script
on Python 3.14, TCP was lost behind 108 IPv4 headers in IPv4, or behind 200
stacked 802.1Q tags. #1604 bounds one chain of extension headers, but its count
restarts at every tunnel.

Every frame stops at
:data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT` layers, counted along its
protocol chain from the first layer its record carries, through tunnels, tags
and extension headers alike: what follows is kept as
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`, with one
:exc:`~pcapkit.utilities.warnings.ProtocolWarning`.

Every case builds its own octets in memory and reads no capture. Classes are
imported inside each test, after :func:`~tests._support.reimport_once_per_class`.

"""

import contextlib
import gc
import io
import itertools
import logging
import struct
import time
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import close_extractor, reimport_once_per_class, scale_timeout, time_limit
from tests.foundation import _roundtrip as wire
from tests.protocols._rebuild import Logged, depth

if TYPE_CHECKING:
    from typing import Callable, Iterator, Optional

#: Test tier (#1958): exercises integer, bytes and struct edge cases, whose limits
#: differ by interpreter.
__tier__ = 'ALL'

#: Little-endian PCAP global header: v2.4, snaplen 65535, Ethernet.
GLOBAL = bytes.fromhex('d4c3b2a1' '0200' '0400' '00000000' '00000000' 'ffff0000' '01000000')

#: EtherType naming each layer, from Ethernet or an 802.1Q tag.
ETHERTYPE = {'ipv4': 0x0800, 'ipv6': 0x86DD, 'vlan': 0x8100}
#: Protocol number naming each layer, from IP or an extension header.
PROTO = {'ipv4': 4, 'ipv6': 41, 'opts': 60, 'tcp': 6}

#: Frames longer than the limit, in layers: by one, and by far.
PAST = (65, 1000)

#: Layer by layer, after Ethernet, and each ending in TCP: ``count`` layers in
#: all, Ethernet the first and TCP the last.
SHAPES = {
    'IPv4 in IPv4': lambda count: ['ipv4'] * (count - 2) + ['tcp'],
    'IPv6 in IPv6': lambda count: ['ipv6'] * (count - 2) + ['tcp'],
    '802.1Q tags': lambda count: ['vlan'] * (count - 3) + ['ipv4', 'tcp'],
    # Tags, then IPv4 and IPv6 in turn, with Destination Options between them:
    # dissected one by one after IPv4, walked by IPv6.
    'mixed': lambda count: (['vlan'] * 3 + list(itertools.islice(itertools.cycle(
        ['ipv4', 'opts', 'opts', 'ipv6', 'opts', 'opts', 'opts']), count - 5)) + ['tcp']),
}


#: A TCP header whose Data Offset claims 32 octets, all of them present: snap
#: four off and the parser rejects it, leaving it to the #1518 fall-back.
SNAPPABLE = (struct.pack('!HHIIBBHHH', 40000, 9, 1, 0, 8 << 4, 0x10, 65535, 0, 0)
             + bytes.fromhex('020405b4' '01030306' '01010402'))


def octets(layers: 'list[str]', sport: int = 40000, segment: 'Optional[bytes]' = None) -> bytes:
    """The octets of ``layers``, outermost first, the last of them TCP from
    ``sport``, or ``segment`` if given."""
    data, inner = b'', None
    for name in reversed(layers):
        if name == 'tcp':
            data = wire.tcp(b'payload', seq=1, sport=sport) if segment is None else segment
        elif name == 'ipv4':
            data = wire.ipv4(data, proto=PROTO[inner])
        elif name == 'ipv6':
            data = wire.ipv6(data, nxt=PROTO[inner])
        elif name == 'opts':  # Hdr Ext Len 0, one PadN
            data = bytes([PROTO[inner], 0, 1, 4, 0, 0, 0, 0]) + data
        else:  # an 802.1Q tag: TCI 0, then the inner EtherType
            data = bytes(2) + ETHERTYPE[inner].to_bytes(2, 'big') + data
        inner = name
    return data


def ethernet(layers: 'list[str]', sport: int = 40000, segment: 'Optional[bytes]' = None) -> bytes:
    """An Ethernet frame carrying ``layers``."""
    return wire.ethernet(octets(layers, sport, segment), ETHERTYPE[layers[0]])


def record(data: bytes, snapped: int = 0) -> bytes:
    """A PCAP record of ``data``, with its last ``snapped`` octets left uncaptured."""
    captured = data[:len(data) - snapped]
    return struct.pack('<IIII', 1_500_000_000, 0, len(captured), len(data)) + captured


@contextlib.contextmanager
def collector_held_off() -> 'Iterator[None]':
    """One collection, then the collector held off until the body has left.

    Entered before :func:`~tests._support.time_limit`, so that the deadline is
    armed after the collection: a collection walks the worker's whole heap, and
    its cost follows the tests run before on the same worker, not the parse the
    deadline guards (#4494).
    """
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        yield
    finally:
        if enabled:
            gc.enable()


def best(parse: 'Callable[[bytes], object]', data: bytes,
         clock: 'Callable[[], float]' = time.perf_counter) -> float:
    """The quickest of three timed calls of ``parse(data)``, with the collector held off.

    #2160: a deep frame is tens of times the octets of a short one, and on PyPy
    each parse of it sets off steps of the major collection where a short one
    sets off none. Their cost grows with the worker's whole heap rather than
    with the frame, and lands on every deep parse alike, so the quickest of
    three does not escape it. A collection first, from
    :func:`collector_held_off`, then none while timing, leaves the parse alone
    measured, as :mod:`timeit` does.
    """
    enabled = gc.isenabled()
    gc.disable()
    try:
        times = []
        for _ in range(3):
            start = clock()
            parse(data)
            times.append(clock() - start)
    finally:
        if enabled:
            gc.enable()
    return min(times)


def bounded(short: float, deep: float) -> bool:
    """Whether a deep frame took about as long as a short one, both cut at the limit."""
    return deep < 4 * short + 0.05


def chains(carrier: 'str', count: 'int', times: 'int') -> 'list[str]':
    """``times`` tunnels of ``carrier``, each carrying ``count`` Destination Options headers."""
    return ([carrier] + ['opts'] * count) * times + ['tcp']


def recursion(entry: 'logging.LogRecord') -> 'Optional[str]':
    """The message of ``entry`` if it reports a recursion error, for :class:`Logged`."""
    message = entry.getMessage()
    return message if 'recursion' in message.lower() else None


class FrameLayerLimitTests(unittest.TestCase):
    """C.f. #1610."""

    def setUp(self) -> None:
        # Extracting with reassembly swaps Extractor.__reassembly__'s descriptors for their
        # classes, which a later class on a shared import would read as descriptors.
        reimport_once_per_class(self, restore=True)

    def frame(self, data: bytes, snapped: int = 0, **kwargs: object) -> 'tuple[object, list[str]]':
        """The PCAP frame of ``data``, and the messages of the ProtocolWarnings it gave."""
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcap.header.protocol import Header
        from pcapkit.utilities.warnings import ProtocolWarning

        header = Header(GLOBAL).info
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            parsed = Frame(io.BytesIO(record(data, snapped)), num=1, header=header, **kwargs)
        return parsed, [str(item.message) for item in caught if issubclass(item.category, ProtocolWarning)]

    def raw_of(self, parsed: object) -> object:
        """The first :class:`~pcapkit.protocols.misc.raw.protocol.Raw` layer of ``parsed``."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        layer = parsed
        while not isinstance(layer, Raw):
            layer = layer.payload  # type: ignore[attr-defined]
        return layer

    def assert_cut(self, layers: 'list[str]', parsed: object, messages: 'list[str]') -> None:
        """``parsed`` is the frame of ``layers``, cut at the 65th, with one warning."""
        self.assertNotIn('TCP', parsed)
        self.assertEqual(len(parsed.protochain), 65)  # type: ignore[attr-defined]
        self.assertEqual(len(messages), 1, messages)
        self.assertIn('limit of 64 layers', messages[0])

        # the 65th layer is the 64th after Ethernet, and the rest is kept as captured
        layer = self.raw_of(parsed)
        self.assertEqual(bytes(layer.data), octets(layers[63:]))  # type: ignore[attr-defined]
        self.assertEqual(layer.info.error, messages[0])  # type: ignore[attr-defined]
        named = ETHERTYPE if layers[62] == 'vlan' else PROTO
        self.assertEqual(int(layer.info.protocol), named[layers[63]])  # type: ignore[attr-defined]

    def test_the_limit_is_64(self) -> None:
        from pcapkit.utilities import config

        self.assertEqual(config.FRAME_LAYER_LIMIT, 64)

    def test_a_frame_of_64_layers_is_dissected_to_the_tcp(self) -> None:
        # Guard: below the recursion cut-off #1610 is about, so this holds
        # without the fix too.
        for shape, build in SHAPES.items():
            with self.subTest(shape=shape):
                parsed, messages = self.frame(ethernet(build(64)))
                self.assertIn('TCP', parsed)
                # the 64 layers, then the TCP payload, left raw
                self.assertEqual(len(parsed.protochain), 65)  # type: ignore[attr-defined]
                self.assertEqual(messages, [])

    def test_a_frame_past_64_layers_stops_at_the_limit(self) -> None:
        for shape, build in SHAPES.items():
            for count in PAST:
                with self.subTest(shape=shape, count=count):
                    layers = build(count)
                    parsed, messages = self.frame(ethernet(layers))
                    self.assert_cut(layers, parsed, messages)

    def test_tunnels_between_extension_header_chains_do_not_restart_the_count(self) -> None:
        # Three chains of 30, each under the extension header limit of 32, and
        # each in a tunnel of its own: the third chain's first header is the 65th
        # layer.
        for carrier in ('ipv4', 'ipv6'):
            with self.subTest(carrier=carrier):
                layers = chains(carrier, 30, 3)
                parsed, messages = self.frame(ethernet(layers))
                self.assert_cut(layers, parsed, messages)
                names = str(parsed.protochain).split(':')  # type: ignore[attr-defined]
                self.assertEqual(names.count('IPv6-Opts'), 60)

    def test_what_a_walked_header_dissects_counts_after_every_header_walked(self) -> None:
        # IPv6 walks its extension headers in a loop, but ESP dissects its
        # decrypted payload itself, walked or not. Behind 30 headers walked,
        # ESP is the 33rd layer, so a TCP behind 31 IPv4 headers in it is the
        # 65th. ESP-NULL decrypts with no keys.
        from pcapkit.const.ipv6.extension_header import ExtensionHeader
        from pcapkit.corekit.context import ContextRegistry
        from pcapkit.protocols.internet.esp.protocol import ESPContext, SecurityAssociation

        registry = ContextRegistry.make(ESPContext(SecurityAssociation(spi=7)))
        walked = b''.join(bytes([60 if index < 29 else 50, 0, 1, 4, 0, 0, 0, 0]) for index in range(30))
        for nested, cut in ((30, False), (31, True)):
            with self.subTest(nested=nested):
                inner = octets(['ipv4'] * nested + ['tcp'])
                pad = -(len(inner) + 2) % 4  # ESP-NULL: padding, its length, Next Header 4
                esp = struct.pack('!II', 7, 1) + inner + bytes(range(1, pad + 1)) + bytes([pad, 4])
                parsed, messages = self.frame(wire.ethernet(wire.ipv6(walked + esp, nxt=60), 0x86DD),
                                              context=registry)

                # walked as an extension header, ESP refuses ``payload`` and
                # ``protochain``, so what it dissected is read off ``_next``
                names, layer = [], parsed.payload.payload.extension_headers[ExtensionHeader.ESP]  # type: ignore[attr-defined]
                while layer._next.__class__.__name__ not in ('Raw', 'NoPayload'):  # pylint: disable=protected-access
                    layer = layer._next  # pylint: disable=protected-access
                    names.append(layer.__class__.__name__)
                self.assertEqual(names, ['IPv4'] * nested + ([] if cut else ['TCP']))
                self.assertEqual(layer._next._past_layer_limit, cut)  # pylint: disable=protected-access
                self.assertEqual(len(messages), int(cut), messages)

    def test_where_both_limits_fall_on_one_layer_it_warns_once(self) -> None:
        # Guard: the 33rd header in a row is also the 65th layer, and the
        # extension header limit, which holds without the #1610 limit too, is the
        # one named.
        for carrier in ('ipv4', 'ipv6'):
            with self.subTest(carrier=carrier):
                layers = ['ipv4'] * 30 + [carrier] + ['opts'] * 40 + ['tcp']
                parsed, messages = self.frame(ethernet(layers))
                self.assertNotIn('TCP', parsed)
                self.assertEqual(len(messages), 1, messages)
                self.assertIn('limit of 32 headers', messages[0])
                self.assertEqual(len(parsed.protochain), 65)  # type: ignore[attr-defined]

    def test_the_count_is_per_frame(self) -> None:
        from pcapkit import extract

        # one TCP flow per frame, and so one datagram per frame dissected to its TCP
        lengths = (64, 65, 64, 1000, 64)
        data = GLOBAL + b''.join(record(ethernet(SHAPES['IPv4 in IPv4'](count), 40000 + number))
                                 for number, count in enumerate(lengths))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            extractor = extract(fin=io.BytesIO(data), engine='default', reassembly=['tcp'])
        close_extractor(extractor)
        self.assertEqual(['TCP' in frame for frame in extractor.frame], [True, False, True, False, True])
        self.assertEqual(sorted(datagram.index[0] for datagram in extractor.reassembly.tcp), [1, 3, 5])

    def test_a_tcp_segment_past_the_limit_is_not_read_back_out_of_the_raw(self) -> None:
        # The layer past the limit is kept raw with an ``error``, as a TCP header
        # the parser rejected is, and in every shape here the IP layer above it
        # carries TCP. ``tcp_segment`` reads the fixed header of a rejected one
        # (#1518), and read this one too, so the TCP 65th layer was reassembled.
        from pcapkit.toolkit.pcap import tcp_segment

        for shape, build in SHAPES.items():
            with self.subTest(shape=shape):
                parsed, _ = self.frame(ethernet(build(65)))
                self.assertIsNone(tcp_segment(parsed))
                whole, _ = self.frame(ethernet(build(64)))
                self.assertIsNotNone(tcp_segment(whole))

        # A header the parser rejected is still read below the limit, but not
        # past it.
        for count, read in ((3, True), (64, True), (65, False)):
            with self.subTest(rejected=count):
                parsed, _ = self.frame(ethernet(SHAPES['IPv4 in IPv4'](count), segment=SNAPPABLE), snapped=4)
                self.assertNotIn('TCP', parsed)
                segment = tcp_segment(parsed)
                self.assertEqual(segment is not None, read)
                if read:
                    self.assertEqual((segment.srcport, segment.dstport, len(segment.header)), (40000, 9, 28))

    def test_a_protocol_constructed_directly_counts_from_the_layer_below_it(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        layers = SHAPES['IPv4 in IPv4'](66)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            whole = Ethernet(ethernet(layers[1:]))
            cut = Ethernet(ethernet(layers))
        self.assertIn('TCP', whole)
        self.assertNotIn('TCP', cut)
        self.assertEqual(len(caught), 1, [str(item.message) for item in caught])
        self.assertEqual(len(cut.protochain), 66)

    def test_no_recursion_error_at_any_depth_and_the_time_stays_bounded(self) -> None:
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        cases = {'IPv4 in IPv4': 3000, '802.1Q tags': 10000, 'IPv6 in IPv6': 1500, 'mixed': 3000}
        # the collection first, before the deadline is armed (#4494)
        with collector_held_off(), time_limit(scale_timeout(60)), warnings.catch_warnings(), \
                Logged(recursion) as logged:
            warnings.simplefilter('ignore')
            for shape, count in cases.items():
                with self.subTest(shape=shape):
                    build = SHAPES[shape]
                    short, deep = best(Ethernet, ethernet(build(66))), best(Ethernet, ethernet(build(count)))
                    self.assertTrue(bounded(short, deep), (short, deep))
        self.assertEqual(logged.messages, [])

    def test_a_cut_frame_rebuilds_byte_exact_and_warns_once_as_parsing_it_does(self) -> None:
        # Each layer rebuilt parses its own octets again, and each such parse
        # reaches the limit, so the rebuild warned once a layer: 65 times. A frame
        # past the limit by far is parsed in the test above, and rebuilt in the
        # one below it (#3649).
        from pcapkit.protocols.link.ethernet.protocol import Ethernet
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcap.header.protocol import Header
        from pcapkit.utilities.warnings import ProtocolWarning

        header = Header(GLOBAL).info
        shapes = dict(SHAPES, chains=lambda count: chains('ipv4', 30, count // 31 + 1))
        with Logged(recursion) as logged:
            for shape, build in shapes.items():
                with self.subTest(shape=shape):
                    data = ethernet(build(65))
                    parsed, messages = self.frame(data)
                    self.assertEqual(parsed.data, record(data))  # type: ignore[attr-defined]
                    self.assertEqual(len(messages), 1, messages)
                    for info in (parsed.info, parsed.info.to_dict()):  # type: ignore[attr-defined]
                        with self.subTest(info=type(info).__name__):
                            with warnings.catch_warnings(record=True) as caught:
                                warnings.simplefilter('always')
                                rebuilt = Frame.from_data(info, num=1, header=header)
                            self.assertEqual(rebuilt.data, record(data))
                            self.assertEqual(str(rebuilt.protochain), str(parsed.protochain))  # type: ignore[attr-defined]
                            self.assertEqual([str(item.message) for item in caught
                                              if issubclass(item.category, ProtocolWarning)], messages)

                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        packet = Ethernet(data)
                        self.assertEqual(Ethernet.from_data(packet.info.to_dict()).data, data)
        self.assertEqual(logged.messages, [])

    def test_rebuilding_a_cut_frame_goes_no_deeper_than_parsing_it(self) -> None:
        # Each layer rebuilt parses its own octets again, so were it to count
        # from itself, the rebuild would go 64 layers below every layer of the
        # frame, nearly twice as deep as the parse, and past the recursion limit.
        # It may go a frame or two deeper than the parse, from ``from_data``
        # itself, but not a layer's worth.
        from pcapkit.protocols.link.ethernet.protocol import Ethernet

        for carrier in ('ipv4', 'ipv6'):
            with self.subTest(carrier=carrier), warnings.catch_warnings(), Logged(recursion) as logged:
                warnings.simplefilter('ignore')
                data = ethernet(chains(carrier, 30, 33) if carrier == 'ipv4' else SHAPES['IPv6 in IPv6'](1000))
                info = Ethernet(data).info.to_dict()
                parsing = depth(lambda: Ethernet(data))  # pylint: disable=cell-var-from-loop
                rebuilding = depth(lambda: Ethernet.from_data(info))  # pylint: disable=cell-var-from-loop
                self.assertLess(rebuilding - parsing, 9, (parsing, rebuilding))
                self.assertEqual(logged.messages, [])


class TimingBoundTests(unittest.TestCase):
    """C.f. #2160 and #4494: :func:`collector_held_off`, :func:`best` and :func:`bounded`, timed by a made-up clock."""

    #: On run 40161694146, pypy3.10 timed the short IPv6 frame at 0.0125 s, and
    #: the deep one 0.125 s slower, which #2160 puts down to the collector.
    SHORT, TAX = 0.0125, 0.125

    def timed(self, cost: 'Callable[[bytes], float]') -> 'tuple[Callable[[bytes], None], Callable[[], float]]':
        """A parse advancing a made-up clock by ``cost(data)``, and the clock."""
        now = [0.0]

        def parse(data: bytes) -> None:
            now[0] += cost(data)

        return parse, lambda: now[0]

    def restore_collector(self) -> None:
        """Leave the collector enabled or not, as the test found it."""
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)

    def test_the_collector_is_held_off_while_timing(self) -> None:
        self.restore_collector()
        gc.enable()
        # the deep frame pays the collector's share only while it may run
        parse, clock = self.timed(lambda data: self.SHORT + (self.TAX if data == b'deep' and gc.isenabled() else 0))
        short, deep = best(parse, b'short', clock), best(parse, b'deep', clock)
        self.assertAlmostEqual(short, self.SHORT)
        self.assertAlmostEqual(deep, self.SHORT)
        self.assertTrue(bounded(short, deep))
        # and the bound itself still refuses what run 40161694146 measured
        self.assertFalse(bounded(self.SHORT, self.SHORT + self.TAX))

    def test_one_collection_then_none_until_the_body_has_left(self) -> None:
        # #4494: best() itself collects nothing, so no collection runs inside a
        # deadline armed after collector_held_off().
        self.restore_collector()
        gc.enable()
        parse, clock = self.timed(lambda data: self.SHORT)
        with mock.patch.object(gc, 'collect', wraps=gc.collect) as collect:
            with collector_held_off():
                self.assertEqual(collect.call_count, 1)
                self.assertFalse(gc.isenabled())
                for data in (b'short', b'deep'):
                    best(parse, data, clock)
                    self.assertFalse(gc.isenabled())
            self.assertEqual(collect.call_count, 1)

    def test_the_collector_is_left_as_it_was(self) -> None:
        self.restore_collector()

        def fail(data: bytes) -> None:
            raise ValueError(data)

        def held_off(data: bytes) -> None:
            with collector_held_off():
                fail(data)

        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                (gc.enable if enabled else gc.disable)()
                best(lambda data: None, b'')
                self.assertEqual(gc.isenabled(), enabled)
                with collector_held_off():
                    pass
                self.assertEqual(gc.isenabled(), enabled)
                for call in (lambda: best(fail, b''), lambda: held_off(b'')):
                    with self.assertRaises(ValueError):
                        call()
                    self.assertEqual(gc.isenabled(), enabled)

    def test_a_parse_that_grows_with_the_layers_breaches_the_bound(self) -> None:
        # The deep IPv6 frame of the test above: 1500 layers, against 66.
        per_layer = self.SHORT / 66
        for name, cost in (('linear', lambda layers: per_layer * layers),
                           ('quadratic', lambda layers: per_layer * layers * layers / 66)):
            with self.subTest(growth=name):
                parse, clock = self.timed(lambda data: cost(len(data)))  # pylint: disable=cell-var-from-loop
                short, deep = best(parse, bytes(66), clock), best(parse, bytes(1500), clock)
                self.assertAlmostEqual(short, self.SHORT)
                self.assertFalse(bounded(short, deep), (short, deep))


if __name__ == '__main__':
    unittest.main()
