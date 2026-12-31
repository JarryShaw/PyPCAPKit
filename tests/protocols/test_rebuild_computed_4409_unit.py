# -*- coding: utf-8 -*-
"""A rebuild refuses a field it neither takes nor computes, rather than dropping the value given (#4409).

:meth:`Protocol.from_data <pcapkit.protocols.protocol.Protocol.from_data>` took
every field of a data model, but gave ``make`` only the ones it names or aliases,
so a field it neither takes nor computes, as IPv4's ``version``, was dropped: a
caller changing it got the original octets back, unwarned. A protocol now declares
the fields its rebuild computes in ``__rebuild_computed__``, beside
``__rebuild_aliases__``, and ``from_data`` refuses any other untaken field whose
value the rebuild's parse does not hold. A parsed model rebuilds as before, and a
computed field left stale by an edit, as a Length, is computed afresh.

Every case builds its own packet in memory, so this belongs to the unit tier.

"""
from __future__ import annotations

import importlib.util
import unittest
import warnings

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Test tier (#1958): a few packets per declaring family, no sweep.
__tier__ = 'LATEST'


def _ipv4() -> 'bytes':
    """An IPv4 header carrying four octets."""
    from pcapkit.protocols.internet.ipv4.protocol import IPv4

    return bytes(IPv4.from_fields(src='10.0.0.1', dst='10.0.0.2', options=[], payload=b'abcd'))


def _tcp() -> 'bytes':
    """A TCP header carrying a Maximum Segment Size and a Timestamps option."""
    from pcapkit.protocols.transport.tcp.protocol import TCP

    return bytes(TCP.from_fields(srcport=1, dstport=2, options=[(2, {'mss': 1460}), (8, {'timestamp': 1, 'echo': 2})]))


def _strict_tcp() -> 'type':
    """A TCP that declares an option's ``length`` none it computes, so a stale one is checked."""
    from pcapkit.protocols.transport.tcp.data import TCP as Data_TCP
    from pcapkit.protocols.transport.tcp.data import Option as Data_Option
    from pcapkit.protocols.transport.tcp.protocol import TCP

    class StrictTCP(TCP):
        """TCP whose rebuild checks an option's ``length``."""

        __rebuild_computed__ = {
            Data_TCP: ('hdr_len', 'checksum_status', 'connection'),
            Data_Option: ('kind',),
        }

    return StrictTCP


def _ipv4_timestamp() -> 'bytes':
    """An IPv4 header carrying a Timestamp option of length 10, its last two octets ``07 07`` past its one entry."""
    option = bytes([68, 10, 9, 0, 0, 0, 0, 1, 7, 7, 0, 0])
    header = bytearray(_ipv4()[:20])
    header[0] = 0x40 | (5 + len(option) // 4)
    packet = header + option + b'abcd'
    packet[2:4] = len(packet).to_bytes(2, 'big')
    return bytes(packet)


def _with_first(options: 'object', **fields: 'object') -> 'object':
    """``options``, an ``OrderedMultiDict``, with ``fields`` changed in its first item."""
    from pcapkit.corekit.multidict import OrderedMultiDict

    items = list(options.items(multi=True))  # type: ignore[attr-defined]
    code, first = items[0]
    return OrderedMultiDict([(code, type(first).from_dict({**first.to_dict(), **fields})), *items[1:]])


def _options_with(info: 'object', **fields: 'object') -> 'dict[str, object]':
    """The ``to_dict()`` of a parsed TCP ``info`` with ``fields`` changed in its first option."""
    return {**info.to_dict(), 'options': _with_first(info.options, **fields)}  # type: ignore[attr-defined]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RebuildComputedTests(unittest.TestCase):
    """``from_data`` against the ``__rebuild_computed__`` a protocol declares."""

    def test_parsed_model_rebuilds_as_parsed(self) -> 'None':
        """A parsed model, and its ``to_dict()``, rebuild the octets parsed, with no warning."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        for cls, octets in ((IPv4, _ipv4()), (TCP, _tcp()), (_strict_tcp(), _tcp())):
            info = cls(octets).info
            for given in (info, info.to_dict()):
                with self.subTest(cls=cls.__name__, form=type(given).__name__), warnings.catch_warnings():
                    warnings.simplefilter('error')
                    self.assertEqual(bytes(cls.from_data(given)), octets)

    def test_changed_dropped_field_is_refused(self) -> 'None':
        """IPv4's ``version``, which ``make`` writes as 4, is refused changed, naming the values."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        info = IPv4(_ipv4()).info
        with self.assertRaisesRegex(ProtocolError, r'IPv4: .*neither takes nor computes.*version 5 \(rebuilt as 4\)'):
            IPv4.from_data({**info.to_dict(), 'version': 5})

    def test_stale_computed_field_is_computed_afresh(self) -> 'None':
        """A Header Length, a checksum's status or an option's Length left stale rebuilds as computed."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        ipv4 = IPv4(_ipv4()).info
        tcp = TCP(_tcp()).info
        cases = (
            (IPv4, {**ipv4.to_dict(), 'hdr_len': 60}, _ipv4()),
            (IPv4, {**ipv4.to_dict(), 'checksum_status': None}, _ipv4()),
            (TCP, {**tcp.to_dict(), 'hdr_len': 20}, _tcp()),
            (TCP, _options_with(tcp, length=9), _tcp()),
            (TCP, _options_with(tcp, kind=99), _tcp()),
        )
        for cls, given, octets in cases:
            with self.subTest(cls=cls.__name__, given=sorted(given)):
                self.assertEqual(bytes(cls.from_data(given)), octets)

    def test_taken_field_rebuilds_as_given(self) -> 'None':
        """A field the rebuild takes is not compared, as a TTL given as seconds, and is rebuilt as given."""
        import datetime

        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.transport.tcp.protocol import TCP

        ipv4 = IPv4.from_data({**IPv4(_ipv4()).info.to_dict(), 'options': [], 'ttl': 7})
        self.assertEqual(ipv4.info.ttl, datetime.timedelta(seconds=7))
        tcp = TCP.from_data(_options_with(TCP(_tcp()).info, mss=1400))
        self.assertEqual(next(iter(tcp.info.options.values())).mss, 1400)

    def test_nested_item_is_checked(self) -> 'None':
        """An option's field the rebuild neither takes nor computes is refused by its path."""
        from pcapkit.utilities.exceptions import ProtocolError

        strict = _strict_tcp()
        info = strict(_tcp()).info
        with self.assertRaisesRegex(ProtocolError, r'options\[0\]\.length 9 \(rebuilt as 4\)'):
            strict.from_data(_options_with(info, length=9))

    def test_item_in_a_tuple_is_checked(self) -> 'None':
        """A CARD option, in the tuple of a CARD message's options, is checked by its path too."""
        from pcapkit.protocols.internet.icmp.data import CARDOption
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        # NOTE: A table declaring a CARD option's ``length`` none it computes, so a stale one is checked.
        strict = type('StrictICMPv4', (ICMPv4,), {'__rebuild_computed__': {CARDOption: ('type',)},
                                                  '__module__': __name__})
        packet = bytes([41, 0, 0, 0, 0, 0, 0, 0]) + bytes.fromhex('8a01280000000001')
        info = strict(packet).info
        request, = info.body.options
        body = type(info.body).from_dict({**info.body.to_dict(),
                                          'options': (type(request).from_dict({**request.to_dict(), 'length': 9}),)})
        self.assertEqual(bytes(strict.from_data(info)), packet)
        with self.assertRaisesRegex(ProtocolError, r'body\.options\[0\]\.length 9 \(rebuilt as 1\)'):
            strict.from_data({**info.to_dict(), 'body': body})

    def test_keyword_given_over_a_field_is_not_compared(self) -> 'None':
        """A keyword given ``from_data`` over a field rebuilds as given, as the field changed does, uncompared."""
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.protocol import _overridden_fields
        from pcapkit.utilities.exceptions import ProtocolError

        info = IPv4(_ipv4_timestamp()).info
        options = _with_first(info.options, remainder=b'\x08\x08')
        # NOTE: The info holds ``07 07``; the keyword, which the rebuild takes over it, ``08 08``.
        for form, rebuilt in (('keyword', IPv4.from_data(info, options=options)),
                              ('data', IPv4.from_data({**info.to_dict(), 'options': options}))):
            with self.subTest(form=form):
                self.assertEqual(next(iter(rebuilt.info.options.values())).remainder, b'\x08\x08')
                self.assertIn(bytes.fromhex('440a0900000000010808'), bytes(rebuilt))
        # A field no keyword is given over is compared still.
        with self.assertRaisesRegex(ProtocolError, r'version 5 \(rebuilt as 4\)'):
            IPv4.from_data({**info.to_dict(), 'version': 5}, options=options)
        # A keyword an entry of the alias table, or a nested flag, stands for gives over its field.
        for kwargs, field in (({'total_length': 40}, 'len'), ({'df': True}, 'flags'), ({'options': []}, 'options')):
            with self.subTest(kwargs=kwargs):
                self.assertIn(field, _overridden_fields(IPv4, kwargs))

    def test_next_layer_is_left_to_its_own_rebuild(self) -> 'None':
        """An IPv4 inside IPv4, its TTL changed, rebuilds as given: the inner layer's own rebuild checks it."""
        import datetime

        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        inner = bytes(IPv4.from_fields(src='10.0.0.3', dst='10.0.0.4', options=[], ttl=9, payload=b'abcd'))
        outer = bytes(IPv4.from_fields(src='10.0.0.1', dst='10.0.0.2', options=[], protocol=4, payload=inner))
        given = IPv4(outer).info.to_dict()
        given['ipv4'] = {**given['ipv4'], 'ttl': 20}
        self.assertEqual(IPv4.from_data(given).info.ipv4.ttl, datetime.timedelta(seconds=20))

    def test_declaration_is_checked(self) -> 'None':
        """A key that is no data model, or a field the model lacks, fails as the class is made."""
        from pcapkit.protocols.transport.tcp.data import TCP as Data_TCP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for table, pattern in (({int: ()}, 'is no data model'), ({Data_TCP: ('hdr_size',)}, "no field 'hdr_size'")):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(UnexpectedKeyword, pattern):
                type('BadTCP', (TCP,), {'__rebuild_computed__': table, '__module__': __name__})

    def test_declaration_is_read_only(self) -> 'None':
        """A declared table is kept read-only, each entry a frozen set."""
        from pcapkit.protocols.internet.ipv4.data import IPv4 as Data_IPv4
        from pcapkit.protocols.internet.ipv4.protocol import IPv4

        with self.assertRaises(TypeError):
            IPv4.__rebuild_computed__[Data_IPv4] = ()  # type: ignore[index]
        self.assertEqual(IPv4.__rebuild_computed__[Data_IPv4], frozenset({'hdr_len', 'checksum_status'}))

    def test_values_compare_item_by_item(self) -> 'None':
        """Mappings compare by their keys but the dunder ones, and sequences item by item."""
        from pcapkit.protocols.protocol import _same_value

        self.assertTrue(_same_value({'a': [1, (2, 3)], '__x__': 1}, {'a': (1, [2, 3])}))
        self.assertFalse(_same_value({'a': 1}, {'a': 1, 'b': 2}))
        self.assertFalse(_same_value([1, 2], [1]))
        self.assertFalse(_same_value(b'\x00', b'\x01'))


if __name__ == '__main__':
    unittest.main()
