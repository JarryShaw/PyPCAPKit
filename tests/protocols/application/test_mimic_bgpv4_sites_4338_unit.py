# -*- coding: utf-8 -*-
"""GitHub issue #4338: BGP-4's AS number widths read its ``mimic`` module.

Each width :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` chose by
``config.MIMIC`` is now a site of :mod:`pcapkit.protocols.application.bgpv4.mimic`:
the ``'as_path_width'`` Wireshark guesses for each AS_PATH, the
``'aggregator_width'`` Wireshark and Scapy read an AGGREGATOR at, and the
``'asn_width'`` Scapy reads an UPDATE at. Each must give what the old code gave,
for every input below and every :envvar:`PCAPKIT_MIMIC` value. The ``old_*``
functions are the base's expressions, copied verbatim but for ``config.MIMIC``,
which they take as ``engine``, and ``self``'s state, which they take as arguments.

"""
import unittest

from tests._support import VALUES, mimic
from tests.protocols.application.test_bgp_unit import EITHER

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: AS_PATH values: of two-octet AS numbers, of four, of either, of neither, and empty.
PATHS = (b'\x02\x01\xfd\xe9', b'\x02\x01\x00\x00\xfd\xe9', EITHER, b'\x02\x05\x00', b'')

#: Widths a construction or the context settles, or none.
WIDTHS = (None, 2, 4)


def old_as_path_width(engine: 'object', data: 'bytes') -> 'int | None':
    """The base's ``BGPv4._read_attr_as_path`` width for an AS_PATH nothing settles."""
    from pcapkit.protocols.application.bgpv4.mimic import _wireshark_as_width

    return _wireshark_as_width(data) if engine == 'wireshark' else None


def old_aggregator_width(engine: 'object', code: 'int', asn_length: 'int | None') -> 'int | None':
    """The base's ``BGPv4._read_attr_aggregator`` width."""
    from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute

    if code == Enum_PathAttribute.AS4_AGGREGATOR:
        width = 4  # type: int | None
    elif engine == 'scapy':
        width = 2
    else:
        width = None if engine == 'wireshark' else asn_length
    return width


def old_as_path_record(engine: 'object', context: 'int | None') -> 'bool':
    """The base's ``BGPv4._make_attr_as_path`` choice of recording the width built at."""
    return engine != 'wireshark' or context is not None


def old_aggregator_record(engine: 'object') -> 'bool':
    """The base's ``BGPv4._make_attr_aggregator`` choice of recording the width built at."""
    return engine not in ('wireshark', 'scapy')


def old_bgp_width(engine: 'object', width: 'int | None') -> 'tuple[bool, int | None]':
    """The base's ``BGPv4._read_bgp_width`` answer past a construction's width, or none."""
    if width is not None or engine == 'wireshark':
        return True, width
    if engine == 'scapy':
        return True, 2
    return False, None


class TestSites(unittest.TestCase):
    """Each site gives what the base's expression gave, under every value."""

    def test_as_path_width(self) -> 'None':
        from pcapkit.protocols.application.bgpv4.mimic import MIMIC_RULES, _wireshark_as_width
        from pcapkit.utilities.conformance import engine_verdict

        seen = set()
        for value in VALUES:
            for data in PATHS:
                with self.subTest(value=value, data=data.hex()), mimic(value):
                    width = _wireshark_as_width(data) if engine_verdict(MIMIC_RULES.as_path_width) == 'guess' else None
                    self.assertEqual(width, old_as_path_width(value, data))
                    seen.add(width)
            for context in WIDTHS:
                with self.subTest(value=value, context=context), mimic(value):
                    guess = engine_verdict(MIMIC_RULES.as_path_width) == 'guess'
                    self.assertEqual(not guess or context is not None, old_as_path_record(value, context))
        self.assertEqual(seen, {None, 2, 4})

    def test_aggregator_width(self) -> 'None':
        from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
        from pcapkit.protocols.application.bgpv4.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        for value in VALUES:
            for code in (Enum_PathAttribute.AGGREGATOR, Enum_PathAttribute.AS4_AGGREGATOR):
                for asn_length in WIDTHS:
                    with self.subTest(value=value, code=code, asn_length=asn_length), mimic(value):
                        layout = engine_verdict(MIMIC_RULES.aggregator_width)
                        if code == Enum_PathAttribute.AS4_AGGREGATOR:
                            width = 4  # type: int | None
                        elif layout == 'short':
                            width = 2
                        else:
                            width = None if layout == 'own' else asn_length
                        self.assertEqual(width, old_aggregator_width(value, code, asn_length))
            with self.subTest(value=value), mimic(value):
                self.assertEqual(engine_verdict(MIMIC_RULES.aggregator_width) is None, old_aggregator_record(value))

    def test_bgp_width(self) -> 'None':
        from pcapkit.protocols.application.bgpv4.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        def new(width: 'int | None') -> 'tuple[bool, int | None]':
            if width is not None or engine_verdict(MIMIC_RULES.as_path_width) == 'guess':
                return True, width
            if engine_verdict(MIMIC_RULES.asn_width) == 'short':
                return True, 2
            return False, None

        for value in VALUES:
            for width in WIDTHS:
                with self.subTest(value=value, width=width), mimic(value):
                    self.assertEqual(new(width), old_bgp_width(value, width))


class TestReader(unittest.TestCase):
    """The reader reads each site as the expressions above do."""

    def test_read(self) -> 'None':
        from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4
        from pcapkit.utilities.exceptions import ProtocolError

        stub = BGPv4.__new__(BGPv4)
        stub._asn_length = None  # pylint: disable=protected-access
        stub._bgp_context_width = lambda: None  # type: ignore[method-assign] # pylint: disable=protected-access
        aggregator = stub._read_attr_aggregator  # pylint: disable=protected-access
        for value in VALUES:
            with mimic(value):
                with self.subTest(value=value, site='asn_width'):
                    self.assertEqual(stub._read_bgp_width([]),  # pylint: disable=protected-access
                                     old_bgp_width(value, None)[1])
                width = old_aggregator_width(value, Enum_PathAttribute.AGGREGATOR, None)
                for octets in (bytes(6), bytes(8)):
                    with self.subTest(value=value, site='aggregator_width', octets=len(octets)):
                        if width is not None and width + 4 != len(octets):
                            with self.assertRaises(ProtocolError):
                                aggregator(Enum_PathAttribute.AGGREGATOR, octets)
                            continue
                        read = aggregator(Enum_PathAttribute.AGGREGATOR, octets)
                        self.assertEqual(read.asn_length, len(octets) - 4 if width is None else width)


if __name__ == '__main__':
    unittest.main()
