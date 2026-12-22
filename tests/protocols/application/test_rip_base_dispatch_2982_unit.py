# -*- coding: utf-8 -*-
"""The RIP family base dispatches on both paths. C.f. #2982.

A versioned family's base never yields an instance of itself: parsing octets
through :class:`~pcapkit.protocols.application.rip.protocol.RIP`, constructing it
from fields, and its ``from_data`` all give a member. The ``version`` keyword names
it from fields, and is the only thing that does; octets name it in their Version
octet, the second (RFC 1058, section 3.1; RFC 2453, section 4): ``1`` is ``RIPv1``
and ``2`` ``RIPv2``, and a version over 2 is ``RIPv1``'s too, as RFC 1058, section
3.4, has a version over 1 read by that specification, while version 0 is ignored.
``from_data`` reads the class of its data model and refuses a ``dict``, whose
``version`` does not tell RIPv1 from RIPng, whose own is ``1`` too (RFC 2080,
section 2.1).

The checks are :mod:`tests.protocols._versioned_base`'s; this module holds the
family's tables. Every case builds its own octets in memory and reads no capture.

"""

import struct
import unittest

from tests.protocols._versioned_base import FromDataByModel, OctetsCarryTheVersion


def v1_entry(afi: 'int', address: 'bytes', metric: 'int') -> 'bytes':
    """A RIPv1 entry, its must-be-zero fields zero (RFC 1058, section 3.1)."""
    return struct.pack('!HH4sIII', afi, 0, address, 0, 0, metric)


def v2_entry(afi: 'int', address: 'bytes', mask: 'bytes', metric: 'int', tag: 'int' = 0) -> 'bytes':
    """A RIPv2 entry, its Next Hop zero (RFC 2453, section 4)."""
    return struct.pack('!HH4s4s4sI', afi, tag, address, mask, bytes(4), metric)


#: A RIPv1 Response of two routes.
V1_RESPONSE = bytes((2, 1, 0, 0)) + v1_entry(2, bytes((10, 0, 0, 0)), 1) + v1_entry(2, bytes((10, 1, 0, 0)), 3)
#: A RIPv1 request for the whole table (RFC 1058, section 3.4.1).
V1_REQUEST = bytes((1, 1, 0, 0)) + v1_entry(0, bytes(4), 16)
#: A RIPv2 Response of a route tagged 7.
V2_RESPONSE = bytes((2, 2, 0, 0)) + v2_entry(2, bytes((10, 0, 0, 0)), bytes((255, 255, 255, 0)), 1, tag=7)
#: A RIPv2 Response authenticated by the password ``secret`` (RFC 2453, section 4.1).
V2_PASSWORD = (bytes((2, 2, 0, 0)) + struct.pack('!HH', 0xFFFF, 2) + b'secret'.ljust(16, b'\x00')
               + v2_entry(2, bytes((10, 0, 0, 0)), bytes((255, 0, 0, 0)), 2))


class RIPBaseDispatchTests(OctetsCarryTheVersion, FromDataByModel, unittest.TestCase):
    """``RIP(...)`` and ``RIP.from_data`` give the member, never the base."""

    BASE = 'pcapkit.protocols.application.rip.protocol:RIP'
    MEMBERS = {1: 'pcapkit.protocols.application.ripv1.protocol:RIPv1',
               2: 'pcapkit.protocols.application.ripv2.protocol:RIPv2'}
    OCTETS = {
        'RIPv1 Response': (V1_RESPONSE, 1),
        'RIPv1 Request': (V1_REQUEST, 1),
        'RIPv2 Response': (V2_RESPONSE, 2),
        'RIPv2 password': (V2_PASSWORD, 2),
    }
    BAD_VERSIONS = (0, 256, -1, True, '1', 1.0, 2.0)
    CUSTOM = (1, 'pcapkit.protocols.application.ripv1.schema:RIPv1',
              'pcapkit.protocols.application.ripv1.data:RIPv1', {'command': 2})
    VERSION_IS_A_FIELD = True
    NO_MEMBER = {0: bytes((2, 0, 0, 0)) + v1_entry(2, bytes((10, 0, 0, 0)), 1)}
    SHORT = (b'\x02', 'no version in a packet shorter than 2 octets')
    CROSSED = {
        'RIPv2 as 1': (V2_RESPONSE, 1, '^RIPv1: invalid version: 2$'),
        'RIPv1 as 2': (V1_RESPONSE, 2, '^RIPv2: invalid version: 1$'),
        'RIPv2 as 3': (V2_RESPONSE, 3, '^RIPv1: invalid version: 2$'),
    }
    NOT_A_DATA_MODEL = '^RIP: invalid data: must be a data model of RIPv1, RIPv2 or RIPng$'

    def fields(self, version: 'int') -> 'dict[str, object]':
        """A Response of no entries."""
        return {'command': 2}

    def cases_from_fields(self) -> 'dict[str, tuple[dict[str, object], int, object]]':
        return {
            'RIPv1 defaults': ({}, 1, bytes((1, 1, 0, 0))),
            'RIPv1 Response': ({'command': 2, 'entries': [{'address': '10.0.0.0', 'metric': 1},
                                                          {'afi': 2, 'address': '10.1.0.0', 'metric': 3}]},
                               1, V1_RESPONSE),
            'RIPv1 Request': ({'command': 1, 'entries': [{'afi': 0}]}, 1, V1_REQUEST),
            'RIPv2 defaults': ({}, 2, bytes((1, 2, 0, 0))),
            'RIPv2 Response': ({'command': 2, 'entries': [{'route_tag': 7, 'address': '10.0.0.0',
                                                          'mask': '255.255.255.0', 'metric': 1}]},
                               2, V2_RESPONSE),
            'RIPv2 password': ({'command': 2, 'auth': {'password': b'secret'.ljust(16, b'\x00')},
                                'entries': [{'address': '10.0.0.0', 'mask': '255.0.0.0', 'metric': 2}]},
                               2, V2_PASSWORD),
        }

    def versionless_fields(self) -> 'dict[str, dict[str, object]]':
        """Even ``auth``, the field only RIPv2 takes."""
        return {'no fields': {}, 'shared fields': {'command': 2, 'entries': [{'metric': 1}]},
                'auth': {'command': 2, 'auth': {'password': b'secret'}}}

    def foreign_fields(self) -> 'dict[int, dict[str, object]]':
        return {1: {'auth': {'password': b'secret'}}, 2: {'route': 1}}

    def test_a_later_version_is_ripv1_s_on_every_path(self) -> None:
        """Parsed, built or rebuilt, through the base or RIPv1, it keeps its version; RIPv2 refuses it."""
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.utilities.exceptions import ProtocolError

        fields = {'command': 2, 'entries': [{'address': '10.0.0.0', 'metric': 1}]}
        for version in (3, 255):
            octets = bytes((2, version, 0, 0)) + v1_entry(2, bytes((10, 0, 0, 0)), 1)
            with self.subTest(version=version):
                for layer in (RIP(octets), RIP(octets, version=version), RIPv1(octets),
                              RIPv1(octets, version=version), RIP.from_fields(version=version, **fields),
                              RIPv1.from_fields(version=version, **fields), RIP.from_data(RIPv1(octets).info)):
                    self.assertIs(type(layer), RIPv1)
                    self.assertEqual((layer.info.version, layer.data), (version, octets))
                message = f'^RIPv2: version={version} names another member$'
                with self.assertRaisesRegex(ProtocolError, message):
                    RIPv2.from_fields(version=version, **fields)
                with self.assertRaisesRegex(ProtocolError, message):
                    RIPv2(octets, version=version)
                with self.assertRaisesRegex(ProtocolError, f'^RIPv2: invalid version: {version}$'):
                    RIPv2(octets)

    def test_the_class_call_constructs_as_from_fields_does(self) -> None:
        """Keywords alone construct, the base the member ``version`` names (#3081).

        A member builds its own version without the keyword, and :obj:`None` is a
        parse of no octets, refused.

        """
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripv1.protocol import RIPv1
        from pcapkit.protocols.application.ripv2.protocol import RIPv2
        from pcapkit.utilities.exceptions import ProtocolError

        for version, member in ((1, RIPv1), (2, RIPv2), (3, RIPv1), (255, RIPv1)):
            octets = bytes((2, version, 0, 0))
            with self.subTest(version=version):
                for layer in (RIP(version=version, command=2), member(version=version, command=2)):
                    self.assertIs(type(layer), member)
                    self.assertEqual(layer.data, octets)
                self.assertEqual(RIP.from_fields(version=version, command=2).data, octets)
        for member, version in ((RIPv1, 1), (RIPv2, 2)):
            self.assertEqual(member(command=2).data, bytes((2, version, 0, 0)))
        with self.assertRaisesRegex(ProtocolError, '^RIP: no version to build with; pass version=1 or version=2$'):
            RIP(command=2)
        for cls in (RIP, RIPv1, RIPv2):
            with self.subTest(cls=cls.__name__), self.assertRaisesRegex(
                    TypeError, rf'^{cls.__name__}: nothing to parse; build one with {cls.__name__}\.from_fields\(\)$'):
                cls(None)  # type: ignore[call-overload]

    def test_ripng_is_built_from_its_own_class_or_its_data_model(self) -> None:
        """RIPng's version is RIPv1's, so through the base its data model alone names it."""
        from pcapkit.protocols.application.rip.protocol import RIP
        from pcapkit.protocols.application.ripng.protocol import RIPng
        from pcapkit.protocols.application.ripv1.protocol import RIPv1

        octets = bytes((1, 1, 0, 0)) + bytes(16) + struct.pack('!HBB', 0, 0, 16)
        parsed = RIPng(octets)
        rebuilt = RIP.from_data(parsed.info)
        self.assertIs(type(rebuilt), RIPng)
        self.assertEqual(rebuilt.data, octets)
        self.assertIs(type(RIP(octets)), RIPv1)
        self.assertIs(type(RIP.from_fields(version=1)), RIPv1)


if __name__ == '__main__':
    unittest.main()
