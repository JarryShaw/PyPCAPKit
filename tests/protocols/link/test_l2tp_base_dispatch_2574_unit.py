# -*- coding: utf-8 -*-
"""The L2TP family base dispatches on both paths. C.f. #2574.

A versioned family's base never yields an instance of itself: parsing octets
through :class:`~pcapkit.protocols.link.l2tp.protocol.L2TP`, constructing it from fields,
and its ``from_data`` all give the member the version names. The ``version``
field names it on either path, and it is the only thing that does from fields:
fields without it are refused. Octets without it are read by the version
nibble, bits 12 to 15 of the first word (RFC 2661, section 3.1; RFC 3931, section
3.2.1), and data by its ``version``. ``1`` is ``L2F`` (#3011), ``2`` is ``L2TPv2`` and
``3`` is ``L2TPv3`` (#2976); the nibble ``9`` is L2F's too, its C flag above a
three-bit Ver (RFC 2341, section 4.2.2). No other member exists, so ``4`` raises.
``version`` is a field every member writes, so a subclass outside the members is
refused it when parsing only.

The checks are :mod:`tests.protocols._versioned_base`'s; this module holds the
family's tables. Every case builds its own octets in memory and reads no capture.

"""

import struct
import unittest

from pcapkit.corekit.checksum.crc import crc16
from tests.protocols._versioned_base import FromDataByVersion, OctetsCarryTheVersion


def l2tp_data(version: 'int' = 2) -> 'bytes':
    """A data message, tunnel ``0x1234``, session ``0x5678``, with the nibble ``version``."""
    return struct.pack('!HHH', version, 0x1234, 0x5678) + b'\xff\x03\x00\x21PPP'


#: A control message (RFC 2661, section 3.1): T, L and S set, Length 12, Ns and Nr zero.
CONTROL = struct.pack('!HHHHHH', 0xC802, 12, 1, 0, 0, 0)

#: Fields only L2TPv2 takes.
IDS = {'tunnel_id': 0x1234, 'session_id': 0x5678}

#: An L2TPv3 data message over UDP (RFC 3931, section 4.1.2.1): Session ID
#: ``0x5678ff03``, no Cookie and no L2-Specific Sublayer.
V3_DATA = struct.pack('!HHI', 3, 0, 0x5678ff03) + b'payload'

#: An L2TPv3 control message (RFC 3931, section 3.2.1): T, L and S set, Length 12,
#: Control Connection ID 1, Ns and Nr zero.
V3_CONTROL = struct.pack('!HHIHH', 0xC803, 12, 1, 0, 0)

#: An L2F management packet (RFC 2341, section 4.4.2): S set, Sequence 0, MID and
#: CLID 0, Length 25, an L2F_CONF with its name, challenge and Assigned_CLID.
L2F_CONF = struct.pack('!HBBHHH', 0x1001, 1, 0, 0, 0, 25) + b'\x01\x02\x04nas1\x03\x01c\x04\x00\x00\x12\x34'

#: An L2F PPP packet with C set, so the nibble 9 (RFC 2341, section 4.2.2): MID 1,
#: CLID 2, Length 13, and the FCS-16 after its payload.
L2F_PPP = struct.pack('!HBHHH', 0x0009, 2, 1, 2, 13) + b'\xff\x03\x00\x21'
L2F_PPP += crc16(L2F_PPP).to_bytes(2, 'little')


class L2TPBaseDispatchTests(OctetsCarryTheVersion, FromDataByVersion, unittest.TestCase):
    """``L2TP(...)`` and ``L2TP.from_data`` give the member, never the base."""

    BASE = 'pcapkit.protocols.link.l2tp.protocol:L2TP'
    MEMBERS = {1: 'pcapkit.protocols.link.l2f.protocol:L2F',
               2: 'pcapkit.protocols.link.l2tpv2.protocol:L2TPv2',
               3: 'pcapkit.protocols.link.l2tpv3.protocol:L2TPv3'}
    OCTETS = {'data message': (l2tp_data(), 2), 'control message': (CONTROL, 2),
              'v3 data message': (V3_DATA, 3), 'v3 control message': (V3_CONTROL, 3),
              'l2f management packet': (L2F_CONF, 1), 'l2f checksummed packet': (L2F_PPP, 1)}
    BAD_VERSIONS = (0, 4, 9, True, '2', 2.0)
    CUSTOM = (2, 'pcapkit.protocols.link.l2tp.schema:L2TP', 'pcapkit.protocols.link.l2tp.data:L2TP',
              {'tunnel_id': 1})
    VERSION_IS_A_FIELD = True
    NO_MEMBER = {version: l2tp_data(version) for version in (4, 10, 15)}
    SHORT = (b'\x00', 'no version in a packet shorter than 2 octets')
    CROSSED = {
        **{f'nibble {nibble} as v{version}': (l2tp_data(nibble), version,
                                              f'^L2TPv{version}: invalid version: {nibble}$')
           for nibble, version in ((1, 2), (3, 2), (9, 2), (1, 3), (2, 3), (9, 3))},
        'v3 control message as v2': (V3_CONTROL, 2, '^L2TPv2: invalid version: 3$'),
        'v2 control message as v3': (CONTROL, 3, '^L2TPv3: invalid version: 2$'),
        **{f'nibble {nibble} as L2F': (l2tp_data(nibble), 1, f'^L2F: invalid version: {nibble}$')
           for nibble in (2, 3)},
        'v2 control message as L2F': (CONTROL, 1, '^L2F: invalid version: 2$'),
        'v3 control message as L2F': (V3_CONTROL, 1, '^L2F: invalid version: 3$'),
        'l2f management packet as v2': (L2F_CONF, 2, '^L2TPv2: invalid version: 1$'),
        'l2f checksummed packet as v3': (L2F_PPP, 3, '^L2TPv3: invalid version: 9$'),
    }

    def fields(self, version: 'int') -> 'dict[str, object]':
        """L2TPv3 refuses a data message without its non-zero Session ID."""
        return {'session_id': 1} if version == 3 else {}

    def cases_from_fields(self) -> 'dict[str, tuple[dict[str, object], int, object]]':
        return {'defaults': ({}, 2, None), 'ids': (IDS, 2, None),
                'v3 data message': ({'session_id': 0x5678ff03, 'payload': b'payload'}, 3, V3_DATA),
                'v3 control message': ({'type': 1, 'ccid': 1}, 3, V3_CONTROL),
                'l2f management packet': ({'message': {'type': 1, 'suboptions': [
                    (2, b'nas1'), (3, b'c'), (4, 0x1234)]}}, 1, L2F_CONF),
                'l2f checksummed packet': ({'protocol': 2, 'mid': 1, 'clid': 2, 'payload': b'\xff\x03\x00\x21',
                                            'checksum': int.from_bytes(L2F_PPP[-2:], 'little')}, 1, L2F_PPP)}

    def versionless_fields(self) -> 'dict[str, dict[str, object]]':
        """Even fields only L2TPv2 takes, or only L2TPv3, or only L2F."""
        return {'no fields': {}, 'ids': IDS, 'control connection': {'type': 1, 'ccid': 1},
                'multiplex id': {'mid': 1, 'clid': 2}}

    def foreign_fields(self) -> 'dict[int, dict[str, object]]':
        return {1: {'tunnel_id': 1}, 2: {'ttl': 3}, 3: {'tunnel_id': 1}}


if __name__ == '__main__':
    unittest.main()
