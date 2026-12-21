# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's ERROR_SPEC, SCOPE, STYLE and RESV_CONFIRM objects.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes an ERROR_SPEC, a SCOPE or a
RESV_CONFIRM of C-Type 1 or 2, and a STYLE of C-Type 1, by the layouts of :rfc:`2205` appendix
A, an ERROR_SPEC's Flags with the bit :rfc:`3473` section 4.4 adds, and keeps the contents of
another C-Type as octets. Contents not of the size their C-Type gives, a SCOPE of no address
among them, are kept as octets, and a SCOPE address lower than the one before it is read on:
each warns on a parse and a rebuild and is refused on a fresh construction, and each value
of ``PCAPKIT_MIMIC`` follows its engine as the page's *Mimic Mode* rows say. Wireshark 5.0.1
reads a short object's fields out of the octets after it, so ``wireshark`` refuses one where the
first field it reads past the capture runs past the wire too, and reads it as unset where that
field ends on the wire, as tshark 5.0.1 reports each frame of :data:`CUTS`, which
:class:`TestShortObjectsUnderEachMimic` checks with each value set before a fresh interpreter
starts. A capture cut at every octet reads the octets captured, on its own and in a frame, and
every message rebuilds byte-exactly. Every octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import functools
import ipaddress
import itertools
import json
import logging
import os
import struct
import subprocess  # nosec: B404
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings,
                            mimic, scale_timeout, skip_unless_pinned)
from tests._tiers import ROOT
from tests.protocols.application.test_rsvp_unit import (CHILD, HOP, SESSION, TIME_VALUES,
                                                        checksummed, extract, frames, ipv4, ipv6,
                                                        obj, rsvp)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Two IPv4 and two IPv6 addresses, the first of each below the second.
V4, V4B = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 9))
V6, V6B = ipaddress.ip_address('2001:db8::1').packed, ipaddress.ip_address('2001:db8::9').packed

#: An IPv4 ERROR_SPEC: Error Node 192.0.2.1, InPlace, Error Code 1 and Error Value 2 (RFC 2205
#: appendix A.5, appendix B).
ERROR_SPEC = obj(6, 1, V4 + bytes((0x01, 1)) + struct.pack('!H', 2))
#: An IPv6 ERROR_SPEC, NotGuilty and the bits after Path_State_Removed set (RFC 3473 section 4.4).
ERROR_SPEC6 = obj(6, 2, V6 + bytes((0xfa, 2)) + struct.pack('!H', 0x8003))
#: An IPv4 and an IPv6 SCOPE of two addresses each, in ascending order (RFC 2205 appendix A.6).
SCOPE, SCOPE6 = obj(7, 1, V4 + V4B), obj(7, 2, V6 + V6B)
#: A STYLE of the FF style (RFC 2205 appendix A.7).
STYLE = obj(8, 1, bytes((0, 0, 0, 0b01010)))
#: A STYLE of the WF style and 4 octets past it.
LONG_STYLE = obj(8, 1, bytes((0, 0, 0, 0b10001)) + bytes(4))
#: An IPv4 and an IPv6 RESV_CONFIRM (RFC 2205 appendix A.14).
CONFIRM, CONFIRM6 = obj(15, 1, V4), obj(15, 2, V6)
#: The SESSION and RSVP_HOP each message here opens with.
AHEAD = (SESSION, HOP)
#: A Resv, a ResvErr and a ResvConf message (RFC 2205 sections 3.1.4, 3.1.8 and 3.1.9).
MESSAGES = (
    rsvp(2, SESSION, HOP, TIME_VALUES, CONFIRM6, SCOPE, STYLE),
    rsvp(3, SESSION, HOP, ERROR_SPEC, SCOPE6, STYLE),
    rsvp(7, SESSION, ERROR_SPEC6, CONFIRM, STYLE),
)

#: A message breaking each rule, what its parse warns, and what the unset mimic, Wireshark and
#: Scapy do with it, as :data:`tests.protocols.application.test_rsvp_unit.RULES` has them.
#: Wireshark 5.0.1 refuses a short object last, whose fields it reads past the octets on the
#: wire, as tshark calls each such frame "Malformed Packet", and reads the rest silently.
RULES = (
    ('ERROR_SPEC of no contents', rsvp(3, *AHEAD, obj(6, 1)), '[Class-Num 6] invalid length: 4',
     'warn', 'accept', 'accept'),
    ('IPv6 ERROR_SPEC of no contents', rsvp(3, *AHEAD, obj(6, 2)), '[Class-Num 6] invalid length: 4',
     'warn', 'accept', 'accept'),
    ('ERROR_SPEC of 4 octets', rsvp(3, *AHEAD, obj(6, 1, V4)), '[Class-Num 6] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('ERROR_SPEC of 4 octets ahead of a TIME_VALUES', rsvp(3, *AHEAD, obj(6, 1, V4), TIME_VALUES),
     '[Class-Num 6] invalid length: 8', 'warn', 'accept', 'accept'),
    ('ERROR_SPEC of 12 octets', rsvp(3, *AHEAD, obj(6, 1, ERROR_SPEC[4:] + bytes(4))),
     '[Class-Num 6] invalid length: 16', 'warn', 'accept', 'accept'),
    ('IPv6 ERROR_SPEC of 4 octets', rsvp(3, *AHEAD, obj(6, 2, V6[:4])), '[Class-Num 6] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('IPv6 ERROR_SPEC of 4 octets ahead of a TIME_VALUES and an RSVP_HOP',
     rsvp(3, *AHEAD, obj(6, 2, V6[:4]), TIME_VALUES, HOP), '[Class-Num 6] invalid length: 8',
     'warn', 'accept', 'accept'),
    ('IPv6 ERROR_SPEC of 16 octets', rsvp(3, *AHEAD, obj(6, 2, V6)), '[Class-Num 6] invalid length: 20',
     'warn', 'refuse', 'accept'),
    ('IPv6 ERROR_SPEC of 16 octets ahead of a TIME_VALUES', rsvp(3, *AHEAD, obj(6, 2, V6), TIME_VALUES),
     '[Class-Num 6] invalid length: 20', 'warn', 'accept', 'accept'),
    ('SCOPE of no address', rsvp(2, *AHEAD, obj(7, 1)), '[Class-Num 7] invalid length: 4',
     'warn', 'accept', 'accept'),
    ('IPv6 SCOPE of no address', rsvp(2, *AHEAD, obj(7, 2)), '[Class-Num 7] invalid length: 4',
     'warn', 'accept', 'accept'),
    ('IPv6 SCOPE of 4 octets', rsvp(2, *AHEAD, obj(7, 2, V6[:4])), '[Class-Num 7] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('IPv6 SCOPE of 4 octets ahead of a TIME_VALUES and an RSVP_HOP',
     rsvp(2, *AHEAD, obj(7, 2, V6[:4]), TIME_VALUES, HOP), '[Class-Num 7] invalid length: 8',
     'warn', 'accept', 'accept'),
    ('IPv6 SCOPE of 20 octets', rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4])), '[Class-Num 7] invalid length: 24',
     'warn', 'refuse', 'accept'),
    ('IPv6 SCOPE of 20 octets ahead of two RSVP_HOPs', rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4]), HOP, HOP),
     '[Class-Num 7] invalid length: 24', 'warn', 'accept', 'accept'),
    ('SCOPE in descending order', rsvp(2, *AHEAD, obj(7, 1, V4B + V4)),
     '[Class-Num 7] address lower than the one before it', 'warn', 'accept', 'accept'),
    ('SCOPE of one address twice, then a lower one', rsvp(2, *AHEAD, obj(7, 1, V4B + V4B + V4)),
     '[Class-Num 7] address lower than the one before it', 'warn', 'accept', 'accept'),
    ('IPv6 SCOPE in descending order', rsvp(2, *AHEAD, obj(7, 2, V6B + V6)),
     '[Class-Num 7] address lower than the one before it', 'warn', 'accept', 'accept'),
    ('STYLE of no contents', rsvp(2, *AHEAD, obj(8, 1)), '[Class-Num 8] invalid length: 4',
     'warn', 'refuse', 'accept'),
    ('STYLE of no contents ahead of a TIME_VALUES', rsvp(2, *AHEAD, obj(8, 1), TIME_VALUES),
     '[Class-Num 8] invalid length: 4', 'warn', 'accept', 'accept'),
    ('STYLE of 8 octets', rsvp(2, *AHEAD, LONG_STYLE), '[Class-Num 8] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('RESV_CONFIRM of no contents', rsvp(7, *AHEAD, obj(15, 1)), '[Class-Num 15] invalid length: 4',
     'warn', 'refuse', 'accept'),
    ('RESV_CONFIRM of no contents ahead of a TIME_VALUES', rsvp(7, *AHEAD, obj(15, 1), TIME_VALUES),
     '[Class-Num 15] invalid length: 4', 'warn', 'accept', 'accept'),
    ('RESV_CONFIRM of 8 octets', rsvp(7, *AHEAD, obj(15, 1, V4 + bytes(4))), '[Class-Num 15] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('IPv6 RESV_CONFIRM of no contents', rsvp(7, *AHEAD, obj(15, 2)), '[Class-Num 15] invalid length: 4',
     'warn', 'refuse', 'accept'),
    ('IPv6 RESV_CONFIRM of 4 octets', rsvp(7, *AHEAD, obj(15, 2, V6[:4])), '[Class-Num 15] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('IPv6 RESV_CONFIRM of 8 octets ahead of an RSVP_HOP', rsvp(7, *AHEAD, obj(15, 2, V6[:8]), HOP),
     '[Class-Num 15] invalid length: 12', 'warn', 'accept', 'accept'),
)

#: A message, the octets of its frame a capture leaves out, what its parse warns (a tuple where a
#: Length not a multiple of 4 warns first, as Wireshark does not), and what Wireshark 5.0.1 does
#: with the frame, as tshark reports it. ``refuse``: "Malformed Packet". ``warn``: "Packet size
#: limited during capture", as unset does. ``accept``: silent. The first are cut inside contents
#: of their size, the short read's alone.
CUTS = (
    (rsvp(3, *AHEAD, ERROR_SPEC), 6, None, 'warn'),
    (rsvp(3, *AHEAD, ERROR_SPEC), 2, None, 'warn'),
    (rsvp(2, *AHEAD, SCOPE), 6, None, 'warn'),
    (rsvp(2, *AHEAD, SCOPE), 2, None, 'warn'),
    (rsvp(2, *AHEAD, STYLE), 2, None, 'warn'),
    (rsvp(7, *AHEAD, CONFIRM), 2, None, 'warn'),
    # NOTE: Then cut inside an object after a short one, or the octets on the wire past the RSVP
    # Length, which hold the fields Wireshark reads of it, or inside a long or short one itself.
    (rsvp(3, *AHEAD, obj(6, 1, V4), TIME_VALUES), 6, '[Class-Num 6] invalid length: 8', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, V4), TIME_VALUES), 7, '[Class-Num 6] invalid length: 8', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, V4)), 2, '[Class-Num 6] invalid length: 8', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, V4), trailer=bytes(4)), 4, '[Class-Num 6] invalid length: 8', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, V4), trailer=bytes(3)), 3, '[Class-Num 6] invalid length: 8', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, ERROR_SPEC[4:] + bytes(4))), 6, '[Class-Num 6] invalid length: 16', 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, ERROR_SPEC[4:] + bytes(4))), 2, '[Class-Num 6] invalid length: 16', 'accept'),
    (rsvp(3, *AHEAD, obj(6, 2, V6[:4])), 2, '[Class-Num 6] invalid length: 8', 'refuse'),
    (rsvp(3, *AHEAD, obj(6, 2, V6), trailer=bytes(4)), 4, '[Class-Num 6] invalid length: 20', 'warn'),
    # NOTE: Of 6 and 7 octets, or 18 and 19, cut after the Flags octet: Wireshark throws at the Error
    # Code, which the wire holds, so ``wireshark`` warns as unset does, less the first warning.
    (rsvp(3, *AHEAD, obj(6, 1, V4 + bytes((0x01, 1)))), 1,
     ('[Class-Num 6] invalid length: 10, not a multiple of 4', '[Class-Num 6] invalid length: 10'), 'warn'),
    (rsvp(3, *AHEAD, obj(6, 1, V4 + bytes((0x01, 1, 0)))), 2,
     ('[Class-Num 6] invalid length: 11, not a multiple of 4', '[Class-Num 6] invalid length: 11'), 'warn'),
    (rsvp(3, *AHEAD, obj(6, 2, V6 + bytes((0x01, 1)))), 1,
     ('[Class-Num 6] invalid length: 22, not a multiple of 4', '[Class-Num 6] invalid length: 22'), 'warn'),
    (rsvp(3, *AHEAD, obj(6, 2, V6 + bytes((0x01, 1, 0)))), 2,
     ('[Class-Num 6] invalid length: 23, not a multiple of 4', '[Class-Num 6] invalid length: 23'), 'warn'),
    (rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4]), trailer=bytes(12)), 12, '[Class-Num 7] invalid length: 24', 'warn'),
    (rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4]), trailer=bytes(11)), 11, '[Class-Num 7] invalid length: 24', 'refuse'),
    (rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4])), 2, '[Class-Num 7] invalid length: 24', 'refuse'),
    (rsvp(2, *AHEAD, obj(7, 2, V6 + V6B[:4]), HOP, HOP), 20, '[Class-Num 7] invalid length: 24', 'warn'),
    (rsvp(2, *AHEAD, obj(8, 1), trailer=bytes(5)), 5, '[Class-Num 8] invalid length: 4', 'warn'),
    (rsvp(2, *AHEAD, obj(8, 1), trailer=bytes(1)), 1, '[Class-Num 8] invalid length: 4', 'warn'),
    (rsvp(2, *AHEAD, obj(8, 1), TIME_VALUES), 7, '[Class-Num 8] invalid length: 4', 'warn'),
    (rsvp(2, *AHEAD, obj(8, 1), TIME_VALUES), 5, '[Class-Num 8] invalid length: 4', 'warn'),
    (rsvp(2, *AHEAD, LONG_STYLE), 6, '[Class-Num 8] invalid length: 12', 'warn'),
    (rsvp(2, *AHEAD, LONG_STYLE), 2, '[Class-Num 8] invalid length: 12', 'accept'),
    (rsvp(7, *AHEAD, obj(15, 1), trailer=bytes(5)), 5, '[Class-Num 15] invalid length: 4', 'warn'),
    (rsvp(7, *AHEAD, obj(15, 1), trailer=bytes(3)), 3, '[Class-Num 15] invalid length: 4', 'refuse'),
    (rsvp(7, *AHEAD, obj(15, 1), trailer=bytes(4)), 2, '[Class-Num 15] invalid length: 4', 'warn'),
    (rsvp(7, *AHEAD, obj(15, 2, V6[:8]), HOP), 8, '[Class-Num 15] invalid length: 12', 'warn'),
    (rsvp(7, *AHEAD, obj(15, 1, V4 + bytes(4))), 2, '[Class-Num 15] invalid length: 12', 'accept'),
)
#: Each of :data:`CUTS` over each IP layer: the frame, the octets a capture holds of it, the IP
#: layer, the warnings, and what Wireshark 5.0.1 does.
FRAMES = tuple((frame, len(frame) - uncaptured, over, warning, wireshark)
               for message, uncaptured, warning, wireshark in CUTS for over, frame in frames(message).items())
#: An object breaking the size rule, last, the octets of its contents a cut leaves, the warning,
#: and what Wireshark 5.0.1 does, as for :data:`CUTS`.
HELD = (
    (obj(6, 1, V4), 2, '[Class-Num 6] invalid length: 8', 'warn'),
    (obj(6, 2, V6[:4]), 2, '[Class-Num 6] invalid length: 8', 'refuse'),
    (obj(6, 1, ERROR_SPEC[4:] + bytes(4)), 6, '[Class-Num 6] invalid length: 16', 'warn'),
    (obj(6, 1, ERROR_SPEC[4:] + bytes(4)), 10, '[Class-Num 6] invalid length: 16', 'accept'),
    (obj(7, 2, V6 + V6B[:4]), 18, '[Class-Num 7] invalid length: 24', 'refuse'),
    (LONG_STYLE, 2, '[Class-Num 8] invalid length: 12', 'warn'),
    (LONG_STYLE, 6, '[Class-Num 8] invalid length: 12', 'accept'),
    (obj(15, 1, V4 + bytes(4)), 6, '[Class-Num 15] invalid length: 12', 'accept'),
    (obj(15, 2, V6[:8]), 2, '[Class-Num 15] invalid length: 12', 'refuse'),
)


def cut_body(message: bytes, size: int) -> 'tuple[Any, ...]':
    """The body of ``message`` cut after ``size`` octets: each object before the cut, then the one it ends in."""
    from pcapkit.protocols.application.rsvp.data import Object
    from pcapkit.protocols.application.rsvp.protocol import RSVP

    body, offset = [], 8  # type: list[Any], int
    for item in RSVP(message, len(message)).info.body:
        if offset + item.length <= size:
            body.append(item)
        elif offset + 4 <= size:
            body.append(Object(length=item.length, class_num=item.class_num, c_type=item.c_type,
                               contents=message[offset + 4:size]))
        elif offset < size:
            body.append(message[offset:size])
        offset += item.length
    return tuple(body)


@functools.lru_cache(maxsize=None)
def outcome(value: 'Optional[str]') -> 'dict[str, Any]':
    """What :data:`~tests.protocols.application.test_rsvp_unit.CHILD` reports of :data:`RULES` and :data:`FRAMES`.

    Under ``PCAPKIT_MIMIC`` ``value``, set before the child starts, as it is read at import.

    """
    environ = {key: item for key, item in os.environ.items() if not key.startswith('PCAPKIT_')}
    environ.pop('PYTHONSAFEPATH', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(filter(None, [str(ROOT), environ.get('PYTHONPATH')]))
    cases = {'mimic': value, 'messages': [[message.hex(), ipv4(message).hex()] for _, message, *_ in RULES],
             'frames': [], 'inside': [[frame.hex(), size, over] for frame, size, over, *_ in FRAMES]}
    result = subprocess.run([sys.executable, '-c', CHILD, str(ROOT)], cwd=str(ROOT), env=environ,  # nosec: B603
                            input=json.dumps(cases), capture_output=True, text=True,
                            timeout=scale_timeout(120), check=False)
    if result.returncode != 0:
        raise AssertionError(f'child under PCAPKIT_MIMIC={value!r} exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


class TestResvObjects(unittest.TestCase):
    """Pin the four objects: parse against RFC 2205, warn and refuse, cut, and build."""

    def _parse(self, data: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(data, len(data))

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        """``layer`` rebuilds byte-exactly from its info, and from ``info.to_dict()``."""
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                rebuilt = type(layer).from_data(data)
                self.assertEqual(rebuilt.data.hex(), layer.data.hex())
                self.assertEqual(rebuilt.info, layer.info)

    ##########################################################################
    # The layouts.
    ##########################################################################

    def test_each_object_reads_the_layout_of_its_c_type(self) -> None:
        from pcapkit.const.rsvp.error_spec_c_type import ErrorSpecCType
        from pcapkit.const.rsvp.resv_confirm_c_type import ResvConfirmCType
        from pcapkit.const.rsvp.scope_c_type import ScopeCType
        from pcapkit.const.rsvp.style_c_type import StyleCType
        from pcapkit.protocols.application.rsvp.data import (ErrorSpec, ResvConfirm, Scope, Style,
                                                             SubCodeErrorSpec)
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        address = ipaddress.ip_address
        flags = {'in_place': False, 'not_guilty': False, 'path_state_removed': False, 'reserved': 0}
        node = {'address': address(V4), 'code': 0, 'value': 0}
        cases = (
            (ERROR_SPEC, ErrorSpecCType.IPv4, SubCodeErrorSpec(**{**node, **flags, 'in_place': True, 'code': 1,
                                                                  'ss': 0, 'u': False, 'r': False, 'value': 2})),
            (ERROR_SPEC6, ErrorSpecCType.IPv6, ErrorSpec(address=address(V6), in_place=False, not_guilty=True,
                                                         path_state_removed=False, reserved=0b11111, code=2,
                                                         value=0x8003)),
            # NOTE: Each bit of Flags (RFC 2205 appendix A.5, RFC 3473 section 4.4) on its own.
            (obj(6, 1, V4 + bytes(4)), ErrorSpecCType.IPv4, ErrorSpec(**node, **flags)),
            (obj(6, 1, V4 + bytes((0x02, 0, 0, 0))), ErrorSpecCType.IPv4,
             ErrorSpec(**{**node, **flags, 'not_guilty': True})),
            (obj(6, 1, V4 + bytes((0x04, 0, 0, 0))), ErrorSpecCType.IPv4,
             ErrorSpec(**{**node, **flags, 'path_state_removed': True})),
            (obj(6, 1, V4 + bytes((0x08, 0, 0, 0))), ErrorSpecCType.IPv4,
             ErrorSpec(**{**node, **flags, 'reserved': 1})),
            (SCOPE, ScopeCType.IPv4, Scope(addresses=(address(V4), address(V4B)))),
            (SCOPE6, ScopeCType.IPv6, Scope(addresses=(address(V6), address(V6B)))),
            (obj(7, 1, V4), ScopeCType.IPv4, Scope(addresses=(address(V4),))),
            # NOTE: A repeated address is in ascending numerical order (RFC 2205 appendix A.6).
            (obj(7, 1, V4 + V4), ScopeCType.IPv4, Scope(addresses=(address(V4), address(V4)))),
            # NOTE: The FF, WF and SE styles (RFC 2205 appendix A.7), and every bit set.
            (STYLE, StyleCType.Type_1_Style, Style(flags=0, reserved=0, sharing=0b01, selection=0b010)),
            (obj(8, 1, bytes((0, 0, 0, 0b10001))), StyleCType.Type_1_Style,
             Style(flags=0, reserved=0, sharing=0b10, selection=0b001)),
            (obj(8, 1, bytes((0, 0, 0, 0b10010))), StyleCType.Type_1_Style,
             Style(flags=0, reserved=0, sharing=0b10, selection=0b010)),
            (obj(8, 1, bytes((0xab, 0xff, 0xff, 0xff))), StyleCType.Type_1_Style,
             Style(flags=0xab, reserved=(1 << 19) - 1, sharing=0b11, selection=0b111)),
            (CONFIRM, ResvConfirmCType.IPv4, ResvConfirm(address=address(V4))),
            (CONFIRM6, ResvConfirmCType.IPv6, ResvConfirm(address=address(V6))),
        )
        for (raw, c_type, contents), value in itertools.product(cases, VALUES):
            with self.subTest(object=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(2, *AHEAD, raw))
                item = packet.info.body[-1]
                self.assertEqual((item.c_type, type(item.c_type), item.contents), (c_type, type(c_type), contents))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])
            # NOTE: Built in a block of its own, where a refusal cannot hide the parse's warnings.
            with self.subTest(made=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(type=2, checksum=bytes(2),
                                        body=[{'class_num': raw[2], 'c_type': raw[3], 'contents': contents}])
                self.assertEqual(made.data, rsvp(2, raw))
            self.assertEqual(messages, [])

    def test_each_message_reads_its_objects(self) -> None:
        """A Resv, a ResvErr and a ResvConf decode each of the four, and rebuild."""
        expected = (('Session', 'Hop', 'TimeValues', 'ResvConfirm', 'Scope', 'Style'),
                    ('Session', 'Hop', 'SubCodeErrorSpec', 'Scope', 'Style'),
                    ('Session', 'ErrorSpec', 'ResvConfirm', 'Style'))
        for message, kinds in zip(MESSAGES, expected):
            with self.subTest(message=message.hex()), collect_protocol_warnings() as messages:
                packet = self._parse(checksummed(message))
                self.assertEqual(tuple(type(item.contents).__name__ for item in packet.info.body), kinds)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_another_c_type_keeps_its_contents_as_octets_under_each_mimic(self) -> None:
        """As :rfc:`2205#appendix-A` gives them no format, even where Wireshark reads a layout, short or not.

        Wireshark reads an IF_ID ERROR_SPEC by the layout of :rfc:`3473#section-8.2.1`, calling
        the frame "Malformed Packet" where its fields run past the octets on the wire.

        """
        cases = (
            obj(6, 3, ERROR_SPEC[4:] + struct.pack('!HH', 1, 8) + V4B),
            obj(6, 3, V4),
            obj(6, 4, V6),
            obj(6, 4, bytes(12)),
            obj(6, 5, V4),
            obj(7, 3, V4),
            obj(8, 2, bytes(4)),
            obj(15, 3, V4),
        )
        for raw, value in itertools.product(cases, VALUES):
            with self.subTest(object=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(3, *AHEAD, raw))
                item = packet.info.body[-1]
                self.assertEqual((int(item.c_type), item.contents), (raw[3], raw[4:]))
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    ##########################################################################
    # The rules.
    ##########################################################################

    def test_each_rule_under_each_mimic(self) -> None:
        for rule in RULES:
            self._assert_rule(*rule)

    def _assert_rule(self, label: str, packet: bytes, message: str, unset: str, wireshark: str,
                     scapy: str) -> None:
        """``packet`` is refused, warned of or accepted under each mimic, as its row of :data:`RULES` says."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for value in VALUES:
            verdict = {'wireshark': wireshark, 'scapy': scapy}.get(value, unset)  # type: ignore[arg-type]
            expected = [] if verdict == 'accept' else [f'RSVP: {message}']
            with self.subTest(case=label, mimic=value), mimic(value):
                if verdict == 'refuse':
                    with self.assertRaises(ProtocolError) as context:
                        self._parse(packet)
                    self.assertEqual(str(context.exception), f'RSVP: {message}')
                    continue
                with collect_protocol_warnings() as parsed:
                    layer = self._parse(packet)
                with collect_protocol_warnings() as rebuilt:
                    again = RSVP.from_data(layer.info)
                self.assertEqual((parsed, again.data, rebuilt), (expected, packet, expected))
                fields = RSVP._make_data(layer.info)  # pylint: disable=protected-access
                if verdict == 'accept':
                    with collect_protocol_warnings() as made:
                        self.assertEqual(RSVP.from_fields(**fields).data, packet)
                    self.assertEqual(made, [])
                else:
                    with self.assertRaises(ProtocolError) as context:
                        RSVP.from_fields(**fields)
                    self.assertEqual(str(context.exception), f'RSVP: {message}')

    def test_contents_breaking_their_format_are_kept_as_octets(self) -> None:
        """And the objects after them are read on, and decoded."""
        from pcapkit.protocols.application.rsvp.data import Scope, TimeValues

        with mimic(None), collect_protocol_warnings() as messages:
            packet = self._parse(rsvp(2, *AHEAD, obj(8, 1), TIME_VALUES, obj(7, 1, V4B + V4), obj(15, 2, V4)))
        scope = Scope(addresses=(ipaddress.ip_address(V4B), ipaddress.ip_address(V4)))
        self.assertEqual([item.contents for item in packet.info.body[2:]],
                         [b'', TimeValues(refresh_period=30000), scope, V4])
        self.assertEqual(messages, ['RSVP: [Class-Num 8] invalid length: 4',
                                    'RSVP: [Class-Num 7] address lower than the one before it',
                                    'RSVP: [Class-Num 15] invalid length: 8'])

    def test_the_size_a_cut_leaves_is_the_size_each_reader_takes(self) -> None:
        """:meth:`RSVP._rsvp_fits` checks a cut object's Length as its reader checks a whole one's."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        # pylint: disable=protected-access
        layer = self._parse(rsvp(2, *AHEAD))
        # NOTE: Their own lengths size a route, a SESSION_ATTRIBUTE, Integrated Services contents and a POLICY_DATA, so
        # zeros probe none; the route, intserv and policy_data modules of test_rsvp_*_2985_unit.py pin those.
        classes = [code for code in sorted(RSVP.__object__)
                   if RSVP.__object__[code] not in ('route', 'session_attribute', 'intserv', 'policy_data')]
        for class_num, c_type, size in itertools.product(classes, range(1, 5), range(41)):
            parser, _ = layer._lookup_rsvp('object', class_num)
            try:
                with collect_protocol_warnings():
                    parser(ClassNum(class_num), c_type, bytes(size))
            except ProtocolError:
                read = False
            else:
                read = True
            with self.subTest(class_num=class_num, c_type=c_type, size=size):
                self.assertIs(layer._rsvp_fits(ClassNum(class_num), c_type, size), read)

    ##########################################################################
    # Capture cuts.
    ##########################################################################

    def test_a_cut_inside_the_body_reads_the_octets_captured(self) -> None:
        """At every octet, on its own, and inside the header refused."""
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.utilities import config
        from pcapkit.utilities.exceptions import ProtocolError

        for message in map(checksummed, MESSAGES):
            for size, value in itertools.product(range(len(message)), VALUES):
                with self.subTest(message=message.hex(), size=size, mimic=value), mimic(value), \
                        mock.patch.object(config, 'CHECKSUM_VERIFY', True), collect_protocol_warnings() as messages:
                    if size < 8:
                        with self.assertRaisesRegex(ProtocolError, rf'^RSVP: invalid format: {size} octet\(s\) '
                                                                   r'for the header$'):
                            self._parse(message[:size])
                        continue
                    info = self._parse(message[:size]).info
                    self.assertEqual((info.length, info.body, info.get('__short_read__'), info.checksum_status),
                                     (len(message), cut_body(message, size), ('body', size - 8),
                                      ChecksumStatus.TRUNCATED))
                    self._assert_rebuilds(self._parse(message[:size]))
                self.assertEqual(messages, [])

    def test_a_frame_cut_at_every_octet_of_the_message(self) -> None:
        """Over each IP layer: inside the header the datagram is kept as Raw, quietly, and past it read short."""
        for message in map(checksummed, MESSAGES):
            whole = self._parse(message).info.body
            for over, frame in frames(message).items():
                start = len(frame) - len(message)
                for size in range(1, len(message) + 1):
                    with self.subTest(message=message.hex(), over=over, size=size), \
                            collect_protocol_warnings() as messages:
                        payload = extract(frame, start + size)[over].payload
                        if size < 8:
                            self.assertEqual((type(payload).__name__, payload.data, payload.info.error),
                                             ('Raw', message[:size],
                                              f'RSVP: invalid format: {size} octet(s) for the header'))
                            continue
                        self.assertEqual((type(payload).__name__, payload.info.body),
                                         ('RSVP', whole if size == len(message) else cut_body(message, size)))
                        self._assert_rebuilds(payload)
                    self.assertEqual(messages, [])

    def test_a_cut_keeps_the_size_rule(self) -> None:
        """Contents a cut ends inside are checked by the Length and C-Type it leaves, as a whole object's are.

        Each object is last, so Wireshark refuses it where a field it reads past the capture runs
        past the wire, and reads it as unset where that field ends on the wire, or silently where
        the capture holds every field it reads, as tshark 5.0.1 reports each.

        """
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for (item, held, warning, wireshark), value in itertools.product(HELD, VALUES):
            message = rsvp(2, *AHEAD, item)
            data = message[:len(message) - len(item) + 4 + held]
            verdict = {'wireshark': wireshark, 'scapy': 'accept'}.get(value, 'warn')  # type: ignore[arg-type]
            with self.subTest(object=item.hex(), held=held, mimic=value), mimic(value):
                if verdict == 'refuse':
                    with self.assertRaises(ProtocolError) as context:
                        self._parse(data)
                    self.assertEqual(str(context.exception), f'RSVP: {warning}')
                    continue
                expected = [] if verdict == 'accept' else [f'RSVP: {warning}']
                with collect_protocol_warnings() as parsed:
                    packet = self._parse(data)
                with collect_protocol_warnings() as rebuilt:
                    again = RSVP.from_data(packet.info)
                self.assertEqual((packet.info.body[-1].contents, parsed, again.data, rebuilt),
                                 (item[4:4 + held], expected, data, expected))

    ##########################################################################
    # Construction.
    ##########################################################################

    def test_make_round_trips(self) -> None:
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.error_spec_c_type import ErrorSpecCType
        from pcapkit.protocols.application.rsvp.data import ErrorSpec, ResvConfirm, Scope, Style
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        address = ipaddress.ip_address
        cases = (
            ([{'class_num': 6, 'contents': {'address': '192.0.2.1', 'in_place': True, 'code': 1, 'value': 2}},
              {'class_num': ClassNum.ERROR_SPEC, 'c_type': ErrorSpecCType.IPv6,
               'contents': ErrorSpec(address=address(V6), in_place=False, not_guilty=True, path_state_removed=False,
                                     reserved=0b11111, code=2, value=0x8003)},
              {'class_num': 6, 'c_type': 3, 'contents': V4}],
             rsvp(3, ERROR_SPEC, ERROR_SPEC6, obj(6, 3, V4))),
            ([{'class_num': 7, 'contents': {'addresses': ['192.0.2.1', address(V4B)]}},
              {'class_num': 7, 'c_type': 2, 'contents': Scope(addresses=(address(V6), address(V6B)))},
              {'class_num': 7, 'contents': {'addresses': (item for item in (V4,))}},
              {'class_num': 7, 'contents': {'addresses': [V4, V4]}}],
             rsvp(2, SCOPE, SCOPE6, obj(7, 1, V4), obj(7, 1, V4 + V4))),
            ([{'class_num': 8, 'contents': {'sharing': 1, 'selection': 2}},
              {'class_num': 8, 'contents': Style(flags=0xab, reserved=(1 << 19) - 1, sharing=3, selection=7)}],
             rsvp(2, STYLE, obj(8, 1, bytes((0xab, 0xff, 0xff, 0xff))))),
            ([{'class_num': 15, 'contents': {'address': '192.0.2.1'}},
              {'class_num': 15, 'c_type': 2, 'contents': ResvConfirm(address=address(V6))}],
             rsvp(7, CONFIRM, CONFIRM6)),
        )
        for body, octets in cases:
            with self.subTest(octets=octets.hex()), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(type=octets[1], checksum=bytes(2), body=body)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RSVP.from_data(self._parse(made.data).info)), octets)
            self.assertEqual(messages, [])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError, UnexpectedKeyword

        node = {'address': '192.0.2.1'}
        cases = (
            ({'class_num': 6, 'c_type': 3, 'contents': {}}, r'^RSVP: \[Class-Num 6\] no format for C-Type 3$'),
            ({'class_num': 7, 'c_type': 3, 'contents': {}}, r'^RSVP: \[Class-Num 7\] no format for C-Type 3$'),
            ({'class_num': 8, 'c_type': 2, 'contents': {}}, r'^RSVP: \[Class-Num 8\] no format for C-Type 2$'),
            ({'class_num': 15, 'c_type': 3, 'contents': {}}, r'^RSVP: \[Class-Num 15\] no format for C-Type 3$'),
            ({'class_num': 6, 'contents': {**node, 'in_place': 2}}, r'^RSVP: invalid \[Class-Num 6\] in_place: 2$'),
            ({'class_num': 6, 'contents': {**node, 'not_guilty': 2}},
             r'^RSVP: invalid \[Class-Num 6\] not_guilty: 2$'),
            ({'class_num': 6, 'contents': {**node, 'path_state_removed': 2}},
             r'^RSVP: invalid \[Class-Num 6\] path_state_removed: 2$'),
            ({'class_num': 6, 'contents': {**node, 'reserved': 32}}, r'^RSVP: invalid \[Class-Num 6\] reserved: 32$'),
            ({'class_num': 6, 'contents': {**node, 'code': 256}}, r'^RSVP: invalid \[Class-Num 6\] code: 256$'),
            ({'class_num': 6, 'contents': {**node, 'value': 1 << 16}},
             r'^RSVP: invalid \[Class-Num 6\] value: 65536$'),
            ({'class_num': 7, 'contents': {'addresses': '192.0.2.1'}},
             r"^RSVP: invalid \[Class-Num 7\] addresses: '192.0.2.1'$"),
            ({'class_num': 7, 'contents': {'addresses': V4}},
             r"^RSVP: invalid \[Class-Num 7\] addresses: b'\\xc0\\x00\\x02\\x01'$"),
            ({'class_num': 7, 'contents': {'addresses': {'192.0.2.1': 1}}},
             r"^RSVP: invalid \[Class-Num 7\] addresses: \{'192.0.2.1': 1\}$"),
            ({'class_num': 7, 'contents': {'addresses': 1}}, r'^RSVP: invalid \[Class-Num 7\] addresses: 1$'),
            # NOTE: Refused as their parse warns: of no address, and with one lower than the one before it.
            ({'class_num': 7, 'contents': {}}, r'^RSVP: \[Class-Num 7\] invalid length: 4$'),
            ({'class_num': 7, 'contents': {'addresses': [V4B, V4]}},
             r'^RSVP: \[Class-Num 7\] address lower than the one before it$'),
            ({'class_num': 7, 'c_type': 2, 'contents': {'addresses': [V6, V6B, V6B, V6]}},
             r'^RSVP: \[Class-Num 7\] address lower than the one before it$'),
            ({'class_num': 8, 'contents': {'flags': 256}}, r'^RSVP: invalid \[Class-Num 8\] flags: 256$'),
            ({'class_num': 8, 'contents': {'reserved': 1 << 19}}, r'^RSVP: invalid \[Class-Num 8\] reserved: 524288$'),
            ({'class_num': 8, 'contents': {'sharing': 4}}, r'^RSVP: invalid \[Class-Num 8\] sharing: 4$'),
            ({'class_num': 8, 'contents': {'selection': 8}}, r'^RSVP: invalid \[Class-Num 8\] selection: 8$'),
        )
        for item, message in cases:
            with self.subTest(item=item), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(type=2, body=[item])
        for item, message in (
                ({'class_num': 6, 'contents': {'address': '2001:db8::1'}},
                 r'^RSVP: \[Class-Num 6\] address: Expected 4 octets in '),
                ({'class_num': 7, 'c_type': 2, 'contents': {'addresses': [ipaddress.ip_address(V4)]}},
                 r'^RSVP: \[Class-Num 7\] address: IP version mismatch: 4 != 6$'),
                ({'class_num': 15, 'contents': {'address': True}}, r'^RSVP: \[Class-Num 15\] address: must not be '
                                                                   r'a bool'),
        ):
            with self.subTest(item=item), self.assertRaisesRegex(FieldValueError, message):
                RSVP.from_fields(type=2, body=[item])
        # NOTE: A key the object's builder never reads, which the octets would drop (#3572).
        for item, keys in (({'class_num': 6, 'contents': {**node, 'x': 1}}, "'x'"),
                           ({'class_num': 7, 'contents': node}, "'address' (did you mean 'addresses'?)"),
                           ({'class_num': 8, 'contents': {'option_vector': 0b01010}}, "'option_vector'"),
                           ({'class_num': 15, 'contents': {'addresses': [V4]}},
                            "'addresses' (did you mean 'address'?)")):
            with self.subTest(item=item), self.assertRaises(UnexpectedKeyword) as context:
                RSVP.from_fields(type=2, body=[item])
            self.assertEqual(str(context.exception),
                             f"RSVP: [Class-Num {item['class_num']}] unexpected keyword(s): {keys}")


class TestShortObjectsUnderEachMimic(unittest.TestCase):
    """Each of :data:`RULES` and :data:`FRAMES`, in a fresh interpreter per ``PCAPKIT_MIMIC`` value."""

    def test_each_rule_reads_so_on_its_own_and_behind_ipv4(self) -> None:
        """Behind IPv4 a refusal keeps the message as Raw and logs nothing (#2588); a warning logs its message."""
        for value in VALUES:
            report = outcome(value)['messages']
            for label, message, warning, unset, wireshark, scapy in RULES:
                error = f'RSVP: {warning}'
                verdict = {'wireshark': wireshark, 'scapy': scapy}.get(value, unset)  # type: ignore[arg-type]
                refused = verdict == 'refuse'
                warned = [] if verdict in ('refuse', 'accept') else [error]
                parsed = {'refused': error if refused else None, 'warned': warned}  # type: dict[str, Any]
                if not refused:
                    parsed['rebuilt'] = [message.hex(), {'refused': None, 'warned': warned}]
                built = verdict == 'accept'
                parsed['made'] = [message.hex() if built else None,
                                  {'refused': None if built else error, 'warned': []}]
                parsed['ipv4'] = {'refused': None, 'warned': warned, 'payload': 'Raw' if refused else 'RSVP',
                                  'error': error if refused else None, 'logged': warned}
                with self.subTest(mimic=value, case=label):
                    self.assertEqual(report[message.hex()], parsed)

    def test_each_frame_reads_as_tshark_reports_it(self) -> None:
        """``wireshark`` refuses where tshark 5.0.1 calls the frame malformed, and warns where short.

        It warns as unset does, less the first of a tuple of warnings, as Wireshark reads a Length
        not a multiple of 4 silently.

        """
        for value in VALUES:
            for index, ((_, _, over, warning, wireshark), result) in enumerate(zip(FRAMES, outcome(value)['inside'])):
                verdict = {'wireshark': wireshark, 'scapy': 'accept'}.get(value, 'warn')  # type: ignore[arg-type]
                refused = verdict == 'refuse'
                issued = [f'RSVP: {item}' for item in ((warning,) if isinstance(warning, str) else warning or ())]
                warned = [] if verdict in ('refuse', 'accept') else issued[-1:] if value == 'wireshark' else issued
                expected = {'refused': None, 'warned': warned, 'payload': 'Raw' if refused else 'RSVP',
                            'error': issued[-1] if refused else None}
                with self.subTest(mimic=value, frame=index, over=over):
                    self.assertEqual(result, expected)

    def test_a_rebuild_reports_what_its_parse_reported(self) -> None:
        """Each RSVP layer behind IPv4 and in a frame rebuilds byte-exactly, warning as its parse did (#3234)."""
        for value in VALUES:
            report = outcome(value)
            layers = [item['ipv4'] for item in report['messages'].values()] + report['inside']
            self.assertEqual(len(report['rebuilds']), [item['payload'] for item in layers].count('RSVP'))
            for data, warned, rebuilt in report['rebuilds']:
                with self.subTest(mimic=value, data=data):
                    self.assertEqual(rebuilt, [data, {'refused': None, 'warned': warned}])


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 keeps each of the four as ``RSVP_Data``, with no log, as the ``scapy`` rows have it."""

    def setUp(self) -> None:
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.ERROR)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.contrib import rsvp as contrib  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)

    @staticmethod
    def layers(packet: bytes) -> 'list[str]':
        """The names of the layers Scapy reads ``packet`` over IPv4 as."""
        from scapy.layers.inet import IP

        layer, names = IP(ipv4(packet)).payload, []
        while type(layer).__name__ != 'NoPayload':
            names.append(type(layer).__name__)
            layer = layer.payload
        return names

    def test_scapy_reads_each_rule(self) -> None:
        for label, packet, *_ in RULES:
            with self.subTest(case=label), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(packet)[0], 'RSVP')

    def test_scapy_keeps_each_object_as_data(self) -> None:
        """``RSVP_Data`` reads its octets by the Length, whatever the C-Type, the size or the order of its contents."""
        from scapy.layers.inet import IP

        for raw in (ERROR_SPEC, ERROR_SPEC6, obj(6, 1), obj(6, 2, V6[:4]), obj(6, 3, V4), SCOPE, SCOPE6, obj(7, 1),
                    obj(7, 1, V4B + V4), obj(7, 2, V6 + V6B[:4]), obj(7, 3, V4), STYLE, obj(8, 1), LONG_STYLE,
                    obj(8, 2, bytes(4)), CONFIRM, CONFIRM6, obj(15, 1), obj(15, 2, V6[:8]), obj(15, 3, V4)):
            message = rsvp(2, HOP, raw, TIME_VALUES)
            with self.subTest(object=raw.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(message), ['RSVP', 'RSVP_Object', 'RSVP_HOP', 'RSVP_Object', 'RSVP_Data',
                                                        'RSVP_Object', 'RSVP_Time'])
                self.assertEqual(IP(ipv4(message))['RSVP_Data'].Data, raw[4:])


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDPKTTests(unittest.TestCase):
    """DPKT keeps the payload of IP protocol 46 as octets, as the ``dpkt`` rows have it."""

    def test_dpkt_reads_no_rsvp(self) -> None:
        from dpkt.ip import IP
        from dpkt.ip6 import IP6

        for message in MESSAGES + tuple(message for _, message, *_ in RULES):
            with self.subTest(message=message.hex()):
                self.assertEqual((IP(ipv4(message)).data, IP6(ipv6(message)).data), (message, message))


if __name__ == '__main__':
    unittest.main()
