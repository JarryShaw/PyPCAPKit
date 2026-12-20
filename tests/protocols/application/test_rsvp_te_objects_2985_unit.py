# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's RSVP_LABEL, LABEL_REQUEST and HELLO objects, and the Hello message.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes an RSVP_LABEL of C-Type 1, a
LABEL_REQUEST of C-Type 1, 2 or 3 and a HELLO of C-Type 1 or 2 by the layouts of :rfc:`3209`
sections 4.1, 4.2 and 5.2, reads the objects of a Hello message (section 5.1), and keeps the
contents of another C-Type as octets. Contents not of the size their C-Type gives are kept as
octets, and a Frame Relay label range of a DLI other than 0 or 2, or of a DLCI past the 10 bits a
DLI of 0 gives, and a HELLO of a zero Src_Instance are read on: each warns on a parse and a
rebuild and is refused on a fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its
engine as the page's *Mimic Mode* rows say, ``wireshark`` as tshark 5.0.1 reports each frame of
:data:`RULES`, :data:`CUTS` and :data:`HELD`, which :class:`TestShortObjectsUnderEachMimic` checks
with each value set before a fresh interpreter starts. A capture cut at every octet reads the
octets captured, on its own and in a frame, and every message rebuilds byte-exactly. Every octet
string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import functools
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

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings, mimic,
                            scale_timeout, skip_unless_pinned)
from tests._tiers import ROOT
from tests.protocols.application.test_rsvp_unit import (CHILD, HOP, SENDER_TEMPLATE, SESSION, TIME_VALUES, checksummed,
                                                        extract, frames, ipv4, ipv6, obj, rsvp)

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'


def frame_relay(dli: int, minimum: int, maximum: int, reserved: int = 0) -> bytes:
    """A LABEL_REQUEST of a Frame Relay label range, of L3PID IPv4 (RFC 3209 section 4.2.3)."""
    return obj(19, 3, struct.pack('!HHII', 0, 0x0800, reserved << 25 | dli << 23 | minimum, maximum))


#: An RSVP_LABEL of label 16 (RFC 3209 section 4.1).
LABEL = obj(16, 1, struct.pack('!I', 16))
#: A LABEL_REQUEST without label range, of L3PID IPv4 (RFC 3209 section 4.2.1).
REQUEST = obj(19, 1, struct.pack('!HH', 0, 0x0800))
#: A LABEL_REQUEST of an ATM label range, M set, of VPI/VCI 1/32 to 2/64 (RFC 3209 section 4.2.2).
ATM = obj(19, 2, struct.pack('!HHII', 0, 0x0800, 1 << 31 | 1 << 16 | 32, 2 << 16 | 64))
#: A LABEL_REQUEST of a Frame Relay label range of 23-bit DLCIs 16 to 1000.
FRAME_RELAY = frame_relay(2, 16, 1000)
#: A HELLO REQUEST and a HELLO ACK (RFC 3209 section 5.2).
HELLO, HELLO_ACK = obj(22, 1, struct.pack('!II', 1, 0)), obj(22, 2, struct.pack('!II', 7, 1))
#: A STYLE of the FF style, and a FILTER_SPEC of the SENDER_TEMPLATE's sender.
STYLE, FILTER_SPEC = obj(8, 1, bytes((0, 0, 0, 0b01010))), obj(10, 1, SENDER_TEMPLATE[4:])
#: The SESSION and RSVP_HOP a Path or Resv message here opens with.
AHEAD = (SESSION, HOP)
#: Three Path messages, a Resv and two Hello messages (RFC 3209 sections 3.1, 3.2 and 5.1).
MESSAGES = (
    rsvp(1, *AHEAD, TIME_VALUES, REQUEST, SENDER_TEMPLATE),
    rsvp(1, *AHEAD, TIME_VALUES, ATM, SENDER_TEMPLATE),
    rsvp(1, *AHEAD, TIME_VALUES, FRAME_RELAY, SENDER_TEMPLATE),
    rsvp(2, *AHEAD, TIME_VALUES, STYLE, FILTER_SPEC, LABEL),
    rsvp(20, HELLO),
    rsvp(20, HELLO_ACK),
)

#: A message breaking each rule, what its parse warns, and what the unset mimic, Wireshark and
#: Scapy do with it, as :data:`tests.protocols.application.test_rsvp_unit.RULES` has them.
#: tshark 5.0.1 calls each ``refuse`` frame "Malformed Packet", and reads the rest silently.
RULES = (
    ('RSVP_LABEL of no contents', rsvp(2, *AHEAD, obj(16, 1)), '[Class-Num 16] invalid length: 4',
     'warn', 'refuse', 'accept'),
    ('RSVP_LABEL of no contents ahead of a TIME_VALUES', rsvp(2, *AHEAD, obj(16, 1), TIME_VALUES),
     '[Class-Num 16] invalid length: 4', 'warn', 'accept', 'accept'),
    ('RSVP_LABEL of 8 octets', rsvp(2, *AHEAD, obj(16, 1, LABEL[4:] + bytes(4))), '[Class-Num 16] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('LABEL_REQUEST of no contents', rsvp(1, *AHEAD, obj(19, 1)), '[Class-Num 19] invalid length: 4',
     'warn', 'refuse', 'accept'),
    ('LABEL_REQUEST of 8 octets', rsvp(1, *AHEAD, obj(19, 1, REQUEST[4:] + bytes(4))),
     '[Class-Num 19] invalid length: 12', 'warn', 'accept', 'accept'),
    ('ATM LABEL_REQUEST of 4 octets', rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:])), '[Class-Num 19] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('ATM LABEL_REQUEST of 4 octets ahead of a TIME_VALUES', rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:]), TIME_VALUES),
     '[Class-Num 19] invalid length: 8', 'warn', 'accept', 'accept'),
    ('ATM LABEL_REQUEST of 8 octets', rsvp(1, *AHEAD, obj(19, 2, ATM[4:12])), '[Class-Num 19] invalid length: 12',
     'warn', 'refuse', 'accept'),
    ('ATM LABEL_REQUEST of 16 octets', rsvp(1, *AHEAD, obj(19, 2, ATM[4:] + bytes(4))),
     '[Class-Num 19] invalid length: 20', 'warn', 'accept', 'accept'),
    ('Frame Relay LABEL_REQUEST of 8 octets', rsvp(1, *AHEAD, obj(19, 3, FRAME_RELAY[4:12])),
     '[Class-Num 19] invalid length: 12', 'warn', 'refuse', 'accept'),
    ('Frame Relay LABEL_REQUEST of 8 octets ahead of a TIME_VALUES',
     rsvp(1, *AHEAD, obj(19, 3, FRAME_RELAY[4:12]), TIME_VALUES), '[Class-Num 19] invalid length: 12',
     'warn', 'accept', 'accept'),
    ('HELLO of 4 octets', rsvp(20, obj(22, 1, HELLO[4:8])), '[Class-Num 22] invalid length: 8',
     'warn', 'refuse', 'accept'),
    ('HELLO ACK of 4 octets ahead of a TIME_VALUES', rsvp(20, obj(22, 2, HELLO_ACK[4:8]), TIME_VALUES),
     '[Class-Num 22] invalid length: 8', 'warn', 'accept', 'accept'),
    ('HELLO of 12 octets', rsvp(20, obj(22, 1, HELLO[4:] + bytes(4))), '[Class-Num 22] invalid length: 16',
     'warn', 'accept', 'accept'),
    ('Frame Relay LABEL_REQUEST of DLI 1', rsvp(1, *AHEAD, frame_relay(1, 16, 1000)), '[Class-Num 19] invalid DLI: 1',
     'warn', 'accept', 'accept'),
    ('Frame Relay LABEL_REQUEST of DLI 3', rsvp(1, *AHEAD, frame_relay(3, 0, 0)), '[Class-Num 19] invalid DLI: 3',
     'warn', 'accept', 'accept'),
    ('Frame Relay LABEL_REQUEST of DLI 0 and a Minimum DLCI of 11 bits',
     rsvp(1, *AHEAD, frame_relay(0, 1 << 10, 1000)), '[Class-Num 19] Minimum DLCI 1024 past the 10 bits of DLI 0',
     'warn', 'accept', 'accept'),
    ('Frame Relay LABEL_REQUEST of DLI 0 and a Maximum DLCI of 23 bits',
     rsvp(1, *AHEAD, frame_relay(0, 16, (1 << 23) - 1)),
     '[Class-Num 19] Maximum DLCI 8388607 past the 10 bits of DLI 0', 'warn', 'accept', 'accept'),
    ('HELLO of a zero Src_Instance', rsvp(20, obj(22, 1, bytes(8))), '[Class-Num 22] zero Src_Instance',
     'warn', 'accept', 'accept'),
    ('HELLO ACK of a zero Src_Instance', rsvp(20, obj(22, 2, struct.pack('!II', 0, 7))),
     '[Class-Num 22] zero Src_Instance', 'warn', 'accept', 'accept'),
)

#: A message, the octets of its frame a capture leaves out, what its parse warns, and what
#: Wireshark 5.0.1 does with the frame, as tshark reports it. ``refuse``: "Malformed Packet".
#: ``warn``: "Packet size limited during capture", as unset does. ``accept``: silent. The first
#: are cut inside contents of their size, the short read's alone.
CUTS = (
    (rsvp(2, *AHEAD, LABEL), 2, None, 'warn'),
    (rsvp(1, *AHEAD, REQUEST), 2, None, 'warn'),
    (rsvp(1, *AHEAD, ATM), 7, None, 'warn'),
    (rsvp(1, *AHEAD, ATM), 2, None, 'warn'),
    (rsvp(1, *AHEAD, FRAME_RELAY), 5, None, 'warn'),
    (rsvp(20, HELLO), 6, None, 'warn'),
    (rsvp(20, HELLO_ACK), 2, None, 'warn'),
    # NOTE: Then a short object last, the octets past the RSVP Length holding the field Wireshark
    # throws at or not: an ATM range's M bit and its octet after, and a Frame Relay one's DLI.
    (rsvp(2, *AHEAD, obj(16, 1), trailer=bytes(4)), 4, '[Class-Num 16] invalid length: 4', 'warn'),
    (rsvp(2, *AHEAD, obj(16, 1), trailer=bytes(3)), 3, '[Class-Num 16] invalid length: 4', 'refuse'),
    (rsvp(1, *AHEAD, obj(19, 1), trailer=bytes(3)), 3, '[Class-Num 19] invalid length: 4', 'refuse'),
    (rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:]), trailer=bytes(1)), 1, '[Class-Num 19] invalid length: 8', 'warn'),
    (rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:]), trailer=bytes(2)), 1, '[Class-Num 19] invalid length: 8', 'warn'),
    (rsvp(1, *AHEAD, obj(19, 2, ATM[4:12]), trailer=bytes(2)), 2, '[Class-Num 19] invalid length: 12', 'warn'),
    (rsvp(1, *AHEAD, obj(19, 2, ATM[4:12]), trailer=bytes(1)), 1, '[Class-Num 19] invalid length: 12', 'refuse'),
    (rsvp(1, *AHEAD, obj(19, 3, REQUEST[4:]), trailer=bytes(2)), 2, '[Class-Num 19] invalid length: 8', 'warn'),
    (rsvp(1, *AHEAD, obj(19, 3, REQUEST[4:]), trailer=bytes(1)), 1, '[Class-Num 19] invalid length: 8', 'refuse'),
    (rsvp(1, *AHEAD, obj(19, 3, FRAME_RELAY[4:12]), trailer=bytes(4)), 3, '[Class-Num 19] invalid length: 12',
     'warn'),
    (rsvp(1, *AHEAD, obj(19, 3, FRAME_RELAY[4:12]), trailer=bytes(3)), 3, '[Class-Num 19] invalid length: 12',
     'refuse'),
    (rsvp(20, obj(22, 1, HELLO[4:8]), trailer=bytes(4)), 4, '[Class-Num 22] invalid length: 8', 'warn'),
    (rsvp(20, obj(22, 1, HELLO[4:8]), trailer=bytes(3)), 3, '[Class-Num 22] invalid length: 8', 'refuse'),
    # NOTE: Or cut inside the object after a short one, or inside a short or long one itself.
    (rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:]), TIME_VALUES), 6, '[Class-Num 19] invalid length: 8', 'warn'),
    (rsvp(1, *AHEAD, obj(19, 2, REQUEST[4:])), 2, '[Class-Num 19] invalid length: 8', 'warn'),
    (rsvp(2, *AHEAD, obj(16, 1, LABEL[4:] + bytes(4))), 6, '[Class-Num 16] invalid length: 12', 'warn'),
    (rsvp(2, *AHEAD, obj(16, 1, LABEL[4:] + bytes(4))), 2, '[Class-Num 16] invalid length: 12', 'accept'),
    (rsvp(1, *AHEAD, obj(19, 2, ATM[4:] + bytes(4))), 6, '[Class-Num 19] invalid length: 20', 'warn'),
    (rsvp(20, obj(22, 2, HELLO_ACK[4:] + bytes(4))), 2, '[Class-Num 22] invalid length: 16', 'accept'),
)
#: Each of :data:`CUTS` over each IP layer: the frame, the octets a capture holds of it, the IP
#: layer, the warnings, and what Wireshark 5.0.1 does.
FRAMES = tuple((frame, len(frame) - uncaptured, over, warning, wireshark)
               for message, uncaptured, warning, wireshark in CUTS for over, frame in frames(message).items())
#: An object breaking the size rule, last, the octets of its contents a cut leaves, the warning,
#: and what Wireshark 5.0.1 does, as for :data:`CUTS`.
HELD = (
    (obj(16, 1, LABEL[4:] + bytes(4)), 2, '[Class-Num 16] invalid length: 12', 'warn'),
    (obj(16, 1, LABEL[4:] + bytes(4)), 6, '[Class-Num 16] invalid length: 12', 'accept'),
    (obj(19, 2, REQUEST[4:]), 2, '[Class-Num 19] invalid length: 8', 'warn'),
    (obj(19, 2, ATM[4:12]), 7, '[Class-Num 19] invalid length: 12', 'warn'),
    (obj(19, 2, ATM[4:] + bytes(4)), 12, '[Class-Num 19] invalid length: 20', 'accept'),
    (obj(19, 3, FRAME_RELAY[4:12]), 6, '[Class-Num 19] invalid length: 12', 'warn'),
    (obj(22, 1, HELLO[4:8]), 2, '[Class-Num 22] invalid length: 8', 'warn'),
    (obj(22, 1, HELLO[4:] + bytes(4)), 6, '[Class-Num 22] invalid length: 16', 'warn'),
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


class TestTEObjects(unittest.TestCase):
    """Pin the three objects and the Hello message: parse against RFC 3209, warn and refuse, cut, and build."""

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
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.application.rsvp.data import (ATMLabelRequest, FrameRelayLabelRequest, Hello, Label,
                                                             LabelRequest)
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        ipv4_ = EtherType.Internet_Protocol_version_4
        atm = {'reserved': 0, 'l3pid': ipv4_, 'merge': True, 'min_reserved': 0, 'min_vpi': 1, 'min_vci': 32,
               'max_reserved': 0, 'max_vpi': 2, 'max_vci': 64}
        cases = (
            (LABEL, Label(label=16)),
            (obj(16, 1, bytes((0xff,)) * 4), Label(label=(1 << 32) - 1)),
            (REQUEST, LabelRequest(reserved=0, l3pid=ipv4_)),
            # NOTE: Each Reserved field is ignored on receipt (RFC 3209 section 4.2), so kept as read.
            (obj(19, 1, struct.pack('!HH', 0xffff, 0x86dd)), LabelRequest(reserved=0xffff, l3pid=EtherType(0x86dd))),
            (ATM, ATMLabelRequest(**atm)),
            (obj(19, 2, ATM[4:8] + struct.pack('!II', 0x0001_0020, 0x0002_0040)),
             ATMLabelRequest(**{**atm, 'merge': False})),
            # NOTE: M clear and the Reserved bits after it set, so M is read from its own bit alone.
            (obj(19, 2, ATM[4:8] + struct.pack('!II', 0x4001_0020, 0x5002_0040)),
             ATMLabelRequest(**{**atm, 'merge': False, 'min_reserved': 4, 'max_reserved': 5})),
            (obj(19, 2, bytes((0xff,)) * 12),
             ATMLabelRequest(reserved=0xffff, l3pid=EtherType.get(0xffff), merge=True, min_reserved=0b111,
                             min_vpi=0xfff, min_vci=0xffff, max_reserved=0xf, max_vpi=0xfff, max_vci=0xffff)),
            (FRAME_RELAY, FrameRelayLabelRequest(reserved=0, l3pid=ipv4_, min_reserved=0, dli=2, min_dlci=16,
                                                 max_reserved=0, max_dlci=1000)),
            (frame_relay(2, (1 << 23) - 1, (1 << 32) - 1, reserved=0x7f),
             FrameRelayLabelRequest(reserved=0, l3pid=ipv4_, min_reserved=0x7f, dli=2, min_dlci=(1 << 23) - 1,
                                    max_reserved=0x1ff, max_dlci=(1 << 23) - 1)),
            # NOTE: A DLI of 0 gives 10-bit DLCIs, the widest of them, and its range's Reserved fields set.
            (frame_relay(0, 16, 1023 | 0x1ff << 23, reserved=0x7f),
             FrameRelayLabelRequest(reserved=0, l3pid=ipv4_, min_reserved=0x7f, dli=0, min_dlci=16, max_reserved=0x1ff,
                                    max_dlci=1023)),
            (HELLO, Hello(src_instance=1, dst_instance=0)),
            (HELLO_ACK, Hello(src_instance=7, dst_instance=1)),
        )
        for (raw, contents), value in itertools.product(cases, VALUES):
            message = rsvp(20 if raw[2] == 22 else 1, raw)
            with self.subTest(object=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                packet = self._parse(message)
                item = packet.info.body[-1]
                self.assertEqual((item.c_type, type(item.c_type), item.contents), (raw[3], int, contents))
                if raw[2] == 19:
                    self.assertIs(type(item.contents.l3pid), EtherType)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])
            # NOTE: Built in a block of its own, where a refusal cannot hide the parse's warnings.
            with self.subTest(made=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(type=message[1], checksum=bytes(2),
                                        body=[{'class_num': raw[2], 'c_type': raw[3], 'contents': contents}])
                self.assertEqual(made.data, message)
            self.assertEqual(messages, [])

    def test_each_message_reads_its_objects(self) -> None:
        """Each Path, the Resv and each Hello decode their objects, and rebuild."""
        expected = (('Session', 'Hop', 'TimeValues', 'LabelRequest', 'FilterSpec'),
                    ('Session', 'Hop', 'TimeValues', 'ATMLabelRequest', 'FilterSpec'),
                    ('Session', 'Hop', 'TimeValues', 'FrameRelayLabelRequest', 'FilterSpec'),
                    ('Session', 'Hop', 'TimeValues', 'Style', 'FilterSpec', 'Label'),
                    ('Hello',), ('Hello',))
        for message, kinds in zip(MESSAGES, expected):
            with self.subTest(message=message.hex()), collect_protocol_warnings() as messages:
                packet = self._parse(checksummed(message))
                self.assertEqual(tuple(type(item.contents).__name__ for item in packet.info.body), kinds)
                self._assert_rebuilds(packet)
            self.assertEqual(messages, [])

    def test_another_c_type_keeps_its_contents_as_octets_under_each_mimic(self) -> None:
        """As :rfc:`3209` gives them no format, short or not, though Wireshark reads a generalized one's layout."""
        cases = (obj(16, 2, LABEL[4:]), obj(16, 2), obj(16, 3, bytes(12)), obj(16, 4, bytes(8)),
                 obj(19, 4, REQUEST[4:]), obj(19, 4), obj(19, 5, REQUEST[4:]), obj(19, 6, bytes(4)),
                 obj(22, 3, HELLO[4:]), obj(22, 3))
        for raw, value in itertools.product(cases, VALUES):
            with self.subTest(object=raw.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                packet = self._parse(rsvp(20 if raw[2] == 22 else 1, raw))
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

    def test_each_dlci_past_ten_bits_is_warned_of(self) -> None:
        """Minimum, then Maximum, each read as it is, and the first refused on construction."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        packet = rsvp(1, *AHEAD, frame_relay(0, 1 << 22, 1 << 10))
        with mimic(None), collect_protocol_warnings() as messages:
            layer = self._parse(packet)
        self.assertEqual((layer.info.body[-1].contents.min_dlci, layer.info.body[-1].contents.max_dlci),
                         (1 << 22, 1 << 10))
        self.assertEqual(messages, ['RSVP: [Class-Num 19] Minimum DLCI 4194304 past the 10 bits of DLI 0',
                                    'RSVP: [Class-Num 19] Maximum DLCI 1024 past the 10 bits of DLI 0'])
        with mimic(None), self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 19\] Minimum DLCI 4194304 '):
            RSVP.from_fields(**RSVP._make_data(layer.info))  # pylint: disable=protected-access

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
            message = rsvp(20 if item[2] == 22 else 1, *(() if item[2] == 22 else AHEAD), item)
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
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.protocols.application.rsvp.data import ATMLabelRequest, Hello, Label
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        cases = (
            ([{'class_num': 16, 'contents': {'label': 16}},
              {'class_num': ClassNum.RSVP_LABEL, 'contents': Label(label=16)},
              {'class_num': 16, 'c_type': 2, 'contents': LABEL[4:]}],
             rsvp(2, LABEL, LABEL, obj(16, 2, LABEL[4:]))),
            # NOTE: A LABEL_REQUEST's L3PID is IPv4 when not given, and a Frame Relay range's DLI 2.
            ([{'class_num': 19, 'contents': {}}, {'class_num': 19, 'c_type': 1, 'contents': {'l3pid': 0x0800}},
              {'class_num': 19, 'c_type': 2, 'contents': {'merge': True, 'min_vpi': 1, 'min_vci': 32, 'max_vpi': 2,
                                                          'max_vci': 64}},
              {'class_num': 19, 'c_type': 2, 'contents': ATMLabelRequest(
                  reserved=0, l3pid=EtherType.Internet_Protocol_version_4, merge=True, min_reserved=0, min_vpi=1,
                  min_vci=32, max_reserved=0, max_vpi=2, max_vci=64)},
              {'class_num': 19, 'c_type': 3, 'contents': {'min_dlci': 16, 'max_dlci': 1000}},
              {'class_num': 19, 'c_type': 3, 'contents': {'l3pid': EtherType.Internet_Protocol_version_4, 'dli': 0,
                                                          'min_dlci': 16, 'max_dlci': 1023}},
              {'class_num': 19, 'c_type': 4, 'contents': REQUEST[4:]}],
             rsvp(1, REQUEST, REQUEST, ATM, ATM, FRAME_RELAY, frame_relay(0, 16, 1023), obj(19, 4, REQUEST[4:]))),
            ([{'class_num': 22, 'contents': {'src_instance': 1}},
              {'class_num': 22, 'c_type': 2, 'contents': Hello(src_instance=7, dst_instance=1)},
              {'class_num': 22, 'c_type': 3, 'contents': b''}],
             rsvp(20, HELLO, HELLO_ACK, obj(22, 3))),
        )
        for body, octets in cases:
            with self.subTest(octets=octets.hex()), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(type=octets[1], checksum=bytes(2), body=body)
                self.assertEqual(made.data, octets)
                self.assertEqual(bytes(RSVP.from_data(self._parse(made.data).info)), octets)
            self.assertEqual(messages, [])

    def test_make_refuses_what_would_not_read_back(self) -> None:
        from pcapkit.const.reg.ethertype import EtherType
        from pcapkit.protocols.application.rsvp.data import ATMLabelRequest, FrameRelayLabelRequest, LabelRequest
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        ipv4_ = EtherType.Internet_Protocol_version_4
        atm = ATMLabelRequest(reserved=0, l3pid=ipv4_, merge=False, min_reserved=0, min_vpi=0, min_vci=0,
                              max_reserved=0, max_vpi=0, max_vci=0)
        cases = (
            ({'class_num': 16, 'c_type': 2, 'contents': {}}, r'^RSVP: \[Class-Num 16\] no format for C-Type 2$'),
            ({'class_num': 19, 'c_type': 4, 'contents': {}}, r'^RSVP: \[Class-Num 19\] no format for C-Type 4$'),
            ({'class_num': 22, 'c_type': 3, 'contents': {}}, r'^RSVP: \[Class-Num 22\] no format for C-Type 3$'),
            ({'class_num': 16, 'contents': {'label': 1 << 32}}, r'^RSVP: invalid \[Class-Num 16\] label: 4294967296$'),
            ({'class_num': 19, 'contents': {'reserved': 1 << 16}}, r'^RSVP: invalid \[Class-Num 19\] reserved: 65536$'),
            ({'class_num': 19, 'contents': {'l3pid': 1 << 16}}, r'^RSVP: invalid \[Class-Num 19\] l3pid: 65536$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'merge': 2}}, r'^RSVP: invalid \[Class-Num 19\] merge: 2$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'min_reserved': 8}},
             r'^RSVP: invalid \[Class-Num 19\] min_reserved: 8$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'min_vpi': 1 << 12}},
             r'^RSVP: invalid \[Class-Num 19\] min_vpi: 4096$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'min_vci': 1 << 16}},
             r'^RSVP: invalid \[Class-Num 19\] min_vci: 65536$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'max_reserved': 16}},
             r'^RSVP: invalid \[Class-Num 19\] max_reserved: 16$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'max_vpi': 1 << 12}},
             r'^RSVP: invalid \[Class-Num 19\] max_vpi: 4096$'),
            ({'class_num': 19, 'c_type': 2, 'contents': {'max_vci': 1 << 16}},
             r'^RSVP: invalid \[Class-Num 19\] max_vci: 65536$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'min_reserved': 128}},
             r'^RSVP: invalid \[Class-Num 19\] min_reserved: 128$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'dli': 4}}, r'^RSVP: invalid \[Class-Num 19\] dli: 4$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'min_dlci': 1 << 23}},
             r'^RSVP: invalid \[Class-Num 19\] min_dlci: 8388608$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'max_reserved': 512}},
             r'^RSVP: invalid \[Class-Num 19\] max_reserved: 512$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'max_dlci': 1 << 23}},
             r'^RSVP: invalid \[Class-Num 19\] max_dlci: 8388608$'),
            ({'class_num': 22, 'contents': {'src_instance': 1 << 32}},
             r'^RSVP: invalid \[Class-Num 22\] src_instance: 4294967296$'),
            ({'class_num': 22, 'contents': {'src_instance': 1, 'dst_instance': 1 << 32}},
             r'^RSVP: invalid \[Class-Num 22\] dst_instance: 4294967296$'),
            # NOTE: Refused as their parse warns: a DLI neither 0 nor 2, a DLCI past the 10 bits of DLI
            # 0, and a zero Src_Instance, which is the default.
            ({'class_num': 19, 'c_type': 3, 'contents': {'dli': 1}}, r'^RSVP: \[Class-Num 19\] invalid DLI: 1$'),
            ({'class_num': 19, 'c_type': 3, 'contents': {'dli': 0, 'max_dlci': 1 << 10}},
             r'^RSVP: \[Class-Num 19\] Maximum DLCI 1024 past the 10 bits of DLI 0$'),
            ({'class_num': 22, 'contents': {}}, r'^RSVP: \[Class-Num 22\] zero Src_Instance$'),
            # NOTE: A data model of another C-Type's layout, whose fields the octets would drop.
            ({'class_num': 19, 'contents': atm}, r'^RSVP: \[Class-Num 19\] invalid contents for C-Type 1: '
                                                 r'ATMLabelRequest$'),
            ({'class_num': 19, 'c_type': 2, 'contents': LabelRequest(reserved=0, l3pid=ipv4_)},
             r'^RSVP: \[Class-Num 19\] invalid contents for C-Type 2: LabelRequest$'),
            ({'class_num': 19, 'c_type': 2, 'contents': FrameRelayLabelRequest(
                reserved=0, l3pid=ipv4_, min_reserved=0, dli=2, min_dlci=0, max_reserved=0, max_dlci=0)},
             r'^RSVP: \[Class-Num 19\] invalid contents for C-Type 2: FrameRelayLabelRequest$'),
            ({'class_num': 19, 'c_type': 3, 'contents': atm},
             r'^RSVP: \[Class-Num 19\] invalid contents for C-Type 3: ATMLabelRequest$'),
        )
        for item, message in cases:
            with self.subTest(item=item), self.assertRaisesRegex(ProtocolError, message):
                RSVP.from_fields(type=1, body=[item])
        # NOTE: A key the object's builder never reads, which the octets would drop (#3572), as is
        # a key of another C-Type's layout.
        for item, keys in (({'class_num': 16, 'contents': {'label': 1, 'x': 1}}, "'x'"),
                           ({'class_num': 19, 'contents': {'merge': True}}, "'merge'"),
                           ({'class_num': 19, 'c_type': 2, 'contents': {'dli': 2}}, "'dli'"),
                           ({'class_num': 19, 'c_type': 3, 'contents': {'min_vpi': 1}},
                            "'min_vpi' (did you mean 'min_dlci'?)"),
                           ({'class_num': 22, 'contents': {'src_instance': 1, 'instance': 1}},
                            "'instance' (did you mean 'src_instance'?)")):
            with self.subTest(item=item), self.assertRaises(UnexpectedKeyword) as context:
                RSVP.from_fields(type=1, body=[item])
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
        """``wireshark`` refuses where tshark 5.0.1 calls the frame malformed, and warns where short."""
        for value in VALUES:
            for index, ((_, _, over, warning, wireshark), result) in enumerate(zip(FRAMES, outcome(value)['inside'])):
                verdict = {'wireshark': wireshark, 'scapy': 'accept'}.get(value, 'warn')  # type: ignore[arg-type]
                refused = verdict == 'refuse'
                issued = [] if warning is None else [f'RSVP: {warning}']
                warned = [] if verdict in ('refuse', 'accept') else issued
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
    """Scapy 2.8.0 reads the three as the ``scapy`` rows have it, with no log."""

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

    def test_scapy_keeps_a_label_and_a_hello_as_data(self) -> None:
        """``RSVP_Data`` reads its octets by the Length, whatever the C-Type, the size or the Src_Instance."""
        from scapy.layers.inet import IP

        for raw in (LABEL, obj(16, 1), obj(16, 1, LABEL[4:] + bytes(4)), obj(16, 2, LABEL[4:]), HELLO, HELLO_ACK,
                    obj(22, 1, bytes(8)), obj(22, 1, HELLO[4:8]), obj(22, 3, HELLO[4:])):
            message = rsvp(2, HOP, raw, TIME_VALUES)
            with self.subTest(object=raw.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(self.layers(message), ['RSVP', 'RSVP_Object', 'RSVP_HOP', 'RSVP_Object', 'RSVP_Data',
                                                        'RSVP_Object', 'RSVP_Time'])
                self.assertEqual(IP(ipv4(message))['RSVP_Data'].Data, raw[4:])

    def test_scapy_reads_four_octets_of_each_label_request(self) -> None:
        """``RSVP_LabelReq`` reads C-Type 1's fields whatever the C-Type or the Length, the rest as the next object."""
        from scapy.layers.inet import IP

        for raw in (REQUEST, ATM, FRAME_RELAY, frame_relay(1, 16, 1000), obj(19, 1, REQUEST[4:] + bytes(4)),
                    obj(19, 4, REQUEST[4:] + bytes(4))):
            message = rsvp(1, HOP, raw, TIME_VALUES)
            with self.subTest(object=raw.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                packet = IP(ipv4(message))
                self.assertEqual(self.layers(message)[3:5], ['RSVP_Object', 'RSVP_LabelReq'])
                self.assertEqual((packet['RSVP_LabelReq'].reserve, packet['RSVP_LabelReq'].L3PID), (0, 0x0800))
                self.assertEqual(bytes(packet['RSVP_LabelReq'].payload), raw[8:] + TIME_VALUES)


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
