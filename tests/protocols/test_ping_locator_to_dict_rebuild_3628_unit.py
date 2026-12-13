# -*- coding: utf-8 -*-
"""An HTTP/2 frame and a HIP locator rebuild from their ``to_dict()`` (#3628).

A PING's data model holds its opaque data as ``data``, where the frame builder
took only ``opaque_data``, so a rebuild from the frame's ``to_dict()`` wrote
eight zero octets. No frame builder took the ``flags`` mapping a ``to_dict()``
holds, so an ACK PING, or any frame's flags, rebuilt as zero. A HIP locator's
``to_dict()`` holds its address, or its address and SPI, as ``locator``, which
reached the locator builder as its data model and raised :exc:`AttributeError`.
Each builder now takes the data model's names as well, through
:func:`~pcapkit.utilities.functools.keyword_aliases`.

Every case builds its own packet in memory, so this belongs to the unit tier.

"""
from __future__ import annotations

import importlib.util
import unittest

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Test tier (#1958): hand-picked parse -> rebuild round trips.
__tier__ = 'ALL'

#: Opaque data no default matches, so a rebuild dropping it shows.
OPAQUE = bytes(range(1, 9))

HIP_BASE = {'next': 6, 'packet': 1, 'version': 2, 'checksum': b'\x00\x00', 'controls_anonymous': False,
            'shit': 0, 'rhit': 0, 'payload': b'', 'extension': True}

#: Each frame type that defines a flag, with its stream and fields setting every
#: flag its builder takes.
FLAGGED = {
    'DATA': (1, {'end_stream': True, 'padded': True, 'data': b'ab'}),
    'HEADERS': (1, {'end_stream': True, 'end_headers': True, 'padded': True, 'fragment': b'ab'}),
    'SETTINGS': (0, {'ack': True, 'settings': []}),
    'PUSH_PROMISE': (1, {'end_headers': True, 'padded': True, 'promised_sid': 2}),
    'PING': (0, {'ack': True, 'opaque_data': OPAQUE}),
    'CONTINUATION': (1, {'end_headers': True, 'fragment': b'ab'}),
}

#: One locator of each type: a bare address, and an address with its SPI.
LOCATORS = [{'ip': '2001:db8::1', 'lifetime': 5, 'traffic': 1},
            {'ip': '2001:db8::2', 'preferred': True, 'spi': 7}]


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class FrameTests(unittest.TestCase):
    """An HTTP/2 frame takes its fields, and its flags, under the data model's names."""

    def test_a_ping_rebuilds_from_its_to_dict(self) -> None:
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        for ack in (False, True):
            original = HTTPv2.from_fields(type=Frame.PING, sid=0, frame={'opaque_data': OPAQUE, 'ack': ack}).data
            frame = HTTPv2(original, len(original)).info
            self.assertEqual((frame.data, frame.flags.ACK), (OPAQUE, ack))
            for form, fields in (('model', frame), ('to_dict', frame.to_dict())):
                with self.subTest(ack=ack, form=form):
                    self.assertEqual(HTTPv2.from_fields(type=Frame.PING, sid=0, frame=fields).data.hex(),
                                     original.hex())

    def test_each_frame_rebuilds_its_flags_from_its_to_dict(self) -> None:
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        for name, (sid, fields) in FLAGGED.items():
            with self.subTest(name):
                original = HTTPv2.from_fields(type=Frame[name], sid=sid, frame=fields).data
                frame = HTTPv2(original, len(original)).info.to_dict()
                self.assertTrue(original[4], 'the frame sets no flag')
                self.assertEqual(HTTPv2.from_fields(type=Frame[name], sid=sid, frame=frame).data.hex(),
                                 original.hex())

    def test_a_flag_under_both_names_is_refused(self) -> None:
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, r"got both 'ack' and 'flags.ACK'"):
            HTTPv2.from_fields(type=Frame.PING, sid=0, frame={'ack': True, 'flags': {'ACK': True}})

    def test_opaque_data_under_both_names_is_refused(self) -> None:
        from pcapkit.const.http.frame import Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, r"got both 'opaque_data' and 'data'"):
            HTTPv2.from_fields(type=Frame.PING, sid=0, frame={'opaque_data': OPAQUE, 'data': OPAQUE})


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class LocatorTests(unittest.TestCase):
    """A HIP locator takes its address, and its SPI, under the data model's name."""

    def _locator_set(self, locators: 'object') -> 'bytes':
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        return HIP.from_fields(parameters=[(Parameter.LOCATOR_SET, {'locator_set': locators})], **HIP_BASE).data

    def test_each_locator_rebuilds_from_its_to_dict(self) -> None:
        from pcapkit.const.hip.parameter import Parameter
        from pcapkit.protocols.internet.hip.protocol import HIP

        original = self._locator_set(LOCATORS)
        entries = HIP(original, extension=True).info.parameters[Parameter.LOCATOR_SET].locator_set
        self.assertEqual([type(entry.locator).__name__ for entry in entries], ['IPv6Address', 'LocatorData'])
        for index, entry in enumerate(entries):
            mixed = list(entries)  # type: list[object]
            mixed[index] = entry.to_dict()
            with self.subTest(index=index):
                self.assertEqual(self._locator_set(mixed).hex(), original.hex())
        with self.subTest('all'):
            self.assertEqual(self._locator_set([entry.to_dict() for entry in entries]).hex(), original.hex())

    def test_an_address_under_both_names_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for label, locator in (('address', '2001:db8::1'), ('mapping', {'spi': 7, 'ip': '2001:db8::1'})):
            with self.subTest(label), self.assertRaisesRegex(UnexpectedKeyword, r"got both 'ip' and 'locator"):
                self._locator_set([{'ip': '2001:db8::1', 'locator': locator}])

    def test_a_misspelt_key_of_the_locator_mapping_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword, r"^HIPv2: \[ParamNo 193\] \[Locator 0\] \[locator\] "
                                                       r"unexpected keyword\(s\): 'spii' \(did you mean 'spi'\?\)$"):
            self._locator_set([{'locator': {'spii': 7, 'ip': '2001:db8::2'}}])


if __name__ == '__main__':
    unittest.main()
