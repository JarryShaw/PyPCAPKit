# -*- coding: utf-8 -*-
"""The application family bases read their member from the octets alike. C.f. #3945.

DHCP, NTP, MQTT and HTTP dispatch through
:class:`~pcapkit.protocols.family.VersionedBase`, so octets that name no member
are refused in one text, and ``length`` bounds the octets the member is read
from, as it bounds the parse: DHCP read a stream with a ``length`` of 0 as an
empty BOOTP message. TALI keeps its own base. Empty octets, which DHCP and TALI met with
:class:`~pcapkit.utilities.exceptions.StreamEOFError` (#3948), are a
:class:`~pcapkit.utilities.exceptions.ProtocolError` through each.

Every case builds its own octets in memory and reads no capture.

"""

import importlib
import io
import unittest
import warnings

#: Each base, as ``module:Class``.
BASES = {
    'DHCP': 'pcapkit.protocols.application.dhcp.protocol:DHCP',
    'NTP': 'pcapkit.protocols.application.ntp.protocol:NTP',
    'MQTT': 'pcapkit.protocols.application.mqtt.protocol:MQTT',
    'HTTP': 'pcapkit.protocols.application.http.protocol:HTTP',
    'TALI': 'pcapkit.protocols.application.tali.protocol:TALI',
}

#: The bases on the shared base.
SHARED = ('DHCP', 'NTP', 'MQTT', 'HTTP')

#: The body of an MQTT 3.1.1 CONNECT packet, Protocol Level 4.
CONNECT_BODY = bytes.fromhex('00044d515454') + b'\x04' + bytes.fromhex('02003c') + b'\x00\x00'

#: A message each base on the shared base parses, and the member it gives: a
#: BOOTREQUEST with no DHCP Message Type option, an NTP client request, an MQTT
#: CONNECT and an HTTP/1.1 request.
MESSAGES = {
    'DHCP': (bytes((1, 1, 6, 0)) + bytes(232) + bytes((99, 130, 83, 99)) + b'\xff', 'BOOTP'),
    'NTP': (b'\x23' + bytes(47), 'NTPMessage'),
    'MQTT': (bytes((0x10, len(CONNECT_BODY))) + CONNECT_BODY, 'MQTTv311'),
    'HTTP': (b'GET / HTTP/1.1\r\nHost: example.invalid\r\n\r\n', 'HTTPv1'),
}


def resolve(path: 'str') -> 'type':
    """Import ``module:Class`` from the current :mod:`pcapkit` import."""
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


class FamilyBaseOctetsTests(unittest.TestCase):
    """Each base reads its member from the octets as the shared base does."""

    def test_each_base_is_on_the_shared_base(self) -> None:
        from pcapkit.protocols.family import VersionedBase

        for name, path in BASES.items():
            with self.subTest(base=name):
                klass = resolve(path)
                self.assertEqual(issubclass(klass, VersionedBase), name in SHARED)
                if name in SHARED:
                    self.assertIs(klass._family_base(), klass)  # pylint: disable=protected-access

    def test_empty_octets_name_no_member(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, path in BASES.items():
            klass = resolve(path)
            ended = io.BytesIO(b'\xff\xff')
            ended.seek(2)
            for label, source in (('bytes', b''), ('stream', io.BytesIO(b'')), ('stream at its end', ended)):
                with self.subTest(base=name, source=label):
                    with self.assertRaisesRegex(ProtocolError, f'^{name}: an empty packet names no member$'):
                        klass(source)

    def test_a_context_naming_the_member_leaves_empty_octets_to_it(self) -> None:
        """As ``version`` does on the shared base: TALI's member refuses them, as it does parsed directly."""
        from pcapkit.protocols.application.tali.protocol import TALI, TALIContext
        from pcapkit.protocols.application.taliv1.protocol import TALIv1

        with self.assertRaises(Exception) as direct:
            TALIv1(b'')
        with self.assertRaises(type(direct.exception)):
            TALI(b'', context=TALIContext('1.0'))

    def test_length_bounds_the_octets_the_member_is_read_from(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for name, (octets, member) in MESSAGES.items():
            klass = resolve(BASES[name])
            with self.subTest(base=name):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertEqual(type(klass(io.BytesIO(octets))).__name__, member)
                with self.assertRaisesRegex(ProtocolError, f'^{name}: an empty packet names no member$'):
                    klass(io.BytesIO(octets), 0)

    def test_mqtt_reads_its_version_from_the_head_alone(self) -> None:
        """At most the octets a CONNECT's Protocol Level needs, within ``length``, the stream left in place."""
        from pcapkit.protocols.application.mqtt.const import MQTT_HEAD_MAX
        from pcapkit.protocols.application.mqtt.protocol import MQTT

        octets = MESSAGES['MQTT'][0] + bytes(MQTT_HEAD_MAX)
        stream = io.BytesIO(octets)
        self.assertEqual(MQTT._peek(stream, None), octets[:MQTT_HEAD_MAX])  # pylint: disable=protected-access
        self.assertEqual(MQTT._peek(stream, 3), octets[:3])  # pylint: disable=protected-access
        self.assertEqual(stream.tell(), 0)

    def test_ntp_reads_its_mode_from_the_first_octet_alone(self) -> None:
        """The octet its Mode is in, the stream left in place."""
        from pcapkit.protocols.application.ntp.protocol import NTP

        octets = MESSAGES['NTP'][0]
        stream = io.BytesIO(octets)
        self.assertEqual(NTP._peek(stream, None), octets[:1])  # pylint: disable=protected-access
        self.assertEqual(stream.tell(), 0)


if __name__ == '__main__':
    unittest.main()
