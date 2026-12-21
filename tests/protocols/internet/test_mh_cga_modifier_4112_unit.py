# -*- coding: utf-8 -*-
"""MH reads, holds and builds a CGA Parameters' Modifier as a 128-bit unsigned integer.

GitHub issue #4112. ``CGAParameter.modifier`` was read through
:class:`~pcapkit.const.mh.cga_type.CGAType`, the CGA Message Type tags of
:rfc:`3972#section-8`, which are never sent on the wire. The Modifier is a
128-bit unsigned integer that can be any value [:rfc:`3972#section-3`], so it
reads as an :class:`int`, as the Subnet Prefix reads as a 64-bit one, and no
parse mints a ``CGAType`` member any more.

``_make_opt_cga_param`` checks a data model's Modifier as ``_make_uint`` checks
any unsigned field: a ``CGAType`` member is an :class:`int` and builds as its
value, while a :obj:`bool`, a negative value and one past 128 bits are refused
with :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather than masked.

Every case builds its own octets in memory and reads no capture. :class:`MH`
is imported inside each test.
"""

import io
import unittest

from tests._support import spki_key

#: A Modifier with its high bit set, which a signed read would make negative.
HIGH = 0x80112233445566778899aabbccddeeff
#: Every Modifier read here: the extremes, the high-bit one, and the SEND tag of
#: RFC 3971, which ``CGAType`` names and a Modifier may still happen to equal.
MODIFIERS = (0, 1, HIGH, (1 << 128) - 1, 0x086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08)
#: A Subnet Prefix of 2001:db8::/64 and a Collision Count of 0 [RFC 3972 section 3].
PREFIX_AND_COUNT = bytes.fromhex('20010db800000000') + b'\x00'
#: A DER SubjectPublicKeyInfo, as RFC 3972 section 3 has the key (#4156).
KEY = spki_key()


def _parameter(modifier: 'int') -> 'bytes':
    """The octets of one CGA parameter carrying ``modifier``."""
    return modifier.to_bytes(16, 'big') + PREFIX_AND_COUNT + KEY


def _message(parameter: 'object') -> 'object':
    """A Binding Refresh Request carrying ``parameter`` in a CGA Parameters option."""
    from pcapkit.const.mh.option import Option
    from pcapkit.const.mh.packet import Packet
    from pcapkit.protocols.internet.mh.protocol import MH

    return MH.from_fields(type=Packet.Binding_Refresh_Request, next=59, checksum=b'\x00\x00',
                          data={'options': [(Option.CGA_Parameters, {'parameters': [parameter]})]})


def _modifier(info: 'object') -> 'int':
    """The Modifier of the first CGA parameter ``info`` holds."""
    from pcapkit.const.mh.option import Option

    return info.options[Option.CGA_Parameters].parameters[0].modifier  # type: ignore[attr-defined]


class CGAModifierReadTests(unittest.TestCase):
    """A parsed Modifier is the plain integer its 16 octets hold."""

    def test_schema_reads_an_unsigned_integer(self) -> None:
        from pcapkit.corekit.cga.schema import CGAParameter

        for value in MODIFIERS:
            with self.subTest(modifier=hex(value)):
                data = _parameter(value)
                modifier = CGAParameter.unpack(data, len(data), {'length': len(data)}).modifier
                self.assertIs(type(modifier), int)
                self.assertEqual(modifier, value)

    def test_parse_holds_an_int_rebuilds_and_mints_nothing(self) -> None:
        from pcapkit.const.mh.cga_type import CGAType
        from pcapkit.protocols.internet.mh.protocol import MH

        for value in MODIFIERS:
            with self.subTest(modifier=hex(value)):
                # Counted before the build, since building from octets reads them as well.
                members = len(CGAType._member_map_)
                raw = bytes(_message(_parameter(value)).data)  # type: ignore[attr-defined]
                mh = MH(io.BytesIO(raw), len(raw))
                self.assertEqual(len(CGAType._member_map_), members)
                self.assertIs(type(_modifier(mh.info)), int)
                self.assertEqual(_modifier(mh.info), value)
                self.assertNotIn('CGAType', repr(mh.info.to_dict()))
                self.assertEqual(MH.from_data(mh.info).data, raw)


class CGAModifierBuildTests(unittest.TestCase):
    """A data model's Modifier builds as an :class:`int` that fits in 128 unsigned bits, or is refused."""

    def outcome(self, modifier: 'object') -> 'object':
        """What building ``modifier`` gives: its type, value and reparsed value, or the refusal."""
        from pcapkit.corekit.cga.data import CGAParameter
        from pcapkit.protocols.internet.mh.protocol import MH

        parameter = CGAParameter(modifier=modifier, prefix=0x20010db800000000, collision_count=0,  # type: ignore[arg-type]
                                 public_key=KEY, extensions=[])  # type: ignore[arg-type]
        try:
            built = _message(parameter)
        except Exception as error:  # pylint: disable=broad-except
            # Any exception is an outcome, so a wrong one fails the comparison rather than the test.
            return f'{type(error).__name__}: {error}'
        raw = bytes(built.data)  # type: ignore[attr-defined]
        held = _modifier(built.info)  # type: ignore[attr-defined]
        return type(held).__name__, held, _modifier(MH(io.BytesIO(raw), len(raw)).info)

    def test_member_builds_as_its_value_and_invalid_values_are_refused(self) -> None:
        from pcapkit.const.mh.cga_type import CGAType

        tag = CGAType.Tag_086F_CA5E_10B2_00C9_9C8C_E001_6427_7C08
        top = (1 << 128) - 1
        cases = {'zero': 0, 'all ones': top, 'high bit': HIGH, 'member': tag, 'True': True, 'False': False,
                 'negative': -1, 'past 128 bits': 1 << 128, 'str': '1', 'float': 1.0, 'None': None}
        expected = {
            'zero': ('int', 0, 0),
            'all ones': ('int', top, top),
            'high bit': ('int', HIGH, HIGH),
            'member': ('int', int(tag), int(tag)),
            'True': 'ProtocolError: MH: invalid modifier: True',
            'False': 'ProtocolError: MH: invalid modifier: False',
            'negative': 'ProtocolError: MH: invalid modifier: -1',
            'past 128 bits': f'ProtocolError: MH: invalid modifier: {1 << 128}',
            'str': "ProtocolError: MH: invalid modifier: '1'",
            'float': 'ProtocolError: MH: invalid modifier: 1.0',
            'None': 'ProtocolError: MH: invalid modifier: None',
        }
        self.assertEqual({name: self.outcome(value) for name, value in cases.items()}, expected)


if __name__ == '__main__':
    unittest.main()
