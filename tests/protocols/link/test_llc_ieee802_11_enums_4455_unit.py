# -*- coding: utf-8 -*-
"""GitHub issue #4455: LLC ``Control.format`` and 802.11 ``HTControl.variant`` are enum members.

:class:`~pcapkit.protocols.link.llc.protocol.ControlFormat` and
:class:`~pcapkit.protocols.link.ieee802_11.protocol.HTControlVariant` are closed sets on
:class:`~pcapkit.corekit.enum.EnumLookup`, each member valued by its own name, so a member
still equals the string the field held before. A parse holds the member; ``LLC.make()``
takes the member and converts a :class:`str` silently, as #4368's Q10 ruling has it, and
refuses any other value with the :exc:`~pcapkit.utilities.exceptions.ProtocolError` it
raised before.

Each test imports :mod:`pcapkit` itself.

"""

import unittest
import warnings

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: A UI command to the SNAP LSAP carrying an option-less IPv4 header (RFC 1042).
UI_SNAP = bytes.fromhex('aa' 'aa' '03' '000000' '0800' '4500001400000000403b0000c0000201c6336401')

#: An I PDU and an RR S PDU to the null LSAP, each with a two-octet control field.
I_PDU = bytes.fromhex('00' '00' '0a' '0b')
S_PDU = bytes.fromhex('00' '00' '01' '07')


class ControlFormatTests(unittest.TestCase):
    """LLC ``Control.format`` is a :class:`ControlFormat` member."""

    def test_closed_set_on_the_lookup_base(self) -> None:
        """A closed set: :class:`EnumLookup` and :class:`StrEnum`, no ``register``."""
        from enum import StrEnum

        from pcapkit.corekit.enum import EnumLookup
        from pcapkit.protocols.link.llc.protocol import ControlFormat

        self.assertEqual(ControlFormat.__bases__, (EnumLookup, StrEnum))
        self.assertFalse(hasattr(ControlFormat, 'register'))
        self.assertEqual([(m.name, m.value) for m in ControlFormat], [('I', 'I'), ('S', 'S'), ('U', 'U')])
        self.assertIs(ControlFormat.get('S'), ControlFormat.S)

    def test_member_equals_its_letter(self) -> None:
        """A member is its letter as a :class:`str`, so a comparison with the letter holds."""
        from pcapkit.protocols.link.llc.protocol import ControlFormat

        for letter in 'ISU':
            with self.subTest(letter=letter):
                member = ControlFormat(letter)
                self.assertEqual(member, letter)
                self.assertEqual((str(member), f'{member}', hash(member)), (letter, letter, hash(letter)))

    def test_parse_holds_the_member(self) -> None:
        """Each of the three formats parses to its member, with its ``repr``."""
        from pcapkit.protocols.link.llc.protocol import LLC, ControlFormat

        for octets, member in ((I_PDU, ControlFormat.I), (S_PDU, ControlFormat.S), (UI_SNAP, ControlFormat.U)):
            with self.subTest(member=member):
                got = LLC(octets, len(octets)).info.control.format
                self.assertIs(type(got), ControlFormat)
                self.assertIs(got, member)
                self.assertEqual(repr(got), f"<ControlFormat.{member.name}: '{member.value}'>")

    def test_make_converts_a_str_silently(self) -> None:
        """A letter builds what its member builds, with no warning."""
        from pcapkit.protocols.link.llc.protocol import LLC, ControlFormat

        for letter, fields in (('I', {'send_seq': 5, 'recv_seq': 7}), ('S', {'function': 0x04, 'recv_seq': 3}),
                               ('U', {'function': 0xAC, 'poll_final': True})):
            with self.subTest(letter=letter):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    made = LLC.from_fields(format=letter, **fields)
                self.assertEqual(caught, [])
                self.assertEqual(made.data, LLC.from_fields(format=ControlFormat(letter), **fields).data)
                self.assertIs(made.info.control.format, ControlFormat(letter))

    def test_rebuild_passes_the_member(self) -> None:
        """``_make_data`` hands ``make()`` the member, and a hand-written letter rebuilds too."""
        from pcapkit.protocols.link.llc.protocol import LLC, ControlFormat

        parsed = LLC(S_PDU, len(S_PDU))
        self.assertIs(LLC._make_data(parsed.info)['format'], ControlFormat.S)
        self.assertEqual(LLC.from_data(parsed.info).data, S_PDU)
        data = {'dsap': 0, 'ssap': 0, 'cr': False,
                'control': {'format': 'S', 'function': 0x04, 'send_seq': None, 'recv_seq': 3,
                            'poll_final': True, 'reserved': None}}
        rebuilt = LLC.from_data(data)
        self.assertEqual(rebuilt.data, bytes.fromhex('00000507'))
        self.assertIs(rebuilt.info.control.format, ControlFormat.S)

    def test_make_refusal_is_not_retyped(self) -> None:
        """A value naming no member raises the :exc:`ProtocolError` it raised as a letter check."""
        from pcapkit.protocols.link.llc.protocol import LLC
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ('X', 'i', 'u', '', 'IS', 1, None, b'I', ['I']):
            with self.subTest(value=value):
                with self.assertRaises(ProtocolError) as ctx:
                    LLC.from_fields(format=value)
                self.assertEqual(str(ctx.exception), f'LLC: invalid control field format: {value!r}')
                self.assertIsNone(ctx.exception.__cause__)

    def test_carried_field_message_keeps_the_letter(self) -> None:
        """A field the format does not carry is named with the letter, member or not."""
        from pcapkit.protocols.link.llc.protocol import LLC, ControlFormat
        from pcapkit.utilities.exceptions import ProtocolError

        for value in ('U', ControlFormat.U):
            with self.subTest(value=value):
                with self.assertRaises(ProtocolError) as ctx:
                    LLC.from_fields(format=value, reserved=1)
                self.assertEqual(str(ctx.exception), 'LLC: reserved given, but the U format carries none')


class HTControlVariantTests(unittest.TestCase):
    """802.11 ``HTControl.variant`` is an :class:`HTControlVariant` member."""

    def test_closed_set_on_the_lookup_base(self) -> None:
        """A closed set: :class:`EnumLookup` and :class:`StrEnum`, no ``register``."""
        from enum import StrEnum

        from pcapkit.corekit.enum import EnumLookup
        from pcapkit.protocols.link.ieee802_11.protocol import HTControlVariant

        self.assertEqual(HTControlVariant.__bases__, (EnumLookup, StrEnum))
        self.assertFalse(hasattr(HTControlVariant, 'register'))
        self.assertEqual([(m.name, m.value) for m in HTControlVariant],
                         [('HT', 'HT'), ('VHT', 'VHT'), ('HE', 'HE')])
        self.assertIs(HTControlVariant.get('VHT'), HTControlVariant.VHT)

    def test_parse_holds_the_member(self) -> None:
        """Bits 0 and 1 pick the member (§9.2.4.6), which equals its name and rebuilds."""
        from pcapkit.const.ieee802_11.data_subtype import DataSubtype
        from pcapkit.const.ieee802_11.type import Type
        from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11, HTControlVariant

        for value, member in ((0x8000_0000, HTControlVariant.HT), (0x0000_0001, HTControlVariant.VHT),
                              (0xffff_ffff, HTControlVariant.HE)):
            with self.subTest(member=member):
                octets = IEEE802_11.from_fields(type=Type.Data, subtype=DataSubtype.QoS_Data, order=True,
                                                ht_control=value).data
                parsed = IEEE802_11(octets, len(octets))
                got = parsed.info.ht_control.variant
                self.assertIs(type(got), HTControlVariant)
                self.assertIs(got, member)
                self.assertEqual(got, member.name)
                self.assertEqual(repr(got), f"<HTControlVariant.{member.name}: '{member.value}'>")
                self.assertEqual(IEEE802_11.from_data(parsed.info).data, octets)


if __name__ == '__main__':
    unittest.main()
