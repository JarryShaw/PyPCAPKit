# -*- coding: utf-8 -*-
"""GitHub issue #3608: an MH Pad1 or PadN rebuilds from its data model and its ``to_dict()``.

``MH._make_opt_pad`` took ``length`` as the ``Option Length``, the octets after the
option's type and length, where the data model's ``length`` counts the whole option,
so a rebuild from the model's fields, or from its ``to_dict()``, wrote each padding
option two octets longer than it was parsed. Its ``length`` counts the whole option,
as the model's does: the ``N`` of a PadN of ``N`` octets, whose ``Option Length`` is
``N - 2`` (:rfc:`6275#section-6.2.3`), and ``1`` for a Pad1, which has no ``Option
Length`` (:rfc:`6275#section-6.2.2`). Every octet string is built here.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: A Binding Refresh Request whose options are a Pad1 and a PadN of seven octets with
#: contents, which align its six fixed octets and two reserved ones to 16.
BRR = '3b01000000000000' + '00' + '0105aabbccddee'


class PadLengthTests(unittest.TestCase):
    """``length`` counts the whole option, as the data model's does (#3608)."""

    def proto(self) -> 'Any':
        """An uninitialised :class:`MH`, to call its builder on."""
        from pcapkit.protocols.internet.mh.protocol import MH

        return object.__new__(MH)

    def test_a_padn_of_n_octets_declares_n_less_two(self) -> None:
        from pcapkit.const.mh.option import Option

        proto = self.proto()
        for total in (2, 3, 6, 257):
            with self.subTest(length=total):
                octets = bytes(proto._make_opt_pad(Option.PadN, length=total))
                self.assertEqual(octets, bytes([1, total - 2]) + bytes(total - 2))

    def test_a_pad1_is_one_octet(self) -> None:
        from pcapkit.const.mh.option import Option

        proto = self.proto()
        for kwargs in ({}, {'length': 1}):
            with self.subTest(kwargs=kwargs):
                with warnings.catch_warnings():
                    warnings.simplefilter('error')
                    self.assertEqual(bytes(proto._make_opt_pad(Option.Pad1, **kwargs)), b'\x00')

    def test_a_padn_is_sized_from_its_data_by_default(self) -> None:
        from pcapkit.const.mh.option import Option

        proto = self.proto()
        self.assertEqual(bytes(proto._make_opt_pad(Option.PadN)).hex(), '0100')
        self.assertEqual(bytes(proto._make_opt_pad(Option.PadN, data=b'\xaa\xbb')).hex(), '0102aabb')
        self.assertEqual(bytes(proto._make_opt_pad(Option.PadN, length=5, data=b'\xaa')).hex(), '0103aa0000')

    def assertPadNRefused(self, length: 'object') -> None:
        """A PadN of ``length`` raises, naming the ``Option Length``."""
        from pcapkit.const.mh.option import Option
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as caught:
            self.proto()._make_opt_pad(Option.PadN, length=length)
        self.assertEqual(str(caught.exception), f'MH: invalid Option Length: {length!r}')

    def test_a_pad1_of_length_zero_is_refused(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.utilities.exceptions import ProtocolError

        # No PadN is made, so none is warned of.
        proto = self.proto()
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter('always')
            with self.assertRaises(ProtocolError) as caught:
                proto._make_opt_pad(Option.Pad1, length=0)
        self.assertEqual(str(caught.exception), 'MH: invalid Option Length: 0')
        self.assertEqual([(item.category, str(item.message)) for item in record], [])

    def test_a_pad1_of_a_padn_length_is_made_a_padn(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.utilities.warnings import ProtocolWarning

        proto = self.proto()
        with warnings.catch_warnings(record=True) as record:
            warnings.simplefilter('always')
            octets = bytes(proto._make_opt_pad(Option.Pad1, length=3))
        self.assertEqual(octets.hex(), '010100')
        self.assertEqual([(item.category, str(item.message)) for item in record], [(
            ProtocolWarning,
            f'MH: [OptNo {Option.Pad1}] invalid length: must be 1 for a Pad1 option, not 3; making a PadN',
        )])

    def test_a_padn_of_length_zero_is_refused(self) -> None:
        self.assertPadNRefused(0)

    def test_a_padn_of_length_one_is_refused(self) -> None:
        self.assertPadNRefused(1)

    def test_a_padn_past_257_octets_is_refused(self) -> None:
        self.assertPadNRefused(258)

    def test_a_length_not_an_integer_is_refused(self) -> None:
        for length in (True, 2.0):
            with self.subTest(length=length):
                self.assertPadNRefused(length)


class PadRebuildTests(unittest.TestCase):
    """A parsed Pad1 and PadN rebuild as parsed, from the model's fields and from ``to_dict()`` (#3608)."""

    def rebuild(self, options: 'list[tuple[object, object]]') -> 'bytes':
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH

        return bytes(MH.from_fields(next=59, type=Packet.Binding_Refresh_Request, checksum=b'\x00\x00',
                                    payload=b'', data={'options': options}))

    def test_each_form_rebuilds_the_octets_parsed(self) -> None:
        from pcapkit.protocols.internet.mh.protocol import MH

        raw = bytes.fromhex(BRR)
        info = MH(raw, len(raw), extension=True).info
        options = list(info.options.items(multi=True))
        self.assertEqual([option.length for _, option in options], [1, 7])
        forms = {
            'model': options,
            'to_dict()': [(code, option.to_dict()) for code, option in options],
        }
        for name, form in forms.items():
            with self.subTest(form=name):
                self.assertEqual(self.rebuild(form).hex(), BRR)


if __name__ == '__main__':
    unittest.main()
