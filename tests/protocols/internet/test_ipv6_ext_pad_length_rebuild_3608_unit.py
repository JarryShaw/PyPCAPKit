# -*- coding: utf-8 -*-
"""GitHub issue #3608: a HOPOPT or IPv6-Opts Pad1 or PadN takes ``length`` as MH's does.

``_make_opt_pad`` of both takes ``length`` as the data model's ``length`` counts it,
the whole option: the ``N`` of a PadN of ``N`` octets, whose ``Opt Data Len`` is
``N - 2``, and ``1`` for a Pad1, which has no ``Opt Data Len``
(:rfc:`8200#section-4.2`). A rebuild from a parsed option's data model, or from its
``to_dict()``, gives the octets parsed, and a ``length`` that forms no pad option is
refused. A rebuild of the header warns of the PadN's contents, which are not zeros,
and keeps them, and a fresh construction from the parsed options refuses them
(#3945). Every octet string is built here.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: A header of a Pad1, a five-octet PadN with contents, a Router Alert and a
#: four-octet PadN, which align it to 16 octets.
HEADER = '3b01' + '00' + '0103aabbcc' + '05020000' + '01020000'

#: The padding options of :data:`HEADER`, in order.
PADS = ['00', '0103aabbcc', '01020000']


def protocols() -> 'list[tuple[Any, str]]':
    """Each protocol with a padding-option builder, paired with its alias."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

    return [(HOPOPT, 'HOPOPT'), (IPv6_Opts, 'IPv6-Opts')]


class PadLengthTests(unittest.TestCase):
    """``length`` counts the whole option, as the data model's does (#3608)."""

    def test_a_padn_of_n_octets_declares_n_less_two(self) -> None:
        from pcapkit.const.ipv6.option import Option

        for cls, alias in protocols():
            proto = object.__new__(cls)
            for total in (2, 3, 6, 257):
                with self.subTest(protocol=alias, length=total):
                    octets = bytes(proto._make_opt_pad(Option.PadN, length=total))
                    self.assertEqual(octets, bytes([1, total - 2]) + bytes(total - 2))

    def test_a_pad1_is_one_octet(self) -> None:
        from pcapkit.const.ipv6.option import Option

        for cls, alias in protocols():
            proto = object.__new__(cls)
            for kwargs in ({}, {'length': 1}):
                with self.subTest(protocol=alias, kwargs=kwargs):
                    with warnings.catch_warnings():
                        warnings.simplefilter('error')
                        self.assertEqual(bytes(proto._make_opt_pad(Option.Pad1, **kwargs)), b'\x00')

    def test_a_padn_is_sized_from_its_pad_by_default(self) -> None:
        from pcapkit.const.ipv6.option import Option

        for cls, alias in protocols():
            proto = object.__new__(cls)
            with self.subTest(protocol=alias):
                self.assertEqual(bytes(proto._make_opt_pad(Option.PadN)).hex(), '0100')
                self.assertEqual(bytes(proto._make_opt_pad(Option.PadN, pad=b'\xaa\xbb')).hex(), '0102aabb')
                self.assertEqual(bytes(proto._make_opt_pad(Option.PadN, length=5, pad=b'\xaa')).hex(), '0103aa0000')

    def test_a_pad1_of_a_padn_length_is_made_a_padn(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.utilities.warnings import ProtocolWarning

        for cls, alias in protocols():
            proto = object.__new__(cls)
            with self.subTest(protocol=alias):
                with warnings.catch_warnings(record=True) as record:
                    warnings.simplefilter('always')
                    octets = bytes(proto._make_opt_pad(Option.Pad1, length=3))
                self.assertEqual(octets.hex(), '010100')
                self.assertEqual([(item.category, str(item.message)) for item in record], [(
                    ProtocolWarning,
                    f'{alias}: [OptNo {Option.Pad1}] invalid length: must be 1 for a Pad1 option, '
                    'not 3; making a PadN',
                )])

    def test_a_length_no_pad_option_has_is_refused_unwarned(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.utilities.exceptions import ProtocolError

        cases = [(Option.Pad1, 0)] + [(Option.PadN, length) for length in (0, 1, 258, True, 2.0)]
        for cls, alias in protocols():
            proto = object.__new__(cls)
            for code, length in cases:
                with self.subTest(protocol=alias, option=code.name, length=length):
                    with warnings.catch_warnings(record=True) as record:
                        warnings.simplefilter('always')
                        with self.assertRaises(ProtocolError) as caught:
                            proto._make_opt_pad(code, length=length)
                    self.assertEqual(str(caught.exception), f'{alias}: invalid Opt Data Len: {length!r}')
                    self.assertEqual([str(item.message) for item in record], [])


class PadRebuildTests(unittest.TestCase):
    """A parsed Pad1 and PadN rebuild as parsed, from the model and from ``to_dict()`` (#3608)."""

    def test_each_form_rebuilds_the_octets_parsed(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning

        raw = bytes.fromhex(HEADER)
        for cls, alias in protocols():
            proto = object.__new__(cls)
            info = cls(raw, len(raw)).info
            pads = [(code, option) for code, option in info.options.items(multi=True)
                    if code in (Option.Pad1, Option.PadN)]
            self.assertEqual([option.length for _, option in pads], [1, 5, 4])
            for name, rebuild in (('model', lambda code, option: proto._make_opt_pad(code, option)),
                                  ('to_dict()', lambda code, option: proto._make_opt_pad(code, **option.to_dict()))):
                with self.subTest(protocol=alias, form=name):
                    with warnings.catch_warnings():
                        warnings.simplefilter('error')
                        self.assertEqual([bytes(rebuild(code, option)).hex() for code, option in pads], PADS)
            with self.subTest(protocol=alias, form='header'):
                with self.assertWarnsRegex(ProtocolWarning, r'\[OptNo 1\]: invalid padding'):
                    self.assertEqual(bytes(cls.from_data(info).data).hex(), HEADER)
                with self.assertRaisesRegex(ProtocolError, r'\[OptNo 1\]: invalid padding'):
                    cls.from_fields(next=59, options=info.options)


if __name__ == '__main__':
    unittest.main()
