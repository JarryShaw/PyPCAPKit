# -*- coding: utf-8 -*-
"""A ``PadN`` whose padding is not zeros warns in HOPOPT, IPv6-Opts and MH.

GitHub issue #3945, ruling (a): padding its RFC calls zero (RFC 8200 section 4.2,
RFC 6275 section 6.2.3, RFC 6089 section 4.2.1.2) warns on a parse and a rebuild,
which keep its octets, and is refused on a fresh construction, through
``check_padding``. Zero padding is silent.

Under ``PCAPKIT_MIMIC``, Wireshark and Scapy read a PadN option's octets silently,
and so does DPKT in HOPOPT and IPv6-Opts, so they are read and built silently; DPKT
reads no Mobility Header, so MH is as unset there. No engine decodes MH's Flow
Identification sub-options, so their PadN is as unset under every one.

Every octet string is built here.

"""
from __future__ import annotations

import io
import unittest
import warnings

from pcapkit.const.ipv6.option import Option
from pcapkit.const.ipv6.option_action import OptionAction
from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
from pcapkit.const.mh.option import Option as MHOption
from pcapkit.const.mh.packet import Packet
from pcapkit.const.reg.transtype import TransType
from pcapkit.protocols.internet.hopopt.data import PadOption as Data_HOPOPT_Pad
from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
from pcapkit.protocols.internet.hopopt.schema import PadOption as Schema_HOPOPT_Pad
from pcapkit.protocols.internet.ipv6_opts.data import PadOption as Data_IPv6_Opts_Pad
from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
from pcapkit.protocols.internet.ipv6_opts.schema import PadOption as Schema_IPv6_Opts_Pad
from pcapkit.protocols.internet.mh.protocol import MH
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning
from tests._support import mimic

#: Test tier (#1958): three protocols' padding, some under a process variable, pure Python.
__tier__ = 'LATEST'

#: An options header, No Next Header, to a PadN's padding of four octets.
OPTIONS = '3b00' '0104'
#: A Binding Refresh Request, to a PadN's padding of six octets.
MOBILITY = '3b01000000000000' '0106'

CASES = (
    (HOPOPT, OPTIONS, '01020304', '00000000'),
    (IPv6_Opts, OPTIONS, '01020304', '00000000'),
    (MH, MOBILITY, 'aabbccddeeff', '000000000000'),
)


def octets(template: str, pad: str) -> bytes:
    """``template``, then the PadN's padding ``pad``."""
    return bytes.fromhex(template + pad)


def padding(caught: list[warnings.WarningMessage]) -> list[str]:
    """The padding warnings among ``caught``."""
    return [str(item.message) for item in caught
            if issubclass(item.category, ProtocolWarning) and 'invalid padding' in str(item.message)]


def parse(cls: type, raw: bytes) -> tuple[object, list[str]]:
    """``raw`` read as ``cls``, and the padding warnings it gave."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        layer = cls(io.BytesIO(raw), len(raw), extension=True)
    return layer, padding(caught)


def construct(cls: type, info: object) -> bytes:
    """A fresh construction from the parsed ``info``."""
    if cls is MH:
        return bytes(MH.from_fields(next=info.next, checksum=info.chksum, type=info.type, data=info))  # type: ignore[attr-defined]
    return bytes(cls.from_fields(next=info.next, options=info.options))  # type: ignore[attr-defined]


def kept(cls: type, info: object) -> bytes:
    """The padding the parsed ``info`` holds for its PadN."""
    option = next(iter(info.options.values()))  # type: ignore[attr-defined]
    return option.data if cls is MH else option.pad


class TestPadNNonZero(unittest.TestCase):
    """Pin the report of a PadN whose padding is not zeros."""

    def test_nonzero_padding_warns_and_is_kept(self) -> None:
        for cls, template, pad, _ in CASES:
            with self.subTest(protocol=cls.__name__):
                layer, caught = parse(cls, octets(template, pad))
                self.assertEqual(len(caught), 1, caught)
                self.assertIn(f'{cls.__name__.replace("_", "-")}: [OptNo 1]: invalid padding', caught[0])
                self.assertEqual(kept(cls, layer.info), bytes.fromhex(pad))

    def test_zero_padding_is_silent(self) -> None:
        for cls, template, _, zeros in CASES:
            with self.subTest(protocol=cls.__name__):
                _, caught = parse(cls, octets(template, zeros))
                self.assertEqual(caught, [])

    def test_rebuild_warns_and_round_trips(self) -> None:
        for cls, template, pad, _ in CASES:
            with self.subTest(protocol=cls.__name__):
                raw = octets(template, pad)
                layer, _ = parse(cls, raw)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    rebuilt = bytes(cls.from_data(layer.info).data)
                self.assertEqual(rebuilt.hex(), raw.hex())
                self.assertEqual(len(padding(caught)), 1)

    def test_construction_refuses_nonzero_padding(self) -> None:
        for cls, template, pad, _ in CASES:
            with self.subTest(protocol=cls.__name__):
                layer, _ = parse(cls, octets(template, pad))
                with self.assertRaisesRegex(ProtocolError, r'\[OptNo 1\]: invalid padding'):
                    construct(cls, layer.info)

    def test_construction_builds_zero_padding(self) -> None:
        for cls, template, _, zeros in CASES:
            with self.subTest(protocol=cls.__name__):
                raw = octets(template, zeros)
                layer, _ = parse(cls, raw)
                self.assertEqual(construct(cls, layer.info).hex(), raw.hex())

    def test_mimic_reads_and_builds_silently(self) -> None:
        for cls, template, pad, _ in CASES:
            for value in ('wireshark', 'dpkt', 'scapy'):
                if cls is MH and value == 'dpkt':
                    continue
                with self.subTest(protocol=cls.__name__, mimic=value), mimic(value):
                    raw = octets(template, pad)
                    layer, caught = parse(cls, raw)
                    self.assertEqual(caught, [])
                    self.assertEqual(construct(cls, layer.info).hex(), raw.hex())

    def test_mimic_dpkt_mh_is_as_unset(self) -> None:
        with mimic('dpkt'):
            layer, caught = parse(MH, octets(MOBILITY, 'aabbccddeeff'))
            self.assertEqual(len(caught), 1)
            with self.assertRaises(ProtocolError):
                construct(MH, layer.info)


class TestListedPadNPad(unittest.TestCase):
    """A listed PadN in a HOPOPT or IPv6-Opts list, which the list drops, is refused a pad not zeros."""

    #: The options-area octets each build gives, the list's own padding.
    BUILT = '3b00010400000000'

    def forms(self, cls: type, pad: bytes) -> dict[str, object]:
        """Each form a caller lists a PadN of padding ``pad`` in, for ``cls``."""
        schema = Schema_HOPOPT_Pad if cls is HOPOPT else Schema_IPv6_Opts_Pad
        model = Data_HOPOPT_Pad if cls is HOPOPT else Data_IPv6_Opts_Pad
        return {
            'pair': (Option.PadN, {'pad': pad}),
            'pair with length': (Option.PadN, {'length': len(pad) + 2, 'pad': pad}),
            'pair with opt': (Option.PadN, {'opt': model(type=Option.PadN, action=OptionAction.get(0), change=False,
                                                         length=len(pad) + 2, pad=pad)}),
            'octets': bytes((Option.PadN, len(pad))) + pad,
            'schema': schema(type=Option.PadN, len=len(pad), pad=pad),
        }

    def build(self, cls: type, item: object) -> bytes:
        """A fresh ``cls`` listing ``item``."""
        return bytes(cls.from_fields(next=TransType.IPv6_NoNxt, options=[item]))  # type: ignore[attr-defined]

    def assert_silent(self, cls: type, item: object) -> None:
        """``item`` builds the list's own padding, with no padding warning."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            self.assertEqual(self.build(cls, item).hex(), self.BUILT)
        self.assertEqual(padding(caught), [])

    def test_nonzero_pad_is_refused(self) -> None:
        for cls in (HOPOPT, IPv6_Opts):
            for form, item in self.forms(cls, b'\xaa\xbb\xcc\xdd').items():
                with self.subTest(protocol=cls.__name__, form=form):
                    with self.assertRaisesRegex(ProtocolError, r'\[OptNo 1\]: invalid padding'):
                        self.build(cls, item)

    def test_zero_pad_is_silent(self) -> None:
        for cls in (HOPOPT, IPv6_Opts):
            for form, item in self.forms(cls, bytes(4)).items():
                with self.subTest(protocol=cls.__name__, form=form):
                    self.assert_silent(cls, item)
            with self.subTest(protocol=cls.__name__, form='pair without pad'):
                self.assert_silent(cls, (Option.PadN, {'length': 6}))

    def test_schema_without_pad_is_silent(self) -> None:
        for cls, schema in ((HOPOPT, Schema_HOPOPT_Pad), (IPv6_Opts, Schema_IPv6_Opts_Pad)):
            with self.subTest(protocol=cls.__name__):
                self.assert_silent(cls, schema(type=Option.PadN, len=4))

    def test_mimic_drops_it_silently(self) -> None:
        for cls in (HOPOPT, IPv6_Opts):
            for value in ('wireshark', 'dpkt', 'scapy'):
                for form, item in self.forms(cls, b'\xaa\xbb\xcc\xdd').items():
                    with self.subTest(protocol=cls.__name__, mimic=value, form=form), mimic(value):
                        self.assert_silent(cls, item)


#: A Binding Refresh Request whose Flow Identification option (FID 7, FID-PRI 2)
#: holds a PadN sub-option of two octets, then the option list's own PadN.
FLOW = ('3b020000000000002d0a000700020000' '0102', '01020000')


def flow(pad: str) -> bytes:
    """:data:`FLOW` with the sub-option's padding ``pad``."""
    return bytes.fromhex(FLOW[0] + pad + FLOW[1])


def build_flow(pad: bytes) -> bytes:
    """A fresh construction of :data:`FLOW` with the sub-option's padding ``pad``."""
    args = {'fid': 7, 'fid_pri': 2, 'status': 0,
            'suboptions': [(FlowIDSuboption.PadN, {'length': 2, 'data': pad})]}
    return bytes(MH.from_fields(next=TransType.IPv6_NoNxt, checksum=b'\x00\x00',
                                type=Packet.Binding_Refresh_Request,
                                data={'options': [(MHOption.Flow_Identification_Mobility_Option, args)]}))


class TestFlowIdentificationPadNNonZero(unittest.TestCase):
    """Pin the report of an MH Flow Identification PadN sub-option whose padding is not zeros."""

    def test_nonzero_padding_warns_and_is_kept(self) -> None:
        layer, caught = parse(MH, flow('aabb'))
        self.assertEqual(len(caught), 1, caught)
        self.assertIn('MH: [FID SubOpt 1]: invalid padding', caught[0])
        option = layer.info.options[MHOption.Flow_Identification_Mobility_Option]  # type: ignore[attr-defined]
        self.assertEqual(option.suboptions[FlowIDSuboption.PadN].data, b'\xaa\xbb')

    def test_zero_padding_is_silent(self) -> None:
        _, caught = parse(MH, flow('0000'))
        self.assertEqual(caught, [])

    def test_rebuild_warns_and_round_trips(self) -> None:
        raw = flow('aabb')
        layer, _ = parse(MH, raw)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            rebuilt = bytes(MH.from_data(layer.info).data)  # type: ignore[attr-defined]
        self.assertEqual(rebuilt.hex(), raw.hex())
        self.assertEqual(len(padding(caught)), 1)

    def test_construction_refuses_nonzero_padding(self) -> None:
        with self.assertRaisesRegex(ProtocolError, r'\[FID SubOpt 1\]: invalid padding'):
            build_flow(b'\xaa\xbb')
        layer, _ = parse(MH, flow('aabb'))
        with self.assertRaisesRegex(ProtocolError, r'\[FID SubOpt 1\]: invalid padding'):
            construct(MH, layer.info)

    def test_construction_builds_zero_padding(self) -> None:
        self.assertEqual(build_flow(b'\x00\x00').hex(), flow('0000').hex())

    def test_schema_without_padding_is_silent(self) -> None:
        from pcapkit.protocols.internet.mh.schema import PadFlowIdentificationSuboption

        proto = object.__new__(MH)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            read = proto._read_fid_suboptions([PadFlowIdentificationSuboption(type=FlowIDSuboption.PadN, length=2)])
        self.assertEqual(read[FlowIDSuboption.PadN].length, 4)
        self.assertEqual(padding(caught), [])

    def test_mimic_is_as_unset(self) -> None:
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value):
                _, caught = parse(MH, flow('aabb'))
                self.assertEqual(len(caught), 1, caught)
                with self.assertRaises(ProtocolError):
                    build_flow(b'\xaa\xbb')


if __name__ == '__main__':
    unittest.main()
