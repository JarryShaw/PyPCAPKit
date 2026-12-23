# -*- coding: utf-8 -*-
"""MH ``Pad1`` and ``PadN`` options and Flow Identification sub-options refuse built padding not zeros.

GitHub issue #4201: RFC 6089 section 4.2.1.2 has the sender set a ``PadN``
sub-option's Data to zeros, and #3945 refuses other padding on a fresh
construction, warns of it on a parse and a rebuild, and keeps it there. A
``PadN`` option or sub-option given its padding as a ``bytearray`` was built
unchecked, and as a ``memoryview`` was built as zeros. A ``Pad`` sub-option, a
lone type octet (section 4.2.1.1), dropped the ``data`` given it while its
constructed data model still held it, and a ``Pad1`` mobility option (RFC 6275
section 6.2.2) dropped it silently; both now refuse it under every engine, since
no engine reads data from a lone type octet. A ``dict`` given as the sub-option
collection raised a ``TypeError`` from its ``items``, and now one naming it. The
ANI, QoS and LCMP lists define no padding sub-option, so they have no such site.

"""
from __future__ import annotations

import io
import unittest
import warnings

from pcapkit.const.mh.ani_suboption import ANISuboption
from pcapkit.const.mh.flow_id_suboption import FlowIDSuboption
from pcapkit.const.mh.lma_mag_suboption import LMAControlledMAGSuboption
from pcapkit.const.mh.option import Option
from pcapkit.const.mh.packet import Packet
from pcapkit.const.mh.qos_attribute import QoSAttribute
from pcapkit.const.reg.transtype import TransType
from pcapkit.corekit.multidict import OrderedMultiDict
from pcapkit.protocols.internet.mh.data import PadFlowIdentificationSuboption as Data_Pad
from pcapkit.protocols.internet.mh.data import PadOption as Data_PadOption
from pcapkit.protocols.internet.mh.protocol import MH
from pcapkit.protocols.internet.mh.schema import PadFlowIdentificationSuboption as Schema_Pad
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning
from tests._support import mimic

#: Test tier (#1958): one protocol's sub-option padding, some under a process variable, pure Python.
__tier__ = 'LATEST'

FID = Option.Flow_Identification_Mobility_Option
#: A Binding Refresh Request, its Flow Identification option (FID 7, FID-PRI 2)
#: to its sub-options, and the option list's own padding after a 7-octet ``PadN``.
HEAD, TAIL = '3b020000000000002d0d000700020000', '00'
#: The same with a lone ``Pad`` sub-option, then the list's 7-octet ``PadN``.
PAD_HEAD, PAD_TAIL = '3b020000000000002d0700070002000000', '01050000000000'
#: A Binding Refresh Request listing a ``Pad1`` option, then the list's 7-octet ``PadN``.
PAD1 = '3b01000000000000' '00' '01050000000000'
#: The bytes-like types padding is given as.
KINDS = (bytes, bytearray, memoryview)
#: Every engine :envvar:`PCAPKIT_MIMIC` names.
ENGINES = ('wireshark', 'dpkt', 'scapy')


def padding(caught: list[warnings.WarningMessage]) -> list[str]:
    """The padding warnings among ``caught``."""
    return [str(item.message) for item in caught
            if issubclass(item.category, ProtocolWarning) and 'invalid padding' in str(item.message)]


def build(suboptions: object) -> MH:
    """A fresh MH whose Flow Identification option lists ``suboptions``."""
    args = {'fid': 7, 'fid_pri': 2, 'status': 0, 'suboptions': suboptions}
    return MH.from_fields(next=TransType.IPv6_NoNxt, checksum=b'\x00\x00', type=Packet.Binding_Refresh_Request,
                          data={'options': [(FID, args)]})


def parse(raw: bytes) -> tuple[MH, list[str]]:
    """``raw`` read as MH, and the padding warnings it gave."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        layer = MH(io.BytesIO(raw), len(raw), extension=True)
    return layer, padding(caught)


def rebuild(data: object) -> tuple[bytes, list[str]]:
    """``data`` rebuilt, and the padding warnings it gave."""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        raw = bytes(MH.from_data(data).data)  # type: ignore[arg-type]
    return raw, padding(caught)


def suboptions(layer: MH) -> object:
    """The sub-options of ``layer``'s Flow Identification option."""
    return layer.info.options[FID].suboptions  # type: ignore[attr-defined]


class TestPadNConstruction(unittest.TestCase):
    """A fresh ``PadN`` sub-option is refused padding that is not zeros, in every form."""

    def forms(self, data: object) -> dict[str, object]:
        """Each form a caller gives a 7-octet ``PadN`` of padding ``data`` in."""
        return {
            'pair': [(FlowIDSuboption.PadN, {'length': 5, 'data': data})],
            'plain dict': OrderedMultiDict([(FlowIDSuboption.PadN, {'length': 5, 'data': data})]),
            'schema': [Schema_Pad(type=FlowIDSuboption.PadN, length=5, data=data)],  # type: ignore[arg-type]
        }

    def test_nonzero_padding_is_refused(self) -> None:
        for kind in KINDS:
            for form, items in self.forms(kind(b'\x01\x02\x03')).items():
                with self.subTest(kind=kind.__name__, form=form):
                    with self.assertRaisesRegex(ProtocolError, r"\[FID SubOpt 1\]: invalid padding: b'\\x01"):
                        build(items)

    def test_zero_padding_builds(self) -> None:
        for kind in KINDS:
            for form, items in self.forms(kind(bytes(3))).items():
                with self.subTest(kind=kind.__name__, form=form):
                    layer = build(items)
                    self.assertEqual(bytes(layer).hex(), HEAD + '0105' '0000000000' + TAIL)
                    self.assertIs(type(suboptions(layer)[FlowIDSuboption.PadN].data), bytes)

    def test_mimic_is_as_unset(self) -> None:
        for value in ('wireshark', 'dpkt', 'scapy'):
            with self.subTest(mimic=value), mimic(value), self.assertRaises(ProtocolError):
                build([(FlowIDSuboption.PadN, {'length': 5, 'data': bytearray(b'\x01\x02\x03')})])


class TestPadNParseAndRebuild(unittest.TestCase):
    """A parsed ``PadN`` sub-option warns of padding that is not zeros, and rebuilds it."""

    RAW = bytes.fromhex(HEAD + '0105' '0102030000' + TAIL)

    def test_parse_warns_and_keeps(self) -> None:
        layer, caught = parse(self.RAW)
        self.assertEqual(caught, ["MH: [FID SubOpt 1]: invalid padding: b'\\x01\\x02\\x03\\x00\\x00', not zeros"])
        self.assertEqual(suboptions(layer)[FlowIDSuboption.PadN].data, b'\x01\x02\x03\x00\x00')

    def test_rebuild_round_trips_with_a_warning(self) -> None:
        layer, _ = parse(self.RAW)
        for form, data in (('info', layer.info), ('to_dict', layer.info.to_dict())):
            with self.subTest(form=form):
                raw, caught = rebuild(data)
                self.assertEqual(raw.hex(), self.RAW.hex())
                self.assertEqual(len(caught), 1, caught)

    def test_fresh_construction_from_parsed_fields_is_refused(self) -> None:
        layer, _ = parse(self.RAW)
        fields = suboptions(layer)[FlowIDSuboption.PadN].to_dict()
        with self.assertRaisesRegex(ProtocolError, r'\[FID SubOpt 1\]: invalid padding'):
            build(OrderedMultiDict([(FlowIDSuboption.PadN, fields)]))

    def test_bytes_like_schema_is_read_as_octets(self) -> None:
        proto = object.__new__(MH)
        for kind in (bytearray, memoryview):
            with self.subTest(kind=kind.__name__), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                data = kind(b'\x01\x02\x03')
                schema = Schema_Pad(type=FlowIDSuboption.PadN, length=3, data=data)  # type: ignore[arg-type]
                read = proto._read_fid_suboptions([schema])  # pylint: disable=protected-access
                self.assertEqual(len(padding(caught)), 1)
                self.assertEqual(read[FlowIDSuboption.PadN].data, b'\x01\x02\x03')
                self.assertIs(type(read[FlowIDSuboption.PadN].data), bytes)


class TestPadData(unittest.TestCase):
    """A ``Pad`` sub-option carries no octets, so ``data`` given it is reported and dropped."""

    BUILT = PAD_HEAD + PAD_TAIL

    def test_nonzero_data_is_refused(self) -> None:
        for kind in KINDS:
            model = Data_Pad(type=FlowIDSuboption.Pad, length=1, data=kind(b'\x01\x02'))
            for form, items in (
                ('pair', [(FlowIDSuboption.Pad, {'data': kind(b'\x01\x02')})]),
                ('plain dict', OrderedMultiDict([(FlowIDSuboption.Pad, {'data': kind(b'\x01\x02')})])),
                ('model', OrderedMultiDict([(FlowIDSuboption.Pad, model)])),
            ):
                with self.subTest(kind=kind.__name__, form=form):
                    with self.assertRaisesRegex(ProtocolError, r"\[FID SubOpt 0\]: invalid padding: b'\\x01\\x02'"):
                        build(items)

    def test_zero_data_builds_none(self) -> None:
        for data in (b'', b'\x00\x00', None):
            with self.subTest(data=data):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    layer = build([(FlowIDSuboption.Pad, {'data': data})])
                self.assertEqual(padding(caught), [])
                self.assertEqual(bytes(layer).hex(), self.BUILT)
                self.assertEqual(suboptions(layer)[FlowIDSuboption.Pad].data, b'')

    def test_parsed_pad_rebuilds_silently(self) -> None:
        layer, caught = parse(bytes.fromhex(self.BUILT))
        self.assertEqual(caught, [])
        raw, caught = rebuild(layer.info)
        self.assertEqual((raw.hex(), caught), (self.BUILT, []))

    def test_rebuild_of_written_data_warns_and_drops_it(self) -> None:
        layer, _ = parse(bytes.fromhex(self.BUILT))
        option = layer.info.options[FID]  # type: ignore[attr-defined]
        pad = Data_Pad(type=FlowIDSuboption.Pad, length=1, data=b'\xaa')
        written = type(option).from_dict({**option.to_dict(),
                                          'suboptions': OrderedMultiDict([(FlowIDSuboption.Pad, pad)])})
        items = layer.info.options.items(multi=True)  # type: ignore[attr-defined]
        options = OrderedMultiDict([(code, written if code == FID else item) for code, item in items])
        raw, caught = rebuild({**layer.info.to_dict(), 'options': options})
        self.assertEqual(raw.hex(), self.BUILT)
        self.assertEqual(caught, ["MH: [FID SubOpt 0]: invalid padding: b'\\xaa', not zeros"])

    def test_every_engine_refuses_and_rebuilds(self) -> None:
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, r'\[FID SubOpt 0\]: invalid padding'):
                    build([(FlowIDSuboption.Pad, {'data': b'\x01'})])
                self.assertEqual(bytes(build([(FlowIDSuboption.Pad, {'data': b'\x00'})])).hex(), self.BUILT)
                layer, caught = parse(bytes.fromhex(self.BUILT))
                self.assertEqual(caught, [])
                raw, caught = rebuild(layer.info)
                self.assertEqual((raw.hex(), caught), (self.BUILT, []))


class TestCollectionType(unittest.TestCase):
    """The sub-options are a list or a multi-dict; a ``dict`` is refused by name."""

    def test_dict_is_refused(self) -> None:
        with self.assertRaisesRegex(TypeError, r'^MH: invalid sub-options: dict, not a list or an OrderedMultiDict$'):
            build({FlowIDSuboption.PadN: {'length': 5}})

    def test_multidict_builds_as_the_list(self) -> None:
        listed = bytes(build([(FlowIDSuboption.PadN, {'length': 5})]))
        self.assertEqual(bytes(build(OrderedMultiDict([(FlowIDSuboption.PadN, {'length': 5})]))), listed)
        self.assertEqual(listed.hex(), HEAD + '0105' '0000000000' + TAIL)


class TestPad1Data(unittest.TestCase):
    """A ``Pad1`` mobility option carries no octets, so ``data`` given it is reported and dropped."""

    def build(self, data: object) -> MH:
        """A fresh Binding Refresh Request listing a ``Pad1`` given ``data``."""
        return MH.from_fields(next=TransType.IPv6_NoNxt, checksum=b'\x00\x00', type=Packet.Binding_Refresh_Request,
                              data={'options': [(Option.Pad1, {'data': data})]})

    def test_nonzero_data_is_refused(self) -> None:
        for kind in KINDS:
            with self.subTest(kind=kind.__name__):
                message = r"^MH: \[OptNo 0\]: invalid padding: b'\\x01\\x02', not zeros$"
                with self.assertRaisesRegex(ProtocolError, message):
                    self.build(kind(b'\x01\x02'))

    def test_zero_data_builds_none(self) -> None:
        for data in (b'', b'\x00\x00', memoryview(b'\x00'), None):
            with self.subTest(data=repr(data)), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                layer = self.build(data)
                self.assertEqual(padding(caught), [])
                self.assertEqual(bytes(layer).hex(), PAD1)
                self.assertEqual(layer.info.options[Option.Pad1].data, b'')  # type: ignore[attr-defined]

    def test_parsed_pad1_rebuilds_silently(self) -> None:
        layer, caught = parse(bytes.fromhex(PAD1))
        self.assertEqual(caught, [])
        raw, caught = rebuild(layer.info)
        self.assertEqual((raw.hex(), caught), (PAD1, []))

    def test_rebuild_of_written_data_warns_and_drops_it(self) -> None:
        layer, _ = parse(bytes.fromhex(PAD1))
        written = Data_PadOption(type=Option.Pad1, length=1, data=b'\xaa')
        items = layer.info.options.items(multi=True)  # type: ignore[attr-defined]
        options = OrderedMultiDict([(code, written if code == Option.Pad1 else item) for code, item in items])
        raw, caught = rebuild({**layer.info.to_dict(), 'options': options})
        self.assertEqual(raw.hex(), PAD1)
        self.assertEqual(caught, ["MH: [OptNo 0]: invalid padding: b'\\xaa', not zeros"])

    def test_every_engine_refuses_and_rebuilds(self) -> None:
        for value in ENGINES:
            with self.subTest(mimic=value), mimic(value):
                with self.assertRaisesRegex(ProtocolError, r'\[OptNo 0\]: invalid padding'):
                    self.build(b'\x01')
                self.assertEqual(bytes(self.build(b'\x00')).hex(), PAD1)
                layer, caught = parse(bytes.fromhex(PAD1))
                self.assertEqual(caught, [])
                raw, caught = rebuild(layer.info)
                self.assertEqual((raw.hex(), caught), (PAD1, []))


class TestPadNOptionBytesLike(unittest.TestCase):
    """A ``PadN`` mobility option's padding is checked in any bytes-like form."""

    #: A Binding Refresh Request listing a 5-octet ``PadN``, then the list's 3-octet ``PadN``.
    RAW = '3b01000000000000' '0103' '010203' '010100'

    def build(self, data: object) -> bytes:
        """A fresh Binding Refresh Request listing a 5-octet ``PadN`` of padding ``data``."""
        return bytes(MH.from_fields(next=TransType.IPv6_NoNxt, checksum=b'\x00\x00',
                                    type=Packet.Binding_Refresh_Request,
                                    data={'options': [(Option.PadN, {'length': 5, 'data': data})]}))

    def test_construction(self) -> None:
        for value in (None, *ENGINES):
            for kind in KINDS:
                with self.subTest(mimic=value, kind=kind.__name__), mimic(value):
                    if value in (None, 'dpkt'):  # as unset, since DPKT reads no Mobility Header
                        with self.assertRaisesRegex(ProtocolError, r"\[OptNo 1\]: invalid padding: b'\\x01"):
                            self.build(kind(b'\x01\x02\x03'))
                    else:
                        self.assertEqual(self.build(kind(b'\x01\x02\x03')).hex(), self.RAW)
                    self.assertEqual(self.build(kind(bytes(3))).hex(), self.RAW.replace('010203', '000000'))

    def test_parse_and_rebuild(self) -> None:
        for value in (None, *ENGINES):
            with self.subTest(mimic=value), mimic(value):
                warned = 1 if value in (None, 'dpkt') else 0
                layer, caught = parse(bytes.fromhex(self.RAW))
                self.assertEqual(len(caught), warned, caught)
                self.assertEqual(layer.info.options[Option.PadN].data, b'\x01\x02\x03')  # type: ignore[attr-defined]
                raw, caught = rebuild(layer.info)
                self.assertEqual(raw.hex(), self.RAW)
                self.assertEqual(len(caught), warned, caught)


class TestOtherSuboptionLists(unittest.TestCase):
    """The ANI, QoS and LCMP lists register no padding sub-option, so they carry no such site."""

    def test_no_padding_code(self) -> None:
        for registry in (ANISuboption, QoSAttribute, LMAControlledMAGSuboption):
            with self.subTest(registry=registry.__name__):
                self.assertEqual([name for name in registry.__members__ if 'pad' in name.lower()], [])


if __name__ == '__main__':
    unittest.main()
