# -*- coding: utf-8 -*-
"""A builder of several layouts refuses a key or data model of a layout it does not build (#3883).

The checks of #3572 and #3600 took every key that any data model of a builder has,
so a builder whose item picks one of several layouts by a field, as a DNS record by
its ``type``, an SMF DPD option by its ``mode``, a Quick-Start option by its
``func`` and an EAP Expanded Type by its ``types``, took a key only another layout
has and dropped it. A builder the item's type picks, as a radiotap field's or a
PCAP-NG block's, took a data model of another type, and dropped what its own layout
lacks. Each case below gives one of these, and expects the
:exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword` an unknown key raises, or a
:exc:`~pcapkit.utilities.exceptions.ProtocolError` for a data model.

The keys and data models of the layout picked build, and round-trip.

Every case builds its own packet in memory, so this belongs to the unit tier.

"""
from __future__ import annotations

import importlib.util
import re
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Test tier (#1958): one case per builder, no sweep.
__tier__ = 'LATEST'

A_RECORD = {'name': 'a.', 'type': 1, 'ttl': 60, 'rdata': {'address': '192.0.2.1'}}


def _option_families() -> 'list[tuple[Any, ...]]':
    """Each protocol with SMF DPD or Quick-Start options: its class, base fields, SMF DPD and Quick-Start codes."""
    from pcapkit.const.ipv4.option_number import OptionNumber
    from pcapkit.const.ipv6.option import Option
    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv4.protocol import IPv4
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

    ipv4 = {'src': '192.0.2.1', 'dst': '192.0.2.2', 'protocol': TransType.UDP}
    return [
        (HOPOPT, {'next': TransType.UDP}, Option.SMF_DPD, Option.Quick_Start, b'\x07'),
        (IPv6_Opts, {'next': TransType.UDP}, Option.SMF_DPD, Option.Quick_Start, b'\x07'),
        (IPv4, ipv4, None, OptionNumber.QS, 7),
    ]


def _pcapng_context() -> 'tuple[Any, Any]':
    """A PCAP-NG section with an Ethernet interface, and a Packet Block of it."""
    from pcapkit.const.pcapng.block_type import BlockType
    from pcapkit.const.reg.linktype import LinkType
    from pcapkit.foundation.engines.pcapng import Context
    from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

    shb = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
    ctx = Context(shb.info)
    ctx.interfaces.append(PCAPNG.from_fields(num=1, sct=1, ctx=ctx, type=BlockType.Interface_Description_Block,
                                             block={'linktype': LinkType.ETHERNET, 'snaplen': 0}).info)
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')  # the Packet Block is obsolete
        pb = PCAPNG.from_fields(num=2, sct=1, ctx=ctx, type=BlockType.Packet_Block,
                                block={'interface_id': 0, 'drop_count': 7, 'packet_data': b'abcd'})
    return ctx, pb.info


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class LayoutKeyTests(unittest.TestCase):
    """A key only another layout of the builder has is refused, as a misspelt one is."""

    def assertRefused(self, keys: 'str', build: 'Any', **kwargs: 'Any') -> 'None':
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        with self.assertRaisesRegex(UnexpectedKeyword,
                                    rf"unexpected keyword\(s\): {re.escape(keys)}(?: \(did you mean '\w+'\?\))?$"):
            build(**kwargs)

    def test_dns_record(self) -> 'None':
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS

        cases = (
            ({**A_RECORD, 'udp_payload_size': 1232, 'do': True}, "'do', 'udp_payload_size'"),
            ({'type': RRType.OPT, 'ttl': 5}, "'ttl'"),
            # the generic form of the OPT pseudo-record, given a ``class``
            ({'type': RRType.OPT, 'class': 1232, 'ttl': 0, 'rdata': b'', 'do': True}, "'do'"),
        )
        for record, keys in cases:
            with self.subTest(record=record):
                self.assertRefused(keys, DNS.from_fields, additional=[record])

    def test_smf_dpd_option(self) -> 'None':
        from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode

        cases = (
            ({'mode': SMFDPDMode.I_DPD, 'id': b'\x01', 'hav': b'\xaa'}, "'hav'"),
            ({'mode': SMFDPDMode.H_DPD, 'hav': b'\xaa', 'tid': b'\x01', 'id': b'\x02'}, "'id', 'tid'"),
            ({'dpd_type': SMFDPDMode.H_DPD, 'hav': b'\xaa', 'tid_type': 0}, "'tid_type'"),
        )
        for cls, base, smf, _, _ in _option_families()[:2]:
            for fields, keys in cases:
                with self.subTest(cls=cls.__name__, fields=fields):
                    self.assertRefused(keys, cls.from_fields, options=[(smf, fields)], **base)

    def test_quick_start_option(self) -> 'None':
        from pcapkit.const.ipv4.qs_function import QSFunction

        for cls, base, _, code, unused in _option_families():
            for fields, keys in (({'func': QSFunction.Report_of_Approved_Rate, 'ttl': 64}, "'ttl'"),
                                 ({'func': QSFunction.Quick_Start_Request, 'unused': unused}, "'unused'"),
                                 ({'unused': unused}, "'unused'")):
                with self.subTest(cls=cls.__name__, fields=fields):
                    self.assertRefused(keys, cls.from_fields, options=[(code, fields)], **base)

    def test_eap_expanded_nak(self) -> 'None':
        from pcapkit.const.eap.code import Code
        from pcapkit.protocols.link.eap.protocol import EAP

        nak = {'types': [{'vendor_id': 0, 'vendor_type': 5}]}
        for fields, keys in (({**nak, 'vendor_data': b'x'}, "'vendor_data'"),
                             ({**nak, 'vendor_id': 0x372A, 'vendor_type': 1}, "'vendor_id', 'vendor_type'")):
            with self.subTest(fields=fields):
                self.assertRefused(keys, EAP.from_fields, code=Code.Response, type=254, data=fields)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class LayoutModelTests(unittest.TestCase):
    """A data model of another layout is refused."""

    def assertRefused(self, model: 'str', build: 'Any', **kwargs: 'Any') -> 'None':
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaisesRegex(ProtocolError, rf'invalid data model of another layout: {model}$'):
            build(**kwargs)

    def test_radiotap_field(self) -> 'None':
        from pcapkit.const.radiotap.field_type import FieldType
        from pcapkit.protocols.link.radiotap.protocol import Radiotap

        channel = Radiotap(Radiotap.from_fields(present=[1 << 3], fields={
            FieldType.Channel: {'frequency': 2412, 'flags': 0x00A0}}).data).info.decoded[FieldType.Channel]
        self.assertRefused('Channel', Radiotap.from_fields, present=[1 << 1], fields={FieldType.Flags: channel})

    def test_pcapng_block(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        ctx, pb = _pcapng_context()
        self.assertRefused('PacketBlock', PCAPNG.from_fields, num=2, sct=1, ctx=ctx,
                           type=BlockType.Enhanced_Packet_Block, block=pb)

    def test_dns_record(self) -> 'None':
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.data import OPT
        from pcapkit.protocols.application.dns.protocol import DNS

        opt = DNS(DNS.from_fields(additional=[{'type': RRType.OPT}]).data).info.additional[0]
        self.assertIsInstance(opt, OPT)
        self.assertRefused('OPT', DNS.from_fields, additional=[OPT.from_dict({**opt, 'type': RRType.A})])

    def test_quick_start_option(self) -> 'None':
        """An unassigned Quick-Start option's data model, spread as keywords, picks the Request's layout."""
        for cls, base, _, code, _ in _option_families():
            with self.subTest(cls=cls.__name__):
                unassigned = cls(cls.from_fields(options=[(code, {'func': 1})], **base).data).info.options[code]
                self.assertEqual(type(unassigned).__name__, 'UnassignedOption')
                self.assertRefused('UnassignedOption', cls.from_fields, options=[(code, unassigned)], **base)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class LayoutBuildTests(unittest.TestCase):
    """The keys and data models of the layout picked build, and round-trip."""

    def assertRoundTrip(self, cls: 'Any', **kwargs: 'Any') -> 'Any':
        built = cls.from_fields(**kwargs)
        again = cls(built.data)
        self.assertEqual(again.data, built.data)
        self.assertEqual(cls.from_data(again.info).data, built.data)
        return again

    def test_dns_record(self) -> 'None':
        from pcapkit.const.dns.rr_type import RRType
        from pcapkit.protocols.application.dns.protocol import DNS

        for record in (A_RECORD, {'type': RRType.OPT, 'udp_payload_size': 1232, 'do': True},
                       {'type': RRType.OPT, 'class': 1232, 'ttl': 0x8000, 'rdata': b''}):
            with self.subTest(record=record):
                dns = self.assertRoundTrip(DNS, additional=[record])
                parsed = dns.info.additional[0]
                self.assertEqual(DNS.from_fields(additional=[parsed]).data, dns.data)
                if parsed.type == RRType.OPT:
                    self.assertEqual((parsed.udp_payload_size, parsed.do), (1232, True))

    def test_option(self) -> 'None':
        from pcapkit.const.ipv4.qs_function import QSFunction
        from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode

        for cls, base, smf, qs, unused in _option_families():
            cases = [(qs, {'func': QSFunction.Quick_Start_Request, 'rate': 80, 'ttl': 5, 'nonce': 1}, 'ttl'),
                     (qs, {'func': QSFunction.Report_of_Approved_Rate, 'rate': 80, 'unused': unused}, 'unused')]
            if smf is not None:
                cases += [(smf, {'mode': SMFDPDMode.I_DPD, 'tid': b'\x0a\x0b', 'id': b'\x01'}, 'id'),
                          (smf, {'dpd_type': SMFDPDMode.H_DPD, 'hav': b'\x0a\x0b'}, 'hav')]
            for code, fields, key in cases:
                with self.subTest(cls=cls.__name__, fields=fields):
                    again = self.assertRoundTrip(cls, options=[(code, fields)], **base)
                    parsed = again.info.options[code]
                    self.assertIn(key, parsed)
                    for given in (parsed, parsed.to_dict()):
                        self.assertEqual(cls.from_fields(options=[(code, given)], **base).data, again.data)

    def test_eap_expanded_type(self) -> 'None':
        from pcapkit.const.eap.code import Code
        from pcapkit.protocols.link.eap.protocol import EAP

        for code, data in ((Code.Request, {'vendor_id': 0x372A, 'vendor_type': 1, 'vendor_data': b'x'}),
                           (Code.Response, {'types': [{'vendor_id': 0, 'vendor_type': 5}]})):
            with self.subTest(data=data):
                again = self.assertRoundTrip(EAP, code=code, type=254, data=data)
                self.assertEqual(EAP.from_fields(code=code, type=254, data=again.info.data).data, again.data)

    def test_pcapng_block(self) -> 'None':
        """Each block rebuilds from its data model and from the whole ``to_dict()``, as ``from_data`` takes them."""
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        ctx, _ = _pcapng_context()
        blocks = [
            (BlockType.Section_Header_Block, {}),
            (BlockType.Interface_Description_Block, {'linktype': LinkType.ETHERNET, 'snaplen': 0}),
            (BlockType.Packet_Block, {'interface_id': 0, 'drop_count': 7, 'packet_data': b'abcd'}),
            (BlockType.Simple_Packet_Block, {'packet_data': b'abcd'}),
            (BlockType.Name_Resolution_Block, {}),
            (BlockType.Interface_Statistics_Block, {'interface_id': 0}),
            (BlockType.Enhanced_Packet_Block, {'interface_id': 0, 'packet_data': b'abcd'}),
            (BlockType.systemd_Journal_Export_Block, {}),
            (BlockType.Decryption_Secrets_Block, {}),
            (BlockType.Custom_Block_that_rewriters_can_copy_into_new_files, {}),
            (BlockType.Custom_Block_that_rewriters_should_not_copy_into_new_files, {}),
            (0x0BADBAD0, {}),  # an unassigned type, built as an unknown block
        ]
        for kind, block in blocks:
            with self.subTest(type=kind), warnings.catch_warnings():
                warnings.simplefilter('ignore')  # the Packet Block is obsolete
                built = PCAPNG.from_fields(num=2, sct=1, ctx=ctx, type=kind, block=block)
                for data in (built.info, built.info.to_dict()):
                    self.assertEqual(PCAPNG.from_data(data, num=2, sct=1, ctx=ctx).data, built.data)

    def test_parallel_data_model(self) -> 'None':
        """An HOPOPT option's data model builds the same IPv6-Opts option, as its fields are the same."""
        from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode

        (hopopt, base, smf, _, _), (ipv6_opts, *_) = _option_families()[:2]
        fields = {'mode': SMFDPDMode.I_DPD, 'tid': b'\x0a\x0b', 'id': b'\x01'}
        parsed = hopopt(hopopt.from_fields(options=[(smf, fields)], **base).data).info.options[smf]
        self.assertEqual(ipv6_opts.from_fields(options=[(smf, parsed)], **base).data,
                         ipv6_opts.from_fields(options=[(smf, fields)], **base).data)

    def test_typed_data_model(self) -> 'None':
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.radiotap.field_type import FieldType
        from pcapkit.protocols.link.radiotap.protocol import Radiotap
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        again = self.assertRoundTrip(Radiotap, present=[1 << 1], fields={FieldType.Flags: {'flags': 0x10}})
        flags = again.info.decoded[FieldType.Flags]
        self.assertEqual(Radiotap.from_fields(present=[1 << 1], fields={FieldType.Flags: flags}).data, again.data)

        ctx, pb = _pcapng_context()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # the Packet Block is obsolete
            built = PCAPNG.from_fields(num=2, sct=1, ctx=ctx, type=BlockType.Packet_Block, block=pb)
        self.assertEqual(built.info.drop_count, 7)
        epb = PCAPNG.from_fields(num=3, sct=1, ctx=ctx, type=BlockType.Enhanced_Packet_Block,
                                 block={'interface_id': 0, 'packet_data': b'abcd'})
        self.assertEqual(PCAPNG.from_fields(num=3, sct=1, ctx=ctx, type=BlockType.Enhanced_Packet_Block,
                                            block=epb.info).data, epb.data)
        # NOTE: ``from_data`` rebuilds a mapping into the data model a block's derives from.
        self.assertEqual(PCAPNG.from_data(epb.info.to_dict(), num=3, sct=1, ctx=ctx).data, epb.data)


if __name__ == '__main__':
    unittest.main()
