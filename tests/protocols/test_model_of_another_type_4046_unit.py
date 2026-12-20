# -*- coding: utf-8 -*-
"""A builder refuses a data model of another type than the item it picks by code (#4046).

The checks of #3572 and #3600 refused a field the item's builder takes under no
name, given as a mapping, and #3883 a data model of another layout of the same
item; a data model of another type passed both, and the builder dropped its
fields. Each refused case parses an item of one code and gives its data model
under another, through the envelope :file:`examples/generators/options.py` builds
that family with, and expects the
:exc:`~pcapkit.utilities.exceptions.ProtocolError` #3883 raises for a data model,
where the same fields as a mapping raise
:exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`.

Each kept case gives a data model the check takes, and expects what its fields as
a mapping give, or the octets it was parsed from: the item's own model, a subclass
of the model its reader names, a parallel class, a model whose fields are the
builder's keywords, a generic :class:`~pcapkit.corekit.infoclass.OrderedMultiInfo`,
a PCAP-NG block rebuilt into the model its own derives from, and any model where
the builder's fields cannot be known.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import builtins
import importlib.util
import re
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import load_source, purge_modules, time_limit
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): one case per family, no sweep.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Whole seconds one case may take, as in the round-trip suites.
CASE_TIMEOUT = 30

#: By family: the case whose parsed data model is given, and the case it is given for.
CASES = (
    ('hopopt-option', 'Tunnel_Encapsulation_Limit', 'Router_Alert'),
    ('ipv6-opts-option', 'Tunnel_Encapsulation_Limit', 'Router_Alert'),
    ('ipv4-option', 'RR', 'MTUP'),
    ('tcp-option', 'Maximum_Segment_Size', 'Window_Scale'),
    ('dccp-option', 'Change_L', 'Mandatory'),
    ('mh-option', 'Pad1', 'Binding_Refresh_Advice'),
    ('icmpv6-nd-option', 'Source_Link_layer_Address', 'Prefix_Information'),
    ('bgp-message', 'OPEN', 'UPDATE'),
    ('bgp-capability', 'Multiprotocol_Extensions_for_BGP_4', 'Graceful_Restart_Capability'),
    ('bgp-attribute', 'ORIGIN', 'AS_PATH'),
    ('dhcp-option', 'Subnet_Mask', 'Time_Offset'),
    ('dhcpv6-option', 'OPTION_CLIENTID', 'OPTION_IA_NA'),
    ('dns-rdata', 'A', 'NS'),
    ('dns-option', 'edns_client_subnet', 'COOKIE'),
    ('rsvp-object', 'SESSION', 'RSVP_HOP'),
    ('ieee802_11-management', 'Association_Request', 'Association_Response'),
    ('ieee802_11-element', 'SSID', 'DS_Parameter_Set'),
    ('ieee802_11-extension', 'HE_Capabilities', 'HE_Operation'),
    ('ppp-control', 'Internet_Protocol_Control_Protocol', 'Link_Quality_Report'),
    ('pcapng-option', 'epb_dropcount_4', 'epb_flags_2'),
    ('pcapng-record', 'nrb_record_ipv4', 'nrb_record_end'),
)

#: Kept as :data:`CASES` gives them: the item's own model; a ``DUID_LL``, which the
#: reader names as the ``OptionData`` it derives from; and a Binding Refresh Advice
#: option's ``interval``, a keyword of the MESG-ID option's builder alone.
KEPT = (
    ('hopopt-option', 'Router_Alert', 'Router_Alert'),
    ('dhcpv6-option', 'OPTION_CLIENTID', 'OPTION_CLIENTID'),
    ('mh-option', 'Binding_Refresh_Advice', 'MESG_ID_OPTION_TYPE'),
)


def _item(collection: 'Any', code: 'Any') -> 'Any':
    """The data model of the item of ``code`` in a parsed collection, or its value's where it holds one."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    if isinstance(collection, OrderedMultiDict):
        found = next(value for key, value in collection.items(multi=True) if key == code)
    elif isinstance(collection, (list, tuple)):
        found = next(value[1] if isinstance(value, tuple) else value for value in collection
                     if isinstance(value, Info) or (isinstance(value, tuple) and isinstance(value[-1], Info)))
    else:
        found = collection
    for key in ('data', 'value', 'rdata'):
        if isinstance(found.get(key), Info):
            return found[key]
    return found


def _hand_on(*args: 'Any', **kwargs: 'Any') -> 'Any':
    """``dict``, but handing a lone data model on as it is, as a caller giving one does."""
    from pcapkit.corekit.infoclass import Info

    if len(args) == 1 and not kwargs and isinstance(args[0], Info):
        return args[0]
    return builtins.dict(*args, **kwargs)


def _outcome(build: 'Callable[[], Any]') -> 'tuple[str, Any]':
    """What a build gave: ``('built', octets)``, or ``('raised', exception type name)``."""
    try:
        return 'built', bytes(build())
    except Exception as exc:  # pylint: disable=broad-except
        return 'raised', type(exc).__name__


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ModelOfAnotherTypeTests(unittest.TestCase):
    """A data model is refused where its fields as a mapping are, and kept where they are."""

    #: The generator module, loaded after the purge in :meth:`setUpClass`.
    options = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        purge_modules(['pcapkit'])
        cls.options = load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                                  register=True)

    def _parsed(self, label: 'str', given: 'str', built: 'str') -> 'tuple[Any, Any, Any, bytes, Any]':
        """A family, its case to build, its octets of the case given, and that case's parsed data model."""
        family = self.options.FAMILY_MAP[label]
        cases = {case.name: case for case in self.options.cases((family,))}
        source, target = cases[given], cases[built]
        octets = bytes(family.build(source.code, source.kwargs))
        return family, source, target, octets, _item(family.extract(family.parse(octets)), source.code)

    def test_every_family(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        for label, given, built in CASES:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, _, target, _, model = self._parsed(label, given, built)

                with self.assertRaises(UnexpectedKeyword):
                    family.build(target.code, dict(model))
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}), \
                        self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: '
                                               f'{re.escape(type(model).__name__)}$'):
                    family.build(target.code, model)

    def test_issue_reproduction(self) -> None:
        """The reproduction of #4046: a Quick-Start or MSS option's data model, for another option."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv4.qs_function import QSFunction
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.const.tcp.option import Option as TCPOption
        from pcapkit.protocols.internet.hopopt import HOPOPT
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.internet.ipv6_opts import IPv6_Opts
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        report = {'func': QSFunction.Report_of_Approved_Rate, 'nonce': 7}
        cases = []
        for proto in (HOPOPT, IPv6_Opts):
            qs = proto(proto.from_fields(next=TransType.UDP,
                                         options=[(Option.Quick_Start, report)]).data).info.options[Option.Quick_Start]
            cases.append((proto, {'next': TransType.UDP}, Option.SMF_DPD, qs))
        qs = IPv4(IPv4.from_fields(options=[(OptionNumber.QS, report)]).data).info.options[OptionNumber.QS]
        cases.append((IPv4, {}, OptionNumber.RTRALT, qs))
        mss = TCP(TCP.from_fields(options=[(TCPOption.Maximum_Segment_Size, {'mss': 1460})]).data).info.options[
            TCPOption.Maximum_Segment_Size]
        cases.append((TCP, {}, TCPOption.Window_Scale, mss))
        for proto, base, code, model in cases:
            with self.subTest(proto=proto.__name__), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                with self.assertRaisesRegex(ProtocolError, f'invalid data model of another layout: '
                                                           f'{type(model).__name__}$'):
                    proto.from_fields(options=[(code, model)], **base)

    def test_kept(self) -> None:
        for label, given, built in KEPT:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, source, target, octets, model = self._parsed(label, given, built)

                mapping = _outcome(lambda: family.build(target.code, dict(model)))
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}):
                    modelled = _outcome(lambda: family.build(target.code, model))
                if source is target:
                    self.assertEqual((mapping, modelled), (('built', octets),) * 2)
                else:
                    # NOTE: A MESG-ID option is stamped with the time it is built at, so the outcomes alone compare.
                    self.assertEqual((mapping[0], modelled[0]), ('built', 'built'))

    def test_parallel_class(self) -> None:
        """A HOPOPT option's data model builds the IPv6-Opts option its fields give."""
        from pcapkit.const.ipv6.option import Option
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.protocols.internet.hopopt import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts import IPv6_Opts

        built = HOPOPT.from_fields(next=TransType.UDP, options=[(Option.Router_Alert, {'value': 2})])
        model = HOPOPT(built.data).info.options[Option.Router_Alert]
        given = _outcome(lambda: IPv6_Opts.from_fields(next=TransType.UDP, options=[(Option.Router_Alert, model)]))
        self.assertEqual(given, ('built', built.data))

    def test_generic_info(self) -> None:
        """A BGP OPEN with octets past its parameters rebuilds from ``to_dict()``, as an ``OrderedMultiInfo``."""
        from pcapkit.protocols.application.bgpv4.protocol import BGPv4

        body = b'\x04' + struct.pack('!HHI', 65001, 180, 0x0A000001) + b'\x00' + b'\x00\x00'
        raw = b'\xff' * 16 + struct.pack('!HB', 19 + len(body), 1) + body
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            layer = BGPv4(raw)
            self.assertEqual(layer.info.message.remainder, b'\x00\x00')
            self.assertEqual(_outcome(lambda: BGPv4.from_data(layer.info.to_dict())), ('built', raw))

    def test_typed_base_model(self) -> None:
        """A PCAP-NG block rebuilds from ``to_dict()``, read into the model its own derives from."""
        from pcapkit.const.pcapng.block_type import BlockType
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.foundation.engines.pcapng import Context
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        shb = PCAPNG.from_fields(num=0, sct=1, ctx=None, type=BlockType.Section_Header_Block, block={})
        ctx = Context(shb.info)
        ctx.interfaces.append(PCAPNG.from_fields(num=1, sct=1, ctx=ctx, type=BlockType.Interface_Description_Block,
                                                 block={'linktype': LinkType.ETHERNET, 'snaplen': 0}).info)
        epb = PCAPNG.from_fields(num=2, sct=1, ctx=ctx, type=BlockType.Enhanced_Packet_Block,
                                 block={'interface_id': 0, 'packet_data': b'abcd'})
        self.assertEqual(_outcome(lambda: PCAPNG.from_data(epb.info.to_dict(), num=2, sct=1, ctx=ctx)),
                         ('built', epb.data))

    def test_unknown_fields(self) -> None:
        """Where the builder's fields cannot be known, a data model of another type builds as its fields do."""
        family, _, target, _, model = self._parsed(*CASES[0])
        with warnings.catch_warnings(), mock.patch('pcapkit.protocols.protocol._model_fields', return_value=None):
            warnings.simplefilter('ignore')
            mapping = _outcome(lambda: family.build(target.code, dict(model)))
            self.assertEqual(mapping[0], 'built')
            with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}):
                self.assertEqual(_outcome(lambda: family.build(target.code, model)), mapping)


if __name__ == '__main__':
    unittest.main()
