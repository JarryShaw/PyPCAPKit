# -*- coding: utf-8 -*-
"""A builder picking its item by code refuses a model of another type, or a plain ``Info``'s unknown field (#4056).

#4046 refused a data model of another type in the options builders, but for one
holding only fields the builder takes. Outside them, and at a builder handing its
keywords on, the model reached its builder unchecked and escaped an
:exc:`AttributeError` or a :exc:`TypeError`, or built; and a plain
:class:`~pcapkit.corekit.infoclass.Info` skipped the check, which looked only at
a protocol's data model, and built with its unknown fields dropped. Each case
parses an item of one code and gives its data model under another, through the
envelope :file:`examples/generators/options.py` builds that family with: the
model raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`, and its fields
in a plain ``Info`` the :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`
the same fields as a mapping raise. So does a model whose fields the builder
takes by name, one of them of another type than it reads, and a parsed
collection holding an item under another code's key, as the options, sub-options
and parameters a rebuild of parsed data gives; an own model whose layout field
picks another layout, held in one as given in a list; a bare family base; and a
TLS extension holding another extension's data.

Each kept case builds as before: a model of the item's own type, one of another
code of the same layout, and a plain ``Info`` of the item's own fields, as its
mapping does. So does an IPv4 Quick-Start option read as unassigned, handed
whole to its builder from its parsed collection, though given as keywords it
picks the Request's layout and is refused (#3883). And an HTTP/2 frame of each
type rebuilds from its parsed data model and from its ``to_dict()``, which
``from_data`` rebuilds into the family base, and from its model on the HTTP
base.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import builtins
import importlib.util
import inspect
import re
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import (ISOLATED_PREFIXES, load_source, purge_modules, restore_modules,
                            snapshot_modules, time_limit)
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): a few cases per family, no sweep.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Whole seconds one case may take, as in the round-trip suites.
CASE_TIMEOUT = 30

#: By family: the case whose parsed data model is given, and the case it is given for, where
#: the model escaped an ``AttributeError`` or a ``TypeError``, or built.
MODELS = (
    ('icmpv4-type', 'Destination_Unreachable', 'Echo_Reply'),
    ('icmpv4-type', 'Address_Mask_Request', 'Information_Request'),
    ('icmpv6-type', 'Packet_Too_Big', 'Destination_Unreachable'),
    ('icmpv6-type', 'Neighbor_Solicitation', 'Router_Solicitation'),
    ('icmp-mobility-subtype', 'CXTP', 'CARD'),
    ('icmp-mobility-subtype', 'RtSolPr', 'CARD'),
    ('icmp-mobility-subtype', 'CARD', 'CXTP'),
    ('hip-parameter', 'R1_Counter', 'ESP_INFO'),
    ('hip-parameter', 'DIFFIE_HELLMAN', 'DH_GROUP_LIST'),
    ('ipv6-route-type', 'Segment_Routing_Header', 'Source_Route'),
    ('mh-message', 'Home_Test', 'Binding_Refresh_Request'),
    ('mh-message', 'Home_Test', 'Home_Test_Init'),
    ('httpv2-frame', 'HEADERS', 'DATA'),
    ('httpv2-frame', 'HEADERS', 'CONTINUATION'),
)

#: As :data:`MODELS`, where the model's fields in a plain ``Info`` built, or escaped a
#: ``TypeError`` or a ``FieldValueError``.
PLAIN = (
    ('icmpv6-nd-option', 'Prefix_Information', 'Source_Link_layer_Address'),
    ('hip-parameter', 'LOCATOR_SET', 'ESP_INFO'),
    ('bgp-message', 'NOTIFICATION', 'UPDATE'),
    ('bgp-attribute', 'AS_PATH', 'ORIGIN'),
    ('dccp-option', 'Change_L', 'Padding'),
    ('dns-rdata', 'NS', 'A'),
    ('dns-option', 'COOKIE', 'edns_client_subnet'),
    ('ieee802_11-management', 'Association_Response', 'Association_Request'),
    ('ieee802_11-element', 'Supported_Rates', 'SSID'),
    ('ieee802_11-extension', 'HE_Operation', 'HE_Capabilities'),
    ('ipv4-option', 'MTUP', 'RR'),
    ('hopopt-option', 'Router_Alert', 'Tunnel_Encapsulation_Limit'),
    ('hopopt-option', 'RPL_Option_0x23', 'SMF_DPD'),
    ('ipv6-opts-option', 'RPL_Option_0x23', 'SMF_DPD'),
    ('mh-option', 'Binding_Refresh_Advice', 'Pad1'),
    ('mh-option', 'IPv4_Home_Address', 'Link_local_Address_Option'),
    ('mh-option', 'Flow_Identification_Mobility_Option', 'Flow_Summary_Mobility_Option'),
    ('pcapng-record', 'nrb_record_ipv4', 'nrb_record_end'),
    ('ppp-control', 'Link_Quality_Report', 'Internet_Protocol_Control_Protocol'),
    ('tcp-option', 'Maximum_Segment_Size', 'End_of_Option_List'),
)

#: ICMP extension objects: the case whose parsed model is given, under the class number of
#: the case it is given for; the model escaped an ``AttributeError``, where its fields as a
#: mapping raise an ``UnexpectedKeyword``, build, or raise a ``ProtocolError``.
OBJECTS = (
    ('Interface_Information_Object', 'MPLS_Label_Stack_Class'),
    ('Reflect_All', 'MPLS_Label_Stack_Class'),
    ('Interface_Identification_Object', 'Interface_Information_Object'),
)

#: As :data:`MODELS`, where the builder takes every field of the model by name, one of them
#: another type than it reads: the model escaped what its fields as a mapping still raise,
#: as a ``TypeError``, a ``FieldValueError`` or a ``ProtocolUnbound``.
TYPES = (
    ('hip-parameter', 'FROM', 'VIA_RVS'),
    ('hip-parameter', 'VIA_RVS', 'FROM'),
    ('ipv6-route-type', 'Source_Route', 'Type_2_Routing_Header'),
    ('ipv6-route-type', 'Type_2_Routing_Header', 'Source_Route'),
)

#: Pairs of codes of the same layout, kept: one model serving both, or parallel classes
#: annotating the same fields alike.
SAME_LAYOUT = (
    ('ipv6-route-type', 'CRH_16', 'CRH_32'),
    ('mh-message', 'Home_Test', 'Care_of_Test'),
    ('mh-message', 'Care_of_Test_Init', 'Home_Test_Init'),
    ('icmp-mobility-subtype', 'RtSolPr', 'PrRtAdv'),
)

#: Parsed collections, by family: the case whose parsed item is given, held under the code
#: of the case it is given for in that case's collection, where the item reached its
#: builder unchecked and escaped an ``AttributeError``, or built. An SRH's only TLV of a
#: data model of its own is its HMAC, so a HOPOPT option's is given it.
CONTAINERS = (
    ('tcp-option', 'Maximum_Segment_Size', 'End_of_Option_List'),
    ('ipv4-option', 'QS', 'MTUP'),
    ('hopopt-option', 'CALIPSO', 'Jumbo_Payload'),
    ('ipv6-opts-option', 'CALIPSO', 'Jumbo_Payload'),
    ('dccp-option', 'Change_R', 'Padding'),
    ('mh-option', 'IPv4_Home_Address', 'Binding_Refresh_Advice'),
    ('mh-extension', 'Exp_FFFD', 'Multi_Prefix'),
    ('icmpv6-nd-option', 'Prefix_Information', 'Source_Link_layer_Address'),
    ('hip-parameter', 'R1_Counter', 'ESP_INFO'),
    ('ipv6-route-srh-tlv', 'hopopt-option:Jumbo_Payload', 'HMAC_TLV'),
    ('pcapng-option', 'if_IPv6addr_5', 'if_IPv4addr_4'),
    ('pcapng-record', 'nrb_record_ipv6', 'nrb_record_ipv4'),
    ('sctp-chunk', 'Initiation', 'Payload_Data'),
    ('sctp-parameter', 'IPv6_Address', 'IPv4_Address'),
    ('sctp-cause', 'Stale_Cookie', 'Invalid_Stream_Identifier'),
)

#: MH options holding a sub-option container: the field holding it, and the option whose
#: sub-option is given in it, as another type's.
SUBOPTIONS = (
    ('Access_Network_Identifier', 'suboptions', 'LMA_Controlled_MAG_Parameters'),
    ('LMA_Controlled_MAG_Parameters', 'suboptions', 'Access_Network_Identifier'),
    ('Flow_Identification_Mobility_Option', 'suboptions', 'Access_Network_Identifier'),
    ('Quality_of_Service', 'attributes', 'Access_Network_Identifier'),
)

#: IPv4 headers from 10.0.0.1 to 10.0.0.2, protocol 253, each with a Quick-Start option of
#: an unassigned function, 3 and 15, which reads as an ``UnassignedOption`` (#1322).
QUICK_START = (
    bytes.fromhex('4700001c0000000040fd00000a0000010a000002' '1908310500000000'),
    bytes.fromhex('4700001c0000000040fd00000a0000010a000002' '1908f00000000000'),
)

#: TLS extensions: the case built, and the case whose extension data it is given, where
#: the data escaped an ``AttributeError``; ``client_certificate_url``'s is an ``Empty``,
#: of no fields.
TLS_DATA = (
    ('max_fragment_length', 'server_name'),
    ('max_fragment_length', 'client_certificate_url'),
    ('heartbeat', 'record_size_limit'),
)

#: An HTTP/2 frame of each type, and one after the connection preface: each model narrowing ``flags``,
#: and the preface, which no annotation names, were refused rebuilt into the family base.
HTTP2_FRAMES = {
    'DATA': bytes.fromhex('000003000100000001616263'),
    'HEADERS': bytes.fromhex('00000101040000000182'),
    'PRIORITY': bytes.fromhex('0000050200000000010000000310'),
    'RST_STREAM': bytes.fromhex('00000403000000000100000008'),
    'SETTINGS': bytes.fromhex('000006040000000000000300000064'),
    'SETTINGS ACK': bytes.fromhex('000000040100000000'),
    'PUSH_PROMISE': bytes.fromhex('0000050504000000010000000282'),
    'PING': bytes.fromhex('0000080600000000000102030405060708'),
    'GOAWAY': bytes.fromhex('000008070000000000000000010000000a'),
    'WINDOW_UPDATE': bytes.fromhex('0000040800000000000000ffff'),
    'CONTINUATION': bytes.fromhex('00000109040000000182'),
    'unassigned': bytes.fromhex('000000fa0000000001'),
    'preface + SETTINGS': b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + bytes.fromhex('000006040000000000000300000064'),
}

#: Each case :data:`MODELS` builds: its own model still builds its octets.
KEPT = tuple(sorted({(label, built) for label, _, built in MODELS}))

#: Cases of families taking a plain ``Info`` (ICMP, MH, IPv6-Route and HTTP/2 messages refuse
#: one as no body): one of the item's own fields builds what its mapping does.
KEPT_PLAIN = tuple(sorted({(label, built) for label, _, built in PLAIN}))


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
    """``dict``, but handing a lone ``Info`` on as it is, as a caller giving one does."""
    from pcapkit.corekit.infoclass import Info

    if len(args) == 1 and not kwargs and isinstance(args[0], Info):
        return args[0]
    return builtins.dict(*args, **kwargs)


def _code(case: 'Any') -> 'Any':
    """The code a case's item is keyed by in its parsed collection, as a PCAP-NG option's after its block's name."""
    return case.code[-1] if isinstance(case.code, tuple) else case.code


def _find(value: 'Any', code: 'Any', path: 'tuple[Any, ...]' = ()) -> 'Any':
    """The path to the item of ``code`` in the innermost parsed collection holding one, or :obj:`None`."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    if isinstance(value, OrderedMultiDict):
        entries = list(value.items(multi=True))  # type: list[tuple[Any, Any]]
    elif isinstance(value, Info):
        entries = list(value.items())
    elif isinstance(value, (list, tuple)):
        entries = list(enumerate(value))
    else:
        return None
    for index, (_, inner) in enumerate(entries):
        found = _find(inner, code, (*path, index))
        if found is not None:
            return found
    if isinstance(value, OrderedMultiDict):
        return next(((*path, index) for index, (key, _) in enumerate(entries) if key == code), None)
    return None


def _at(value: 'Any', path: 'tuple[Any, ...]') -> 'Any':
    """What ``path``, as :func:`_find` gives it, leads to in ``value``."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import OrderedMultiDict

    for index in path:
        if isinstance(value, OrderedMultiDict):
            value = list(value.items(multi=True))[index][1]
        elif isinstance(value, Info):
            value = list(value.items())[index][1]
        else:
            value = value[index]
    return value


def _replace(value: 'Any', path: 'tuple[Any, ...]', item: 'Any') -> 'Any':
    """``value`` with ``item`` in place of what ``path`` leads to, each data model along it remade."""
    from pcapkit.corekit.multidict import OrderedMultiDict

    if not path:
        return item
    head, *rest = path
    if isinstance(value, OrderedMultiDict):
        return OrderedMultiDict([(key, _replace(inner, tuple(rest), item) if index == head else inner)
                                 for index, (key, inner) in enumerate(value.items(multi=True))])
    if isinstance(value, (list, tuple)):
        return type(value)(_replace(inner, tuple(rest), item) if index == head else inner
                           for index, inner in enumerate(value))
    # NOTE: A PCAP-NG block holds its packet as no field its constructor takes.
    taken = inspect.signature(type(value)).parameters
    return type(value)(**{name: _replace(inner, tuple(rest), item) if index == head else inner
                          for index, (name, inner) in enumerate(value.items()) if name in taken})


def _raised(build: 'Callable[[], Any]') -> 'Any':
    """What a build raised, or :obj:`None`, so that an escape fails as an assertion rather than an error."""
    try:
        build()
    except Exception as exc:  # pylint: disable=broad-except
        return exc
    return None


def _outcome(build: 'Callable[[], Any]') -> 'tuple[str, Any]':
    """What a build gave: ``('built', octets)``, or ``('raised', exception type name)``."""
    try:
        return 'built', bytes(build())
    except Exception as exc:  # pylint: disable=broad-except
        return 'raised', type(exc).__name__


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class BuilderModelTypeTests(unittest.TestCase):
    """A model of another type and a plain ``Info``'s unknown field are refused; the item's own build."""

    #: The generator module, loaded after the purge in :meth:`setUpClass`.
    options = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        # NOTE: Restored after the class, so under plain unittest a later module imports the classes it bound.
        cls.addClassCleanup(restore_modules, snapshot_modules(ISOLATED_PREFIXES), ISOLATED_PREFIXES)
        purge_modules(['pcapkit'])
        cls.options = load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                                  register=True)

    def _parsed(self, label: 'str', given: 'str', built: 'str') -> 'tuple[Any, Any, bytes, Any]':
        """A family, its case to build, its octets of the case given, and that case's parsed data model."""
        family = self.options.FAMILY_MAP[label]
        cases = {case.name: case for case in self.options.cases((family,))}
        source = cases[given]
        octets = bytes(family.build(source.code, source.kwargs))
        return family, cases[built], octets, _item(family.extract(family.parse(octets)), source.code)

    def test_model_of_another_type(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        for label, given, built in MODELS:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, target, _, model = self._parsed(label, given, built)

                with self.assertRaises(UnexpectedKeyword):
                    family.build(target.code, dict(model))
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}), \
                        self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: '
                                               f'{re.escape(type(model).__name__)}$'):
                    family.build(target.code, model)

    def test_extension_object_of_another_type(self) -> None:
        """An ICMP extension object's model, its class number another object's, builds no object."""
        from pcapkit.utilities.exceptions import ProtocolError

        family = self.options.FAMILY_MAP['icmp-extension-object']
        cases = {case.name: case for case in self.options.cases((family,))}
        for given, built in OBJECTS:
            source, target = cases[given], cases[built]
            with self.subTest(given=given, built=built), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                model = family.extract(family.parse(bytes(family.build(source.code, source.kwargs))))[0]
                renumbered = type(model)(**{**dict(model), 'class_num': target.code})
                with self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: '
                                                           f'{type(model).__name__}$'):
                    family.rebuild([renumbered])

    def test_fields_of_no_own_model(self) -> None:
        """A Binding Refresh Advice option's model builds no MESG-ID option, though its fields as a mapping do."""
        from pcapkit.utilities.exceptions import ProtocolError

        with time_limit(CASE_TIMEOUT), warnings.catch_warnings():
            warnings.simplefilter('ignore')
            family, target, _, model = self._parsed('mh-option', 'Binding_Refresh_Advice', 'MESG_ID_OPTION_TYPE')

            self.assertEqual(_outcome(lambda: family.build(target.code, dict(model)))[0], 'built')
            with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}), \
                    self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: '
                                           f'{type(model).__name__}$'):
                family.build(target.code, model)

    def test_field_of_another_type(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for label, given, built in TYPES:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, target, _, model = self._parsed(label, given, built)

                self.assertEqual(_outcome(lambda: family.build(target.code, dict(model)))[0], 'raised')
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}), \
                        self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: '
                                               f'{re.escape(type(model).__name__)}$'):
                    family.build(target.code, model)

    def test_same_layout(self) -> None:
        """A model of another code of the same layout builds what its fields as a mapping do."""
        for label, given, built in SAME_LAYOUT:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, target, _, model = self._parsed(label, given, built)

                mapping = _outcome(lambda: family.build(target.code, dict(model)))
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}):
                    modelled = _outcome(lambda: family.build(target.code, model))
                self.assertEqual(modelled, mapping)
                self.assertEqual(modelled[0], 'built')

    def test_forwarding_builder(self) -> None:
        """TCP's MPTCP option, whose builder hands its keywords on, builds no option from an MSS option's model."""
        from pcapkit.const.tcp.option import Option as TCPOption
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            mss = TCP(TCP.from_fields(options=[(TCPOption.Maximum_Segment_Size, {'mss': 1460})]).data).info.options[
                TCPOption.Maximum_Segment_Size]
            with self.assertRaisesRegex(ProtocolError, r'\[OptNo 30\] invalid data model of another layout: '
                                                       'MaximumSegmentSize$'):
                TCP.from_fields(options=[(TCPOption.Multipath_TCP, mss)])

    def test_plain_info(self) -> None:
        from pcapkit.corekit.infoclass import Info
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for label, given, built in PLAIN:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, target, _, model = self._parsed(label, given, built)

                with self.assertRaises(UnexpectedKeyword) as mapping:
                    family.build(target.code, dict(model))
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}), \
                        self.assertRaises(UnexpectedKeyword) as plain:
                    family.build(target.code, Info(**dict(model)))
                self.assertEqual(str(plain.exception), str(mapping.exception))

    def test_container(self) -> None:
        """A parsed collection holding another code's item under a code is refused; its own builds as its list."""
        from pcapkit.utilities.exceptions import ProtocolError

        for label, given, built in CONTAINERS:
            with self.subTest(family=label, given=given, built=built), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family = self.options.FAMILY_MAP[label]
                target = {case.name: case for case in self.options.cases((family,))}[built]
                octets = bytes(family.build(target.code, target.kwargs))
                collection = family.extract(family.parse(octets))
                origin, _, given = given.rpartition(':')
                where = self.options.FAMILY_MAP[origin] if origin else family
                source = {case.name: case for case in self.options.cases((where,))}[given]
                parsed = where.extract(where.parse(bytes(where.build(source.code, source.kwargs))))
                model = _at(parsed, _find(parsed, _code(source)))

                self.assertEqual(_outcome(lambda: family.rebuild(collection)), ('built', octets))
                raised = _raised(lambda: family.rebuild(_replace(collection, _find(collection, _code(target)),
                                                                 model)))
                self.assertIsInstance(raised, ProtocolError)
                self.assertRegex(str(raised), f'invalid data model of another layout: '
                                              f'{re.escape(type(model).__name__)}$')

    def test_suboption_container(self) -> None:
        """An MH option's parsed sub-options holding another type's sub-option are refused; its own build."""
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.utilities.exceptions import ProtocolError

        family = self.options.FAMILY_MAP['mh-option']
        cases = {case.name: case for case in self.options.cases((family,))}
        for built, field, given in SUBOPTIONS:
            with self.subTest(option=built, given=given), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                target, source = cases[built], cases[given]
                octets = bytes(family.build(target.code, target.kwargs))
                collection = family.extract(family.parse(octets))
                index, option = next((index, value) for index, (key, value) in enumerate(collection.items(multi=True))
                                     if key == target.code)
                parsed = family.extract(family.parse(bytes(family.build(source.code, source.kwargs))))
                code, model = next(iter(parsed[source.code]['suboptions'].items(multi=True)))
                held = list(option[field].items(multi=True))
                swapped = OrderedMultiDict([(held[0][0] if held else int(code), model), *held[1:]])

                self.assertEqual(_outcome(lambda: family.rebuild(collection)), ('built', octets))
                given = type(option)(**{**dict(option), field: swapped})
                raised = _raised(lambda: family.rebuild(_replace(collection, (index,), given)))
                self.assertIsInstance(raised, ProtocolError)
                self.assertRegex(str(raised), f'invalid data model of another layout: '
                                              f'{re.escape(type(model).__name__)}$')

    def test_quick_start_handed_whole(self) -> None:
        """A Quick-Start option read as unassigned rebuilds from its collection, but not as keywords."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for octets in QUICK_START:
            with self.subTest(function=octets[22] >> 4), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                info = IPv4(octets).info
                option = info.options[OptionNumber.QS]
                self.assertEqual(type(option).__name__, 'UnassignedOption')

                self.assertEqual(_outcome(lambda: IPv4.from_data(info).data), ('built', octets))
                raised = _raised(lambda: IPv4.from_fields(options=[(OptionNumber.QS, option)]))
                self.assertIsInstance(raised, ProtocolError)
                self.assertRegex(str(raised), r'\[OptNo 25\] invalid data model of another layout: '
                                              'UnassignedOption$')

    def test_own_model_of_another_layout(self) -> None:
        """An own model whose layout field picks another layout raises in a collection what it does in a list."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.ipv4.qs_function import QSFunction
        from pcapkit.const.ipv6.option import Option as IPv6Option
        from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.hopopt import HOPOPT
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.internet.ipv6_opts import IPv6_Opts
        from pcapkit.utilities.exceptions import ProtocolError

        def flipped(cls: 'Any', code: 'Any', fields: 'dict[str, Any]', field: 'str', value: 'Any') -> 'Any':
            model = cls(cls.from_fields(options=[(code, fields)]).data).info.options[code]
            return type(model)(**{**dict(model), field: value})

        report = {'func': QSFunction.Report_of_Approved_Rate, 'rate': 80, 'unused': 9, 'nonce': 7}
        request = {'func': QSFunction.Quick_Start_Request, 'rate': 80, 'ttl': 5, 'nonce': 7}
        cases = [(IPv4, OptionNumber.QS, flipped(IPv4, OptionNumber.QS, report, 'func', request['func'])),
                 (IPv4, OptionNumber.QS, flipped(IPv4, OptionNumber.QS, request, 'func', report['func']))]
        for cls in (HOPOPT, IPv6_Opts):
            hashed = {'dpd_type': SMFDPDMode.H_DPD, 'hav': b'\x01\x02\x03'}
            tagged = {'dpd_type': SMFDPDMode.I_DPD, 'tid_type': 0, 'tid_len': 0, 'tid': None, 'id': b'\x01\x02'}
            cases.append((cls, IPv6Option.SMF_DPD, flipped(cls, IPv6Option.SMF_DPD, hashed, 'dpd_type',
                                                           SMFDPDMode.I_DPD)))
            cases.append((cls, IPv6Option.SMF_DPD, flipped(cls, IPv6Option.SMF_DPD, tagged, 'dpd_type',
                                                           SMFDPDMode.H_DPD)))
        for index, (cls, code, model) in enumerate(cases):
            with self.subTest(index=index, cls=cls.__name__, model=type(model).__name__), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                listed = _raised(lambda: cls.from_fields(options=[(code, model)]))
                held = _raised(lambda: cls.from_fields(options=OrderedMultiDict([(code, model)])))
                self.assertIsInstance(listed, ProtocolError)
                self.assertIsInstance(held, ProtocolError)
                self.assertEqual(str(held), str(listed))

    def test_family_base(self) -> None:
        """A bare IPv4 ``Option``, the family base, builds no Quick-Start, MTU Probe or Record Route option."""
        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.internet.ipv4.data import Option
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            mtu = IPv4(IPv4.from_fields(options=[(OptionNumber.MTUP, {'mtu': 1400})]).data).info.options[
                OptionNumber.MTUP]
            base = Option(code=mtu.code, length=mtu.length, type=mtu.type)
            for code in (OptionNumber.QS, OptionNumber.MTUP, OptionNumber.RR):
                for shape, options in (('list', [(code, base)]), ('collection', OrderedMultiDict([(code, base)]))):
                    with self.subTest(code=code, shape=shape):
                        raised = _raised(lambda: IPv4.from_fields(options=options))
                        self.assertIsInstance(raised, ProtocolError)
                        self.assertRegex(str(raised), 'invalid data model of another layout: Option$')

    def test_parsed_family_base(self) -> None:
        """An HTTP/2 frame rebuilds from its model and its ``to_dict()``; the base missing a field does not."""
        from pcapkit.protocols.application.http.protocol import HTTP
        from pcapkit.protocols.application.httpv2.data import HTTPv2 as Data_HTTP
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            for label, wire in HTTP2_FRAMES.items():
                info = HTTPv2(wire, len(wire)).info
                # NOTE: The HTTP base takes a data model alone, since a mapping names no version (#2544).
                bare = {key: value for key, value in info.to_dict().items() if key != 'length'}
                for form, cls, given in (('model', HTTPv2, info), ('dict', HTTPv2, info.to_dict()),
                                         ('dict, no length', HTTPv2, bare), ('base', HTTP, info)):
                    with self.subTest(frame=label, form=form):
                        self.assertEqual(_outcome(lambda: cls.from_data(given)), ('built', wire))
                        self.assertIs(type(cls.from_data(given)), HTTPv2)

            settings = HTTPv2(HTTP2_FRAMES['SETTINGS'], len(HTTP2_FRAMES['SETTINGS'])).info.to_dict()
            del settings['settings']
            raised = _raised(lambda: HTTPv2.from_data(Data_HTTP.from_dict(settings)))
            self.assertIsInstance(raised, ProtocolError)
            self.assertRegex(str(raised), 'invalid data model of another layout: HTTPv2$')

    def test_tls_extension_data(self) -> None:
        """A TLS extension holding another extension's data model is refused; its own builds its octets."""
        from pcapkit.utilities.exceptions import ProtocolError

        family = self.options.FAMILY_MAP['tls-extension']
        cases = {case.name: case for case in self.options.cases((family,))}
        for built, given in TLS_DATA:
            with self.subTest(built=built, given=given), time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                octets = bytes(family.build(cases[built].code, cases[built].kwargs))
                collection = family.extract(family.parse(octets))
                source = family.extract(family.parse(bytes(family.build(cases[given].code, cases[given].kwargs))))
                extension, data = list(collection)[0], list(source)[0].data
                swapped = type(collection)([type(extension)(**{**dict(extension), 'data': data})])

                self.assertEqual(_outcome(lambda: family.rebuild(collection)), ('built', octets))
                raised = _raised(lambda: family.rebuild(swapped))
                self.assertIsInstance(raised, ProtocolError)
                self.assertRegex(str(raised), 'invalid data model of another layout: '
                                              f'{re.escape(type(data).__name__)}$')

    def test_not_a_mapping(self) -> None:
        """A pair's non-mapping raises the released ``UnexpectedKeyword``; one handed whole is not checked."""
        import types

        from pcapkit.const.ipv4.option_number import OptionNumber
        from pcapkit.const.tcp.option import Option as TCPOption
        from pcapkit.corekit.multidict import OrderedMultiDict
        from pcapkit.protocols.internet.ipv4 import IPv4
        from pcapkit.protocols.transport.tcp import TCP

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            for value in ('abc', b'xy', ['a'], (1, 2)):
                with self.subTest(value=value):
                    self.assertEqual(_outcome(lambda: TCP.from_fields(options=[(TCPOption.Window_Scale, value)]).data),
                                     ('raised', 'UnexpectedKeyword'))
                    self.assertEqual(_outcome(lambda: IPv4.from_fields(options=[(OptionNumber.MTUP, value)]).data),
                                     ('raised', 'UnexpectedKeyword'))
            # NOTE: An option the collection holds as an object of its fields builds out of them (#1318).
            held = OrderedMultiDict([(OptionNumber.CIPSO, types.SimpleNamespace(data=b'xx'))])
            built = _outcome(lambda: IPv4.from_fields(options=held).data)
            self.assertEqual((built[0], built[1][20:] if built[0] == 'built' else built[1]),
                             ('built', b'\x86\x04xx'))

    def test_issue_reproduction(self) -> None:
        """The reproduction of #4056: an Echo Reply's model for Destination Unreachable, and an MSS option's fields."""
        from pcapkit.const.icmp.type import Type
        from pcapkit.const.tcp.option import Option as TCPOption
        from pcapkit.corekit.infoclass import Info
        from pcapkit.protocols.internet.icmpv4 import ICMPv4
        from pcapkit.protocols.transport.tcp import TCP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            echo = ICMPv4(ICMPv4.from_fields(type=Type.Echo_Reply, code=0, body={'id': 1, 'seq': 1}).data).info
            with self.assertRaisesRegex(ProtocolError, 'invalid data model of another layout: Echo$'):
                ICMPv4.from_fields(type=Type.Destination_Unreachable, code=0, body=echo)
            mss = TCP(TCP.from_fields(options=[(TCPOption.Maximum_Segment_Size, {'mss': 1460})]).data).info.options[
                TCPOption.Maximum_Segment_Size]
            with self.assertRaisesRegex(UnexpectedKeyword, r"\[OptNo 3\] unexpected keyword\(s\): 'mss'"):
                TCP.from_fields(options=[(TCPOption.Window_Scale, Info(**dict(mss)))])

    def test_kept(self) -> None:
        from pcapkit.corekit.infoclass import Info

        for label, name, plain in [(*case, False) for case in KEPT] + [(*case, True) for case in KEPT_PLAIN]:
            with self.subTest(family=label, case=name, plain=plain), \
                    time_limit(CASE_TIMEOUT), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                family, target, octets, model = self._parsed(label, name, name)

                mapping = _outcome(lambda: family.build(target.code, dict(model)))
                given = Info(**dict(model)) if plain else model
                with mock.patch.dict(family.build.__globals__, {'dict': _hand_on}):
                    modelled = _outcome(lambda: family.build(target.code, given))
                self.assertEqual(modelled, mapping if plain else ('built', octets))
                self.assertEqual(modelled[0], 'built')


if __name__ == '__main__':
    unittest.main()
