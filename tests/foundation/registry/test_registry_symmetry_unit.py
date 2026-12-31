# -*- coding: utf-8 -*-
"""A registrar handed back what it shipped with leaves every registry as it was. C.f. #1202.

:mod:`pcapkit.foundation.registry` has no ``unregister``: the way to undo a
registration is to register the entry it displaced, which the owner ruled a
registrar must accept for the entry a code shipped with (#1363). So the round
trip here is *override, then restore*: snapshot every registry any public
registrar writes, register a custom entry over a shipped code, register the
shipped entry back, and compare every registry with the snapshot -- the same
keys, and under each key the very object that was there.

Each registrar runs in these variants, where they apply:

``noop``
    hand back the shipped entry without overriding it first;
``override``
    override with a custom class (or method pair and schema) whose name is new
    to the package, then restore the shipped entry object;
``override-same-name``
    the same, with a custom class named like the one it displaces;
``restore-by-name``
    override, then restore by a descriptor built from the shipped entry's
    ``(module, class)`` names, equal to the shipped one.

and the comparison is split in two, so that two root causes cannot hide behind
one another: ``dispatch`` covers the tables the registrar names -- the
``__proto__`` it targets, the option and schema registries, the extractor and
flow-tracing tables -- and ``names`` covers ``ProtocolBase.__registry__``,
the by-name registry the protocol registrars all funnel into.

The scope is the public registrars in
:data:`pcapkit.foundation.registry.__all__`. Of those, the callback registrars
(``register_reassembly_callback`` and ``register_traceflow_callback``)
only append, and offer nothing to undo an append with, so they have no case
here; nor does ``register_protocol_code``, which funnels into the same
:meth:`ProtocolBase.register
<pcapkit.protocols.protocol.ProtocolBase.register>` the ``register_tcp`` cases
reach; nor does ``register_ipx``, whose registry ships no entry to restore.
Class-level registrars with no foundation wrapper are out of scope:
``Schema.register``, the PCAP-NG ``Option.register`` and ``ESP.register``.

Every case restores the registries it touched, whatever its outcome. Classes are
imported inside each test, after :func:`~tests._support.reimport_once_per_class`.

"""

from __future__ import annotations

import importlib
import importlib.util
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple

from tests._support import reimport_once_per_class
from tests.foundation import _roundtrip as harness
from tests.foundation._roundtrip import Gap, Outcome

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): a sweep that overrides and restores every public registrar.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))


def resolve(path: 'str') -> 'Any':
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


#: Protocol classes whose ``__proto__`` a module registrar writes.
DISPATCH = {
    'Frame': 'pcapkit.protocols.misc.pcap.frame.protocol:Frame',
    'PCAPNG': 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG',
    'Link': 'pcapkit.protocols.link.link:Link',
    'Loopback': 'pcapkit.protocols.link.loopback.protocol:Loopback',
    'LinuxSLL': 'pcapkit.protocols.link.linux_sll.protocol:LinuxSLL',
    'EAPOL': 'pcapkit.protocols.link.eapol.protocol:EAPOL',
    'FRAD': 'pcapkit.protocols.link.frad.protocol:FRAD',
    'PPP': 'pcapkit.protocols.link.ppp.protocol:PPP',
    'LLC': 'pcapkit.protocols.link.llc.protocol:LLC',
    'MPLS': 'pcapkit.protocols.link.mpls.protocol:MPLS',
    'Radiotap': 'pcapkit.protocols.link.radiotap.protocol:Radiotap',
    'Internet': 'pcapkit.protocols.internet.internet:Internet',
    'TCP': 'pcapkit.protocols.transport.tcp.protocol:TCP',
    'UDP': 'pcapkit.protocols.transport.udp.protocol:UDP',
    'SCTP': 'pcapkit.protocols.transport.sctp.protocol:SCTP',
    'T2': 'pcapkit.protocols.transport.t2.protocol:T2',
}


class MethodRegistrar(NamedTuple):
    """A registrar keyed by an option-like code, with its two tables."""

    name: 'str'
    #: Protocol class and the attribute holding its method table.
    proto: 'str'
    table: 'str'
    #: Schema class whose ``__enum__`` (or ``registry``) holds the schemas.
    schema: 'str'
    #: Codes to override, as ``module:Enum.member`` paths.
    codes: 'tuple[str, ...]'


METHOD_REGISTRARS = (
    MethodRegistrar('register_ipv4_option', 'pcapkit.protocols.internet.ipv4.protocol:IPv4', '__option__',
                    'pcapkit.protocols.internet.ipv4.schema:Option',
                    ('pcapkit.const.ipv4.option_number:OptionNumber.NOP',)),
    MethodRegistrar('register_icmpv6_option', 'pcapkit.protocols.internet.icmpv6.protocol:ICMPv6', '__option__',
                    'pcapkit.protocols.internet.icmpv6.schema:NDOption',
                    ('pcapkit.const.icmpv6.nd_option:NDOption.MTU',)),
    MethodRegistrar('register_icmp_object', 'pcapkit.protocols.internet.icmp.protocol:ICMP', '__object__',
                    'pcapkit.protocols.internet.icmp.schema:ExtensionObject',
                    ('pcapkit.const.icmp.extension_class:ExtensionClass.MPLS_Label_Stack_Class',)),
    MethodRegistrar('register_icmp_card_option', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
                    '__card_option__', 'pcapkit.protocols.internet.icmp.schema:CARDOption',
                    ('pcapkit.const.icmp.card_option_type:CARDOptionType.CARD_Request_option',)),
    MethodRegistrar('register_icmp_cxtp_message', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
                    '__cxtp_message__', 'pcapkit.protocols.internet.icmp.schema:CXTPMessage',
                    ('pcapkit.const.icmp.cxtp_message_type:CXTPMessageType.CTAR',)),
    MethodRegistrar('register_icmp_fmipv4_option', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
                    '__fmipv4_option__', 'pcapkit.protocols.internet.icmp.schema:FMIPv4Option',
                    ('pcapkit.const.icmp.fmipv4_option_type:FMIPv4OptionType.Link_Layer_Address_Option_Format',)),
    MethodRegistrar('register_hip_parameter', 'pcapkit.protocols.internet.hip.protocol:HIP', '__parameter__',
                    'pcapkit.protocols.internet.hip.schema:Parameter',
                    ('pcapkit.const.hip.parameter:Parameter.R1_Counter',)),
    MethodRegistrar('register_hopopt_option', 'pcapkit.protocols.internet.hopopt.protocol:HOPOPT', '__option__',
                    'pcapkit.protocols.internet.hopopt.schema:Option',
                    ('pcapkit.const.ipv6.option:Option.PadN',)),
    MethodRegistrar('register_ipv6_opts_option', 'pcapkit.protocols.internet.ipv6_opts.protocol:IPv6_Opts',
                    '__option__', 'pcapkit.protocols.internet.ipv6_opts.schema:Option',
                    ('pcapkit.const.ipv6.option:Option.PadN',)),
    MethodRegistrar('register_ipv6_route_routing', 'pcapkit.protocols.internet.ipv6_route.protocol:IPv6_Route',
                    '__routing__', 'pcapkit.protocols.internet.ipv6_route.schema:RoutingType',
                    ('pcapkit.const.ipv6.routing:Routing.Type_2_Routing_Header',)),
    MethodRegistrar('register_ipv6_route_srh_tlv', 'pcapkit.protocols.internet.ipv6_route.protocol:IPv6_Route',
                    '__srh_tlv__', 'pcapkit.protocols.internet.ipv6_route.schema:TLV',
                    ('pcapkit.const.ipv6.srh_tlv:SRHTLV.HMAC_TLV',)),
    MethodRegistrar('register_mh_message', 'pcapkit.protocols.internet.mh.protocol:MH', '__message__',
                    'pcapkit.protocols.internet.mh.schema:Packet',
                    ('pcapkit.const.mh.packet:Packet.Home_Test_Init',)),
    MethodRegistrar('register_mh_option', 'pcapkit.protocols.internet.mh.protocol:MH', '__option__',
                    'pcapkit.protocols.internet.mh.schema:Option',
                    ('pcapkit.const.mh.option:Option.PadN',)),
    MethodRegistrar('register_mh_extension', 'pcapkit.protocols.internet.mh.protocol:MH', '__extension__',
                    'pcapkit.corekit.cga.schema:CGAExtension',
                    ('pcapkit.const.mh.cga_extension:CGAExtension.Exp_FFFD',)),
    MethodRegistrar('register_tcp_option', 'pcapkit.protocols.transport.tcp.protocol:TCP', '__option__',
                    'pcapkit.protocols.transport.tcp.schema:Option',
                    ('pcapkit.const.tcp.option:Option.No_Operation',)),
    MethodRegistrar('register_tcp_mp_option', 'pcapkit.protocols.transport.tcp.protocol:TCP', '__mp_option__',
                    'pcapkit.protocols.transport.tcp.schema:MPTCP',
                    ('pcapkit.const.tcp.mp_tcp_option:MPTCPOption.MP_JOIN',)),
    MethodRegistrar('register_sctp_chunk', 'pcapkit.protocols.transport.sctp.protocol:SCTP', '__chunk__',
                    'pcapkit.protocols.transport.sctp.schema:Chunk',
                    ('pcapkit.const.sctp.chunk:Chunk.Cookie_Acknowledgement',)),
    MethodRegistrar('register_sctp_parameter', 'pcapkit.protocols.transport.sctp.protocol:SCTP', '__parameter__',
                    'pcapkit.protocols.transport.sctp.schema:Parameter',
                    ('pcapkit.const.sctp.parameter:Parameter.Heartbeat_Info',)),
    MethodRegistrar('register_sctp_cause', 'pcapkit.protocols.transport.sctp.protocol:SCTP', '__cause__',
                    'pcapkit.protocols.transport.sctp.schema:ErrorCause',
                    ('pcapkit.const.sctp.cause_code:CauseCode.Stale_Cookie',)),
    MethodRegistrar('register_dccp_option', 'pcapkit.protocols.transport.dccp.protocol:DCCP', '__option__',
                    'pcapkit.protocols.transport.dccp.schema:Option',
                    ('pcapkit.const.dccp.option:Option.Timestamp',)),
    MethodRegistrar('register_udp_option', 'pcapkit.protocols.transport.udp.protocol:UDP', '__option__',
                    'pcapkit.protocols.transport.udp.schema:Option',
                    ('pcapkit.const.udp.option:Option.Maximum_Datagram_Size',)),
    MethodRegistrar('register_http_frame', 'pcapkit.protocols.application.httpv2.protocol:HTTPv2', '__frame__',
                    'pcapkit.protocols.application.httpv2.schema:FrameType',
                    ('pcapkit.const.http.frame:Frame.HEADERS',)),
    MethodRegistrar('register_tls_extension', 'pcapkit.protocols.application.ssl.protocol:SSL', '__extension__',
                    'pcapkit.protocols.application.ssl.schema:Extension',
                    ('pcapkit.const.tls.extension_type:ExtensionType.key_share',)),
    MethodRegistrar('register_pcapng_block', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG', '__block__',
                    'pcapkit.protocols.misc.pcapng.schema:BlockType',
                    ('pcapkit.const.pcapng.block_type:BlockType.Interface_Description_Block',)),
    MethodRegistrar('register_pcapng_option', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG', '__option__',
                    'pcapkit.protocols.misc.pcapng.schema:Option',
                    ('pcapkit.const.pcapng.option_type:OptionType.opt_comment',
                     'pcapkit.const.pcapng.option_type:OptionType.if_name',
                     'pcapkit.const.pcapng.option_type:OptionType.epb_flags')),
    MethodRegistrar('register_pcapng_record', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG', '__record__',
                    'pcapkit.protocols.misc.pcapng.schema:NameResolutionRecord',
                    ('pcapkit.const.pcapng.record_type:RecordType.nrb_record_ipv4',)),
    MethodRegistrar('register_pcapng_secrets', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG', '__secrets__',
                    'pcapkit.protocols.misc.pcapng.schema:DSBSecrets',
                    ('pcapkit.const.pcapng.secrets_type:SecretsType.WireGuard_Key_Log',)),
    MethodRegistrar('register_radiotap_field', 'pcapkit.protocols.link.radiotap.protocol:Radiotap', '__field__',
                    'pcapkit.protocols.link.radiotap.schema:RadiotapField',
                    ('pcapkit.const.radiotap.field_type:FieldType.Channel',)),
    MethodRegistrar('register_ppp_control', 'pcapkit.protocols.link.ppp.protocol:PPP', '__control__',
                    'pcapkit.protocols.link.ppp.schema:ControlPacket',
                    ('pcapkit.const.ppp.protocol:Protocol.Link_Control_Protocol',)),
)


class ModuleRegistrar(NamedTuple):
    """A registrar keyed by a dispatch code or a name, taking a class or descriptor."""

    name: 'str'
    #: The code, as a ``module:Enum.member`` path, or a literal ``int`` or ``str``.
    code: 'str | int'
    #: Where the shipped entry is read from: a ``DISPATCH`` name, or
    #: ``'engine'``/``'reassembly'``/``'traceflow'``/``'output'``/``'trace-output'``.
    source: 'str'
    #: The base a custom class must subclass, as a ``module:Class`` path.
    base: 'str'
    #: Extra keyword arguments after the entry, e.g. ``transport='tcp'`` for apptype.
    extra: 'tuple[tuple[str, str], ...]' = ()


MODULE_REGISTRARS = (
    ModuleRegistrar('register_linktype', 'pcapkit.const.reg.linktype:LinkType.ETHERNET', 'Frame',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_pcap', 'pcapkit.const.reg.linktype:LinkType.ETHERNET', 'Frame',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_pcapng', 'pcapkit.const.reg.linktype:LinkType.ETHERNET', 'PCAPNG',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_ethertype',
                    'pcapkit.const.reg.ethertype:EtherType.Address_Resolution_Protocol', 'Link',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_loopback', 2, 'Loopback', 'pcapkit.protocols.internet.internet:Internet'),
    ModuleRegistrar('register_arphrd', 'pcapkit.const.linux.arphrd:ARPHRD.FRAD', 'LinuxSLL',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_eapol', 'pcapkit.const.eapol.packet_type:PacketType.EAPOL_EAP', 'EAPOL',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_frad', 0xCC, 'FRAD', 'pcapkit.protocols.internet.internet:Internet'),
    ModuleRegistrar('register_lsap', 'pcapkit.const.llc.lsap:LSAP.SNAP', 'LLC',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_mpls', 'pcapkit.const.mpls.label:Label.IPv4_Explicit_NULL_Label', 'MPLS',
                    'pcapkit.protocols.internet.internet:Internet'),
    ModuleRegistrar('register_ppp', 'pcapkit.const.ppp.protocol:Protocol.Internet_Protocol_version_4', 'PPP',
                    'pcapkit.protocols.internet.internet:Internet'),
    ModuleRegistrar('register_radiotap', 'pcapkit.const.reg.linktype:LinkType.IEEE802_11', 'Radiotap',
                    'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_transtype', 'pcapkit.const.reg.transtype:TransType.TCP', 'Internet',
                    'pcapkit.protocols.transport.transport:Transport'),
    ModuleRegistrar('register_tcp', 80, 'TCP', 'pcapkit.protocols.application.application:Application'),
    ModuleRegistrar('register_udp', 1701, 'UDP', 'pcapkit.protocols.link.link:Link'),
    ModuleRegistrar('register_t2', 161, 'T2', 'pcapkit.protocols.application.application:Application'),
    ModuleRegistrar('register_apptype', 80, 'TCP',
                    'pcapkit.protocols.application.application:Application', (('transport', 'tcp'),)),
    ModuleRegistrar('register_sctp',
                    'pcapkit.const.sctp.payload_protocol_identifier:PayloadProtocolIdentifier.'
                    'PayloadProtocolIdentifier_3GPP_NG_Application_Protocol', 'SCTP',
                    'pcapkit.protocols.application.application:Application'),
    ModuleRegistrar('register_extractor_engine', 'dpkt', 'engine',
                    'pcapkit.foundation.engines.engine:Engine'),
    ModuleRegistrar('register_extractor_reassembly', 'ipv4', 'reassembly',
                    'pcapkit.foundation.reassembly.reassembly:Reassembly'),
    ModuleRegistrar('register_extractor_traceflow', 'tcp', 'traceflow',
                    'pcapkit.foundation.traceflow.traceflow:TraceFlow'),
    ModuleRegistrar('register_dumper', 'json', 'output', 'dictdumper:JSON'),
    ModuleRegistrar('register_extractor_dumper', 'json', 'output', 'dictdumper:JSON'),
    ModuleRegistrar('register_traceflow_dumper', 'json', 'trace-output', 'dictdumper:JSON'),
)

MODULE_VARIANTS = ('noop', 'override', 'override-same-name', 'restore-by-name')
METHOD_VARIANTS = ('noop', 'override')
ASPECTS = ('dispatch', 'names')


def _code(spec: 'str | int') -> 'Any':
    if isinstance(spec, str) and ':' in spec:
        module, _, rest = spec.partition(':')
        enum, _, member = rest.partition('.')
        return getattr(getattr(importlib.import_module(module), enum), member)
    return spec


###############################################################################
# Snapshots.
###############################################################################

def _tables() -> 'dict[str, dict[Any, Any]]':
    """Every registry a public registrar writes, by name, as live objects."""
    from pcapkit.foundation.extraction import Extractor
    from pcapkit.foundation.traceflow import TraceFlow
    from pcapkit.protocols.protocol import ProtocolBase

    tables = {'names': ProtocolBase.__registry__}  # type: dict[str, dict[Any, Any]]
    for label, path in DISPATCH.items():
        tables[f'{label}.__proto__'] = resolve(path).__proto__
    for registrar in METHOD_REGISTRARS:
        proto = resolve(registrar.proto)
        tables[f'{proto.__name__}.{registrar.table}'] = getattr(proto, registrar.table)
        schema = resolve(registrar.schema)
        registry = getattr(schema, 'registry', None)
        if registry is not None and all(isinstance(value, dict) for value in registry.values()):
            tables[f'{schema.__name__}.registry'] = registry
            for namespace, table in registry.items():
                tables[f'{schema.__name__}.registry[{namespace}]'] = table
        else:
            tables[f'{schema.__module__}.{schema.__name__}.__enum__'] = schema.__enum__
    # LLC's paired flags are written with its __proto__ entries (#2936).
    tables['LLC.__paired__'] = resolve(DISPATCH['LLC']).__paired__
    tables['Extractor.__engine__'] = Extractor.__engine__
    tables['Extractor.__reassembly__'] = Extractor.__reassembly__
    tables['Extractor.__traceflow__'] = Extractor.__traceflow__
    tables['Extractor.__output__'] = Extractor.__output__
    tables['TraceFlow.__output__'] = TraceFlow.__output__
    return tables


def _snapshot() -> 'dict[str, dict[Any, Any]]':
    return {name: dict(table) for name, table in _tables().items()}


def _restore(snapshot: 'dict[str, dict[Any, Any]]') -> None:
    tables = _tables()
    for name, copy in snapshot.items():
        tables[name].clear()
        tables[name].update(copy)


def _same(one: 'Any', two: 'Any') -> 'bool':
    if one is two:
        return True
    if isinstance(one, tuple) and isinstance(two, tuple):
        return len(one) == len(two) and all(_same(a, b) for a, b in zip(one, two))
    return isinstance(one, (str, int)) and type(one) is type(two) and one == two


def _diff(before: 'dict[str, dict[Any, Any]]', aspect: 'str') -> 'list[str]':
    out = []
    for name, table in _tables().items():
        if (name == 'names') != (aspect == 'names'):
            continue
        old = before[name]
        for key in sorted(set(old) | set(table), key=repr):
            if key not in table:
                out.append(f'{name}[{key!r}] removed')
            elif key not in old:
                out.append(f'{name}[{key!r}] added {table[key]!r}')
            elif not _same(table[key], old[key]):
                out.append(f'{name}[{key!r}] {old[key]!r} -> {table[key]!r}')
    return out


###############################################################################
# Cases.
###############################################################################

def _shipped(registrar: 'ModuleRegistrar', code: 'Any') -> 'Any':
    from pcapkit.foundation.extraction import Extractor
    from pcapkit.foundation.traceflow import TraceFlow

    if registrar.source in DISPATCH:
        return resolve(DISPATCH[registrar.source]).__proto__[code]
    return {
        'engine': Extractor.__engine__, 'reassembly': Extractor.__reassembly__,
        'traceflow': Extractor.__traceflow__, 'output': Extractor.__output__,
        'trace-output': TraceFlow.__output__,
    }[registrar.source][code]


def _module_steps(registrar: 'ModuleRegistrar', variant: 'str') -> 'list[Callable[[], None]]':
    """The calls one module-registrar case makes, in order."""
    from pcapkit.corekit.module import ModuleDescriptor
    from pcapkit.foundation import registry

    register = getattr(registry, registrar.name)
    code = _code(registrar.code)
    shipped = _shipped(registrar, code)
    kwargs = {}  # type: dict[str, Any]
    if registrar.source in ('output', 'trace-output'):
        shipped, extension = shipped
        kwargs = {'ext': extension}
    descriptor = shipped if isinstance(shipped, ModuleDescriptor) else None
    target = descriptor.klass if descriptor is not None else shipped
    base = resolve(registrar.base)
    name = target.__name__ if variant == 'override-same-name' else 'RoundTripCustom'
    custom = type(name, (base,), {'__module__': __name__})
    kwargs.update(registrar.extra)

    def call(entry: 'Any') -> 'Callable[[], None]':
        return lambda: register(code, entry, **kwargs)

    if variant == 'noop':
        return [call(shipped)]
    if variant == 'restore-by-name':
        module, klass = ((descriptor.module, descriptor.name) if descriptor is not None
                         else (target.__module__, target.__name__))
        return [call(custom), call(ModuleDescriptor(module, klass))]
    return [call(custom), call(shipped)]


def _member(code: 'str') -> 'str':
    """A code's label: the member name of its ``module:Enum.member`` path."""
    return code.rpartition('.')[2]


def _method_steps(registrar: 'MethodRegistrar', code_path: 'str', variant: 'str') -> 'list[Callable[[], None]]':
    from pcapkit.foundation import registry

    register = getattr(registry, registrar.name)
    proto, schema = resolve(registrar.proto), resolve(registrar.schema)
    code = _code(code_path)
    key = code
    if registrar.name == 'register_pcapng_option':
        from pcapkit.protocols.misc.pcapng.protocol import _option_key
        key = _option_key(code)
        namespace = code.name.split('_')[0]
        shipped_schema = schema.registry[namespace][code]
    else:
        shipped_schema = schema.__enum__[code]
    shipped = getattr(proto, registrar.table)[key]
    if variant == 'noop':
        return [lambda: register(code, shipped, schema=shipped_schema)]

    def parser(*args: 'Any', **kwargs: 'Any') -> 'Any':
        raise NotImplementedError

    custom_schema = type('RoundTripCustom', (schema,), {'__module__': __name__})
    return [lambda: register(code, (parser, parser), schema=custom_schema),
            lambda: register(code, shipped, schema=shipped_schema)]


def _labels() -> 'list[str]':
    labels = []
    for module in MODULE_REGISTRARS:
        labels.extend(f'{module.name}/{variant}/{aspect}' for variant in MODULE_VARIANTS
                      for aspect in ASPECTS)
    for method in METHOD_REGISTRARS:
        for code in method.codes:
            labels.extend(f'{method.name}:{_member(code)}/{variant}/{aspect}' for variant in METHOD_VARIANTS
                          for aspect in ASPECTS)
    labels.extend(f'register_protocol/HTTP/{aspect}' for aspect in ASPECTS)
    return labels


def _steps(label: 'str') -> 'list[Callable[[], None]]':
    head, variant, _ = label.split('/')
    if head == 'register_protocol':
        from pcapkit.foundation.registry import register_protocol
        from pcapkit.protocols.application.application import Application
        from pcapkit.protocols.protocol import ProtocolBase

        shipped = ProtocolBase.get_protocol('HTTP')
        # No shipped class shares HTTP's name since #2529, so a user class named
        # like it displaces the entry; it is abstract, so defining it names nothing.
        custom = type('HTTP', (Application,), {'__module__': __name__})
        return [lambda: register_protocol(custom), lambda: register_protocol(shipped)]
    name, _, member = head.partition(':')
    for module in MODULE_REGISTRARS:
        if module.name == name:
            return _module_steps(module, variant)
    for method in METHOD_REGISTRARS:
        if method.name == name:
            code, = (code for code in method.codes if _member(code) == member)
            return _method_steps(method, code, variant)
    raise AssertionError(label)


def run_case(label: 'str') -> 'Outcome':
    """Snapshot, run the case's calls, compare one aspect, and put everything back."""
    aspect = label.rpartition('/')[2]
    before = _snapshot()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            try:
                for step in _steps(label):
                    step()
            except Exception as exc:  # pylint: disable=broad-except
                return Outcome('RAISED', f'{type(exc).__name__}: {exc}')
        diff = _diff(before, aspect)
    finally:
        _restore(before)
    if diff:
        return Outcome('CHANGED', '; '.join(diff))
    return Outcome('OK')


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class TestRegistrySymmetry(harness.RoundTripBase):
    """Override then restore leaves every registry exactly as shipped."""

    STATUSES = ('RAISED', 'CHANGED')
    KNOWN_FAILURES = ()  # type: tuple[Gap, ...]

    def setUp(self) -> None:
        super().setUp()
        # Round-trips Extractor's registries against their shipped descriptors, which an
        # extraction on the shared import resolves in place; a private import, put back
        # on restore, starts them as shipped.
        reimport_once_per_class(self, restore=True)

    def labels(self) -> 'list[str]':
        return _labels()

    def outcome(self, label: 'str') -> 'Outcome':
        return run_case(label)

    def test_every_public_registrar_is_covered_or_excused(self) -> None:
        """A registrar added tomorrow needs a case, or a reason it has none."""
        from pcapkit.foundation import registry

        covered = {r.name for r in MODULE_REGISTRARS} | {r.name for r in METHOD_REGISTRARS}
        excused = {
            'register_protocol': 'covered by the register_protocol/HTTP case',
            'register_protocol_code': 'funnels into ProtocolBase.register, as register_tcp does',
            'register_reassembly_callback': 'append-only, nothing to undo with',
            'register_traceflow_callback': 'append-only, nothing to undo with',
            'register_dhcp_option': 'no schema argument; override and restore are in test_dhcp_unit',
            'register_dhcpv6_option': 'no schema argument; override and restore are in test_dhcpv6_unit',
            'register_dns_option': 'no schema argument; override and restore are in test_dns_unit',
            'register_dns_rdata': 'no schema argument; override and restore are in test_dns_unit',
            'register_tls_handshake': 'no schema argument; override and restore are in '
                                      'test_tls_handshake_bodies_2969_unit',
            'register_icmp_type': 'no schema argument; override and restore are in test_icmp_type_registrar_unit',
            'register_icmp_mobility': 'no schema argument; override and restore are in '
                                      'test_icmp_type_registrar_unit',
            'register_eap_type': 'no schema argument; override and restore are in test_eap_unit',
            'register_radius_attribute': 'no schema argument; override and restore are in test_radius_unit',
            'register_bgp_message': 'no schema argument; override and restore are in test_bgp_unit',
            'register_bgp_capability': 'no schema argument; override and restore are in test_bgp_unit',
            'register_bgp_attribute': 'no schema argument; override and restore are in test_bgp_unit',
            'register_rsvp_message': 'no schema argument; override and restore are in test_rsvp_unit',
            'register_rsvp_object': 'no schema argument; override and restore are in test_rsvp_unit',
            'register_ieee802_11_management': 'no schema argument; override and restore are in '
                                              'test_ieee802_11_management_2975_unit',
            'register_ieee802_11_element': 'no schema argument; override and restore are in '
                                           'test_ieee802_11_management_2975_unit',
            'register_ieee802_11_extension': 'no schema argument; override and restore are in '
                                             'test_ieee802_11_management_2975_unit',
            'register_mh_multicast': 'not a __proto__ map; override and restore are in '
                                     'test_mh_payload_registry_2937_unit',
            'register_mh_selector': 'not a __proto__ map; override and restore are in '
                                    'test_mh_payload_registry_2937_unit',
            'register_udp_dstport': 'not a __proto__ map; override and restore are in '
                                    'test_udp_dstport_3763_unit',
            'register_ipx': 'IPX.__proto__ ships no entry, so an override has nothing to be restored to',
            'register_netlink': 'Netlink.__proto__ ships no entry, so there is none to restore',
            'register_snap_pid': 'not a __proto__ map; override and restore are in '
                                 'test_snap_cdp_3546_unit',
            'register_dccp': 'DCCP.__proto__ ships no entry, so there is none to restore',
            'register_engine_reassembly': 'takes an adapter, not a class; override and restore are in '
                                          'test_foundation.test_engine_reassembly_wrapper',
            'register_engine_traceflow': 'takes an adapter, not a class; override and restore are in '
                                         'test_foundation.test_engine_traceflow_wrapper',
        }
        self.assertEqual(sorted(set(registry.__all__) - covered - set(excused)), [])
        self.assertEqual(sorted((covered | set(excused)) - set(registry.__all__)), [])

    def test_case_leaves_registries_as_found(self) -> None:
        """The harness's own restore puts back what each case changed."""
        before = _snapshot()
        for label in self.labels()[:8]:
            run_case(label)
        self.assertEqual(_diff(before, 'dispatch') + _diff(before, 'names'), [])


if __name__ == '__main__':
    unittest.main()
