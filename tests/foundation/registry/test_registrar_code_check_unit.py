# -*- coding: utf-8 -*-
"""A registrar handed a ``code`` outside its enum changes nothing. C.f. #2186 and #2224.

The registrars keyed on an enum code log ``code.name`` once the registration is
done, so without a check an ``int`` or :obj:`None` fails there with
:exc:`AttributeError` after the protocol's table has been written. Each
registrar rejects such a ``code``
with :exc:`~pcapkit.utilities.exceptions.RegistryError` before it touches
anything.

Every case snapshots each registry the registrars here write -- the dispatch and
method tables, the schema tables, ``ProtocolBase.__registry__`` and the
name leases -- calls the registrar with an otherwise valid argument list, and
compares every registry with the snapshot. The registrars that take a plain
``int`` (``NUMBER_REGISTRARS``) accept the ``int``, but still reject
:obj:`None` and a :class:`str`. Those keyed by no enum at all
(``INT_ONLY_REGISTRARS``, ``INT_METHOD_REGISTRARS``) take nothing but an ``int``
(#2510, #2511).

Every registrar, those included, also rejects a member of an enum other
than the one it is typed on (#2224). The registry enums compare equal to their
values, so such a member keys the entry of the registrar's own member of that
value: without the check, ``register_linktype(TransType.ICMP, ...)`` replaces
``Frame.__proto__[LinkType.ETHERNET]``. Each wrong-enum case picks a member
equal to one of the registrar's own where the value types allow, so the check
has to be on the type.

"""

from __future__ import annotations

import importlib
import importlib.util
import unittest
import warnings

#: Test tier (#1958): a pure-Python guard sweep over the registrars.
__tier__ = 'LATEST'

HAS_RUNTIME = all(importlib.util.find_spec(name) is not None
                  for name in ('tbtrim', 'aenum', 'chardet', 'dictdumper'))

#: Registrars keyed on an enum code and given a parser method, with the protocol
#: and schema classes holding the tables they write.
METHOD_REGISTRARS = (
    ('register_ipv4_option', 'pcapkit.protocols.internet.ipv4.protocol:IPv4',
     'pcapkit.protocols.internet.ipv4.schema:Option'),
    ('register_hip_parameter', 'pcapkit.protocols.internet.hip.protocol:HIP',
     'pcapkit.protocols.internet.hip.schema:Parameter'),
    ('register_hopopt_option', 'pcapkit.protocols.internet.hopopt.protocol:HOPOPT',
     'pcapkit.protocols.internet.hopopt.schema:Option'),
    ('register_ipv6_opts_option', 'pcapkit.protocols.internet.ipv6_opts.protocol:IPv6_Opts',
     'pcapkit.protocols.internet.ipv6_opts.schema:Option'),
    ('register_ipv6_route_routing', 'pcapkit.protocols.internet.ipv6_route.protocol:IPv6_Route',
     'pcapkit.protocols.internet.ipv6_route.schema:RoutingType'),
    ('register_ipv6_route_srh_tlv', 'pcapkit.protocols.internet.ipv6_route.protocol:IPv6_Route',
     'pcapkit.protocols.internet.ipv6_route.schema:TLV'),
    ('register_mh_message', 'pcapkit.protocols.internet.mh.protocol:MH',
     'pcapkit.protocols.internet.mh.schema:Packet'),
    ('register_mh_option', 'pcapkit.protocols.internet.mh.protocol:MH',
     'pcapkit.protocols.internet.mh.schema:Option'),
    ('register_mh_extension', 'pcapkit.protocols.internet.mh.protocol:MH',
     'pcapkit.protocols.internet.mh.schema:CGAExtension'),
    ('register_tcp_option', 'pcapkit.protocols.transport.tcp.protocol:TCP',
     'pcapkit.protocols.transport.tcp.schema:Option'),
    ('register_tcp_mp_option', 'pcapkit.protocols.transport.tcp.protocol:TCP',
     'pcapkit.protocols.transport.tcp.schema:MPTCP'),
    ('register_sctp_chunk', 'pcapkit.protocols.transport.sctp.protocol:SCTP',
     'pcapkit.protocols.transport.sctp.schema:Chunk'),
    ('register_sctp_parameter', 'pcapkit.protocols.transport.sctp.protocol:SCTP',
     'pcapkit.protocols.transport.sctp.schema:Parameter'),
    ('register_sctp_cause', 'pcapkit.protocols.transport.sctp.protocol:SCTP',
     'pcapkit.protocols.transport.sctp.schema:ErrorCause'),
    ('register_dccp_option', 'pcapkit.protocols.transport.dccp.protocol:DCCP',
     'pcapkit.protocols.transport.dccp.schema:Option'),
    ('register_http_frame', 'pcapkit.protocols.application.httpv2.protocol:HTTPv2',
     'pcapkit.protocols.application.httpv2.schema:FrameType'),
    ('register_pcapng_block', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG',
     'pcapkit.protocols.misc.pcapng.schema:BlockType'),
    ('register_pcapng_option', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG',
     'pcapkit.protocols.misc.pcapng.schema:Option'),
    ('register_pcapng_record', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG',
     'pcapkit.protocols.misc.pcapng.schema:NameResolutionRecord'),
    ('register_pcapng_secrets', 'pcapkit.protocols.misc.pcapng.protocol:PCAPNG',
     'pcapkit.protocols.misc.pcapng.schema:DSBSecrets'),
    ('register_radiotap_field', 'pcapkit.protocols.link.radiotap.protocol:Radiotap',
     'pcapkit.protocols.link.radiotap.schema:RadiotapField'),
)

#: Registrars keyed on an enum code and given a protocol class, with the classes
#: whose ``__proto__`` they write.
MODULE_REGISTRARS = (
    ('register_linktype', ('pcapkit.protocols.misc.pcap.frame.protocol:Frame',
                           'pcapkit.protocols.misc.pcapng.protocol:PCAPNG')),
    ('register_pcap', ('pcapkit.protocols.misc.pcap.frame.protocol:Frame',)),
    ('register_pcapng', ('pcapkit.protocols.misc.pcapng.protocol:PCAPNG',)),
    ('register_ethertype', ('pcapkit.protocols.link.link:Link',)),
    ('register_arphrd', ('pcapkit.protocols.link.linux_sll.protocol:LinuxSLL',)),
    ('register_radiotap', ('pcapkit.protocols.link.radiotap.protocol:Radiotap',)),
    ('register_transtype', ('pcapkit.protocols.internet.internet:Internet',)),
)

#: Codes that are not enum members: the issue's ``int``, :obj:`None`, and a
#: :class:`str` (the PCAP-NG option codes are a string enum).
BAD_CODES = (250, None, '250')

#: The enum each registrar above is typed on, for the wrong-enum cases (#2224).
REGISTRAR_ENUMS = {
    'register_ipv4_option': 'pcapkit.const.ipv4.option_number:OptionNumber',
    'register_hip_parameter': 'pcapkit.const.hip.parameter:Parameter',
    'register_hopopt_option': 'pcapkit.const.ipv6.option:Option',
    'register_ipv6_opts_option': 'pcapkit.const.ipv6.option:Option',
    'register_ipv6_route_routing': 'pcapkit.const.ipv6.routing:Routing',
    'register_ipv6_route_srh_tlv': 'pcapkit.const.ipv6.srh_tlv:SRHTLV',
    'register_mh_message': 'pcapkit.const.mh.packet:Packet',
    'register_mh_option': 'pcapkit.const.mh.option:Option',
    'register_mh_extension': 'pcapkit.const.mh.cga_extension:CGAExtension',
    'register_tcp_option': 'pcapkit.const.tcp.option:Option',
    'register_tcp_mp_option': 'pcapkit.const.tcp.mp_tcp_option:MPTCPOption',
    'register_sctp_chunk': 'pcapkit.const.sctp.chunk:Chunk',
    'register_sctp_parameter': 'pcapkit.const.sctp.parameter:Parameter',
    'register_sctp_cause': 'pcapkit.const.sctp.cause_code:CauseCode',
    'register_dccp_option': 'pcapkit.const.dccp.option:Option',
    'register_http_frame': 'pcapkit.const.http.frame:Frame',
    'register_pcapng_block': 'pcapkit.const.pcapng.block_type:BlockType',
    'register_pcapng_option': 'pcapkit.const.pcapng.option_type:OptionType',
    'register_pcapng_record': 'pcapkit.const.pcapng.record_type:RecordType',
    'register_pcapng_secrets': 'pcapkit.const.pcapng.secrets_type:SecretsType',
    'register_radiotap_field': 'pcapkit.const.radiotap.field_type:FieldType',
    'register_linktype': 'pcapkit.const.reg.linktype:LinkType',
    'register_pcap': 'pcapkit.const.reg.linktype:LinkType',
    'register_pcapng': 'pcapkit.const.reg.linktype:LinkType',
    'register_ethertype': 'pcapkit.const.reg.ethertype:EtherType',
    'register_arphrd': 'pcapkit.const.linux.arphrd:ARPHRD',
    'register_radiotap': 'pcapkit.const.reg.linktype:LinkType',
    'register_transtype': 'pcapkit.const.reg.transtype:TransType',
}

#: Registrars that also take a plain ``int``: the port, PPID, packet type,
#: address family, NLPID, message type or label used, the classes whose
#: registries they write, and any keyword arguments they need.
NUMBER_REGISTRARS = (
    ('register_loopback', 2, ('pcapkit.protocols.link.loopback.protocol:Loopback',), {}),
    ('register_ipx', 17, ('pcapkit.protocols.internet.ipx.protocol:IPX',), {}),
    ('register_tcp', 80, ('pcapkit.protocols.transport.tcp.protocol:TCP',), {}),
    ('register_udp', 53, ('pcapkit.protocols.transport.udp.protocol:UDP',), {}),
    ('register_udp_dstport', 6635, ('pcapkit.protocols.transport.udp.protocol:UDP',), {}),
    ('register_sctp', 60, ('pcapkit.protocols.transport.sctp.protocol:SCTP',), {}),
    ('register_dccp', 5004, ('pcapkit.protocols.transport.dccp.protocol:DCCP',), {}),
    ('register_apptype', 80, ('pcapkit.protocols.transport.tcp.protocol:TCP',
                              'pcapkit.protocols.transport.udp.protocol:UDP'), {'transport': 'tcp'}),
    ('register_frad', 0xCC, ('pcapkit.protocols.link.frad.protocol:FRAD',), {}),
    ('register_netlink', 16, ('pcapkit.protocols.link.netlink.protocol:Netlink',), {}),
    ('register_mpls', 16, ('pcapkit.protocols.link.mpls.protocol:MPLS',), {}),
)

#: The registrars above whose registry no enum keys, so a plain ``int`` is the
#: only code they take (#2510, #2511).
INT_ONLY_REGISTRARS = ('register_loopback', 'register_frad', 'register_netlink')

#: Registrars given a parser method whose registry no enum keys either, with the
#: protocol and schema classes holding the tables they write (#2983).
INT_METHOD_REGISTRARS = (
    ('register_icmp_object', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
     'pcapkit.protocols.internet.icmp.schema:ExtensionObject'),
    ('register_icmp_mobility', 'pcapkit.protocols.internet.icmp.protocol:ICMP', None),
    ('register_icmp_card_option', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
     'pcapkit.protocols.internet.icmp.schema:CARDOption'),
    ('register_icmp_cxtp_message', 'pcapkit.protocols.internet.icmp.protocol:ICMP',
     'pcapkit.protocols.internet.icmp.schema:CXTPMessage'),
)


def resolve(path: 'str') -> 'type':
    module, _, name = path.partition(':')
    return getattr(importlib.import_module(module), name)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RegistrarCodeCheckTests(unittest.TestCase):
    def _registries(self, classes: 'tuple[type, ...]') -> 'dict[tuple[str, str], dict]':
        """Every dict-valued class attribute of ``classes``, plus the module-wide registries."""
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.protocols.protocol import ProtocolBase

        found = {('ProtocolBase', '__registry__'): ProtocolBase.__registry__,
                 ('registrars', '_CODE_LEASES'): reg_protocol._CODE_LEASES}
        for cls in classes:
            for attr, value in vars(cls).items():
                if isinstance(value, dict):
                    found[(cls.__qualname__, attr)] = value
        return found

    def _wrong_code(self, name: 'str') -> 'object':
        """A member of another enum, equal to one of ``name``'s own where the value types allow."""
        from pcapkit.const.pcapng.tls_key_label import TLSKeyLabel
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.const.reg.transtype import TransType

        kind = resolve(REGISTRAR_ENUMS[name])
        own = next(iter(kind))
        if kind is LinkType:
            # the issue's example: ICMP == 1 == LinkType.ETHERNET
            wrong, own = TransType.ICMP, LinkType.ETHERNET
        elif isinstance(own.value, int):
            wrong = LinkType(own.value)
        else:
            # the PCAP-NG option codes are a string enum, which no other enum equals
            return TLSKeyLabel.RSA
        self.assertNotIsInstance(wrong, kind)
        self.assertEqual(wrong, own)
        return wrong

    def _assert_rejected_unchanged(self, name: 'str', classes: 'tuple[type, ...]', *args: 'object',
                                   codes: 'tuple[object, ...]' = BAD_CODES, **kwargs: 'object') -> None:
        from pcapkit.foundation.registry import protocols as registrars
        from pcapkit.utilities.exceptions import RegistryError

        registries = self._registries(classes)
        for code in codes:
            with self.subTest(registrar=name, code=code):
                before = {key: dict(table) for key, table in registries.items()}
                try:
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        with self.assertRaises(RegistryError):
                            getattr(registrars, name)(code, *args, **kwargs)
                    after = {key: dict(table) for key, table in registries.items()}
                    for key, table in before.items():
                        self.assertEqual(after[key], table, f'{name}({code!r}) changed {key}')
                finally:
                    for key, table in before.items():
                        registries[key].clear()
                        registries[key].update(table)

    def test_method_registrars_reject_a_non_enum_code_before_registering(self) -> None:
        def parser(*args: 'object', **kwargs: 'object') -> None: ...

        for name, proto, schema in METHOD_REGISTRARS:
            proto_cls, schema_cls = resolve(proto), resolve(schema)
            self._assert_rejected_unchanged(name, (proto_cls, schema_cls),
                                            (parser, parser), schema=schema_cls)

    def test_module_registrars_reject_a_non_enum_code_before_registering(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, targets in MODULE_REGISTRARS:
            self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw)

    def test_method_registrars_reject_a_member_of_another_enum(self) -> None:
        def parser(*args: 'object', **kwargs: 'object') -> None: ...

        for name, proto, schema in METHOD_REGISTRARS:
            proto_cls, schema_cls = resolve(proto), resolve(schema)
            self._assert_rejected_unchanged(name, (proto_cls, schema_cls), (parser, parser),
                                            codes=(self._wrong_code(name),), schema=schema_cls)

    def test_module_registrars_reject_a_member_of_another_enum(self) -> None:
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, targets in MODULE_REGISTRARS:
            self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw,
                                            codes=(self._wrong_code(name),))

    def test_number_registrars_reject_none_and_a_str(self) -> None:
        """Accepting an ``int`` lets in neither :obj:`None` nor its digits as a :class:`str` (#2511)."""
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, number, targets, extra in NUMBER_REGISTRARS:
            self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw, **extra,
                                            codes=(None, str(number)))

    def test_number_registrars_reject_a_member_of_another_enum(self) -> None:
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.protocols.misc.raw.protocol import Raw

        for name, number, targets, extra in NUMBER_REGISTRARS:
            # an IntEnum member is an int, so accepting an int must not let it in
            wrong = LinkType(number)
            self.assertIsInstance(wrong, int)
            self.assertEqual(wrong, number)
            self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw, **extra,
                                            codes=(wrong,))

    def test_number_registrars_reject_a_bool(self) -> None:
        """A :class:`bool` is an :class:`int` subclass, but never a port or PPID (#2269)."""
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.foundation.registry.protocols import transport as reg_transport
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.utilities.exceptions import RegistryError

        for name, _, targets, extra in NUMBER_REGISTRARS:
            self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw, **extra,
                                            codes=(True, False))
        with self.assertRaisesRegex(RegistryError, r'^TCP: code must be an int or a member of AppType, not True$'):
            reg_protocol._check_code(True, reg_transport.Enum_AppType, TCP, number=True)

    def test_int_only_registrars_reject_anything_but_an_int(self) -> None:
        """No enum keys Loopback's, FRAD's or Netlink's registry, so only a plain
        ``int`` is a code (#2510, #2511).

        ``_check_code`` with ``kind=None`` is the check, so its message keeps the
        shape the enum-typed ones have.
        """
        from pcapkit.const.linux.arphrd import ARPHRD
        from pcapkit.const.reg.transtype import TransType
        from pcapkit.foundation.registry.protocols import protocol as reg_protocol
        from pcapkit.protocols.link.frad.protocol import FRAD
        from pcapkit.protocols.link.loopback.protocol import Loopback
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import RegistryError

        for name, _, targets, extra in NUMBER_REGISTRARS:
            if name in INT_ONLY_REGISTRARS:
                self._assert_rejected_unchanged(name, tuple(map(resolve, targets)), Raw, **extra,
                                                codes=(None, '2', 2.0, TransType.IPv4, ARPHRD.FRAD))
        for code, message in ((None, 'None'), (True, 'True'),
                              (TransType.IPv4, 'a member of TransType: ')):
            with self.subTest(code=code):
                with self.assertRaisesRegex(RegistryError, rf'^Loopback: code must be an int, not {message}'):
                    reg_protocol._check_code(code, None, Loopback)
        reg_protocol._check_code(2, None, Loopback)
        with self.assertRaisesRegex(RegistryError, r'^FRAD: code must be an int, not None$'):
            reg_protocol._check_code(None, None, FRAD)
        with self.assertRaisesRegex(RegistryError,
                                    r'^FRAD: code must be an int, not a member of ARPHRD: '):
            reg_protocol._check_code(ARPHRD.FRAD, None, FRAD)

    def test_int_method_registrars_reject_anything_but_an_int(self) -> None:
        """No enum keys ICMP's extension object, mobility, CARD or CXTP registries (#2983)."""
        from pcapkit.const.icmp.type import Type
        from pcapkit.const.reg.transtype import TransType

        def parser(*args: 'object', **kwargs: 'object') -> None: ...

        for name, proto, schema in INT_METHOD_REGISTRARS:
            classes = (resolve(proto),) if schema is None else (resolve(proto), resolve(schema))
            extra = {} if schema is None else {'schema': resolve(schema)}
            self._assert_rejected_unchanged(name, classes, (parser, parser), **extra,
                                            codes=(None, '1', 1.0, True, False, TransType.IPv4, Type.Echo))

    def test_every_rejection_names_the_destination_registry(self) -> None:
        """The message says *whose* registry rejected the key (#2268).

        Each registrar hands
        :func:`~pcapkit.foundation.registry.protocols._check_code` the protocol
        class whose registry the key is destined for, and the shared message
        leads with its name -- several registrars are typed on the same enum, so
        the enum alone does not say which one refused. The class expected here is
        the first one listed above for that registrar, which for the two
        registrars writing into a pair of registries keyed alike
        (``register_linktype``, ``register_apptype``) is the one the check names.
        """
        from pcapkit.const.reg.linktype import LinkType
        from pcapkit.foundation.registry import protocols as registrars
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import RegistryError

        def parser(*args: 'object', **kwargs: 'object') -> None: ...

        cases = []  # type: list[tuple[str, str, object, tuple[object, ...], dict[str, object]]]
        for name, proto, schema in METHOD_REGISTRARS:
            cases.append((name, resolve(proto).__name__, self._wrong_code(name),
                          ((parser, parser),), {'schema': resolve(schema)}))
        for name, targets in MODULE_REGISTRARS:
            cases.append((name, resolve(targets[0]).__name__, self._wrong_code(name), (Raw,), {}))
        for name, number, targets, extra in NUMBER_REGISTRARS:
            # these take a plain int, so only a member of another enum is wrong
            cases.append((name, resolve(targets[0]).__name__, LinkType(number),
                          (Raw,), dict(extra)))
        for name, proto, schema in INT_METHOD_REGISTRARS:
            cases.append((name, resolve(proto).__name__, LinkType(1), ((parser, parser),),
                          {} if schema is None else {'schema': resolve(schema)}))

        for name, expected, code, args, kwargs in cases:
            with self.subTest(registrar=name):
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with self.assertRaisesRegex(RegistryError, rf'^{expected}: code must be '):
                        getattr(registrars, name)(code, *args, **kwargs)


if __name__ == '__main__':
    unittest.main()
