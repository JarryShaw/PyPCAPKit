# -*- coding: utf-8 -*-
"""The ``bgp-message``, ``bgp-capability`` and ``bgp-attribute`` families: BGP-4
messages, capabilities and path attributes (#2981).

Each ``bgp-message`` case is one message of its Type, built by its
``_make_msg_*``; each ``bgp-capability`` case is one capability in the
Capabilities parameter of an OPEN, built by its ``_make_cap_*``; and each
``bgp-attribute`` case is one path attribute of an UPDATE, built by its
``_make_attr_*``, the MP_REACH_NLRI case after the ORIGIN and AS_PATH an UPDATE
carrying it carries too (RFC 4760, section 3).

No capture is written: the ``tcp`` envelope is addressed to port 80, which
dispatches to HTTP rather than BGPv4.

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: The fields of the OPEN each ``bgp-capability`` case is carried in.
OPEN = {'my_as': 65001, 'hold_time': 180, 'bgp_identifier': 0xC0000201}  # type: dict[str, Any]


def _bgp_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4(octets, len(octets))


def _bgp_message_registry() -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.__message__


def _bgp_message_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.bgp.message_type import MessageType as Enum_MessageType
    return {
        Enum_MessageType.OPEN: dict(OPEN),
        Enum_MessageType.NOTIFICATION: {'code': 6, 'subcode': 2},
        Enum_MessageType.ROUTE_REFRESH: {'afi': 2, 'safi': 1},
    }


def _bgp_message_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.from_fields(type=code, message=dict(kwargs))


def _bgp_message_extract(parsed: 'Any') -> 'Any':
    return parsed.info.type, parsed.info.message


def _bgp_message_rebuild(message: 'Any') -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    type_, body = message
    return BGPv4.from_fields(type=type_, message=body)


def _bgp_capability_registry() -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.__capability__


def _bgp_capability_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.bgp.capability import Capability as Enum_Capability
    return {
        Enum_Capability.Multiprotocol_Extensions_for_BGP_4: {'afi': 2, 'safi': 1},
        Enum_Capability.Graceful_Restart_Capability: {'restart_time': 120,
                                                      'families': ({'afi': 1, 'safi': 1, 'flags': 0x80},)},
        Enum_Capability.Support_for_4_octet_AS_number_capability: {'asn': 4200000000},
        Enum_Capability.ADD_PATH_Capability: {'families': ({'afi': 1, 'safi': 1, 'send_receive': 3},)},
    }


def _bgp_capability_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _bgp_open(({'type': 2, 'value': ({'code': code, 'value': dict(kwargs)},)},))


def _bgp_open(parameters: 'Any') -> 'Any':
    """An OPEN carrying ``parameters``."""
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.from_fields(type=1, message={**OPEN, 'parameters': parameters})


def _bgp_capability_extract(parsed: 'Any') -> 'Any':
    return parsed.info.message.parameters


def _bgp_attribute_registry() -> 'Any':
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.__attribute__


def _bgp_attribute_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute
    return {
        Enum_PathAttribute.AS_PATH: {'segments': ({'asns': (65001, 65002)},)},
        Enum_PathAttribute.NEXT_HOP: {'address': '192.0.2.1'},
        Enum_PathAttribute.MULTI_EXIT_DISC: {'value': 100},
        Enum_PathAttribute.LOCAL_PREF: {'value': 200},
        Enum_PathAttribute.AGGREGATOR: {'asn': 65001, 'address': '192.0.2.1'},
        Enum_PathAttribute.COMMUNITIES: {'communities': (0xFDE90064,)},
        Enum_PathAttribute.ORIGINATOR_ID: {'value': 0xC0000201},
        Enum_PathAttribute.CLUSTER_LIST: {'cluster_ids': (0xC0000202,)},
        Enum_PathAttribute.MP_REACH_NLRI: {'afi': 2, 'safi': 1, 'next_hop': '2001:db8::1',
                                           'nlri': ({'prefix': '2001:db8:1::/48'},)},
        Enum_PathAttribute.MP_UNREACH_NLRI: {'afi': 2, 'safi': 1,
                                             'withdrawn_routes': ({'prefix': '2001:db8:2::/48'},)},
        Enum_PathAttribute.EXTENDED_COMMUNITIES: {'communities': (bytes.fromhex('0002fde900000064'),)},
        Enum_PathAttribute.AS4_PATH: {'segments': ({'asns': (4200000000,)},)},
        Enum_PathAttribute.AS4_AGGREGATOR: {'asn': 4200000000, 'address': '192.0.2.1'},
        Enum_PathAttribute.LARGE_COMMUNITY: {'communities': ({'global_administrator': 4200000000,
                                                              'local_data_1': 1, 'local_data_2': 2},)},
        Enum_PathAttribute.Only_to_Customer: {'value': 65001},
    }


def _bgp_attribute_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.const.bgp.path_attribute import PathAttribute as Enum_PathAttribute

    attribute = {'type': code, 'value': dict(kwargs)}
    if code == Enum_PathAttribute.MP_REACH_NLRI:
        return _bgp_update(({'type': Enum_PathAttribute.ORIGIN, 'value': {}},
                            {'type': Enum_PathAttribute.AS_PATH, 'value': {}}, attribute))
    return _bgp_update((attribute,))


def _bgp_update(attributes: 'Any') -> 'Any':
    """An UPDATE carrying ``attributes``, and no NLRI."""
    from pcapkit.protocols.application.bgpv4.protocol import BGPv4
    return BGPv4.from_fields(type=2, message={'path_attributes': attributes})


def _bgp_attribute_extract(parsed: 'Any') -> 'Any':
    return parsed.info.message.path_attributes


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('bgp-message', _bgp_message_registry, _bgp_message_overrides,
                     _bgp_message_build, _bgp_parse, _bgp_message_extract,
                     _bgp_message_rebuild, capture=None, envelope=None),
    generator.Family('bgp-capability', _bgp_capability_registry, _bgp_capability_overrides,
                     _bgp_capability_build, _bgp_parse, _bgp_capability_extract,
                     _bgp_open, capture=None, envelope=None),
    generator.Family('bgp-attribute', _bgp_attribute_registry, _bgp_attribute_overrides,
                     _bgp_attribute_build, _bgp_parse, _bgp_attribute_extract,
                     _bgp_update, capture=None, envelope=None),
)
