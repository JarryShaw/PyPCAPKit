# -*- coding: utf-8 -*-
"""The ``ieee802_11-*`` families: the Management frame bodies and elements of IEEE 802.11 (#2975).

``ieee802_11-management`` cases are one Management frame subtype each, built
as a frame whose body its ``_make_mgmt_*`` builds from keyword arguments, then
rebuilt from the body its parse decoded. ``ieee802_11-element`` and
``ieee802_11-extension`` cases are one element each, by Element ID or by
Element ID Extension under Element ID 255, carried in a Probe Request, whose
body is nothing but elements, and rebuilt from the elements its parse read.
No capture is written.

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

#: The Management frame subtype of a Probe Request, which carries the elements.
PROBE_REQUEST = 4

#: The Element ID announcing an Element ID Extension.
ELEMENT_ID_EXTENSION = 255


def _ieee802_11_frame(subtype: 'Any', body: 'Any') -> 'Any':
    from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11

    return IEEE802_11.from_fields(type=0, subtype=subtype, addr1='ff:ff:ff:ff:ff:ff',
                                  addr2='00:11:22:33:44:55', addr3='00:11:22:33:44:55', body=body)


def _ieee802_11_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
    return IEEE802_11(octets, len(octets))


def _ieee802_11_management_registry() -> 'Any':
    from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
    return IEEE802_11.__management__


def _ieee802_11_management_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.ieee802_11.management_subtype import ManagementSubtype as Enum_ManagementSubtype

    ssid = {'id': 0, 'data': {'ssid': b'pypcapkit'}}
    rates = {'id': 1, 'data': {'rates': [{'basic': True, 'value': 2}, {'basic': False, 'value': 12}]}}
    # Fixed fields as IEEE 802.11-2020 section 9.3.3 lays them out: an ESS with
    # Privacy set (capability 0x0011), a listen interval of 10, a beacon interval
    # of 100 TU, AID 1, reason 3 (STA leaving) and Open System authentication.
    return {
        Enum_ManagementSubtype.Association_Request: {'capability': 0x0011, 'listen_interval': 10,
                                                     'elements': [ssid, rates]},
        Enum_ManagementSubtype.Association_Response: {'capability': 0x0011, 'status_code': 0, 'aid': 0xC001,
                                                      'elements': [rates]},
        Enum_ManagementSubtype.Reassociation_Request: {'capability': 0x0011, 'listen_interval': 10,
                                                       'current_ap': '00:11:22:33:44:66', 'elements': [ssid]},
        Enum_ManagementSubtype.Reassociation_Response: {'capability': 0x0011, 'status_code': 0, 'aid': 0xC002,
                                                        'elements': [rates]},
        Enum_ManagementSubtype.Probe_Request: {'elements': [ssid, rates]},
        Enum_ManagementSubtype.Probe_Response: {'timestamp': 0x0102030405060708, 'beacon_interval': 100,
                                                'capability': 0x0011, 'elements': [ssid]},
        Enum_ManagementSubtype.Beacon: {'timestamp': 0x0102030405060708, 'beacon_interval': 100,
                                        'capability': 0x0011, 'elements': [ssid, rates]},
        Enum_ManagementSubtype.Disassociation: {'reason_code': 3},
        Enum_ManagementSubtype.Authentication: {'algorithm': 0, 'sequence': 1, 'status_code': 0},
        Enum_ManagementSubtype.Deauthentication: {'reason_code': 3},
    }


def _ieee802_11_management_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _ieee802_11_frame(code, dict(kwargs))


def _ieee802_11_management_extract(parsed: 'Any') -> 'Any':
    return parsed.info.frame_control.subtype, parsed.info.get('body')


def _ieee802_11_management_rebuild(collection: 'Any') -> 'Any':
    subtype, body = collection
    return _ieee802_11_frame(subtype, body)


def _ieee802_11_element_registry() -> 'Any':
    from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
    return IEEE802_11.__element__


def _ieee802_11_element_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.ieee802_11.element_id import ElementID as Enum_ElementID

    # Element data as IEEE 802.11-2020 section 9.4.2 lays it out: rates of 1, 2,
    # 5.5 and 11 Mb/s, channel 6, a DTIM beacon with AID 1 buffered, the
    # 2.4 GHz band of the US, and a WPA2-PSK RSNE with CCMP.
    ccmp = {'oui': b'\x00\x0f\xac', 'type': 4}
    return {
        Enum_ElementID.SSID: {'ssid': b'pypcapkit'},
        Enum_ElementID.Supported_Rates: {'rates': [{'basic': True, 'value': 2}, {'basic': True, 'value': 4},
                                                   {'basic': False, 'value': 11}, {'basic': False, 'value': 22}]},
        Enum_ElementID.DS_Parameter_Set: {'current_channel': 6},
        Enum_ElementID.TIM: {'dtim_count': 0, 'dtim_period': 1, 'traffic_indicator': True, 'bitmap_offset': 0,
                             'partial_virtual_bitmap': b'\x02'},
        Enum_ElementID.Country: {'country': b'US ', 'triplets': [{'first_channel': 1, 'number_of_channels': 11,
                                                                  'max_tx_power': 30}]},
        Enum_ElementID.HT_Capabilities: {'capability_information': 0x016E, 'ampdu_parameters': 0x17,
                                         'supported_mcs_set': b'\xff' + bytes(15)},
        Enum_ElementID.Robust_Security_Network: {'version': 1, 'group_data_cipher': ccmp,
                                                 'pairwise_ciphers': [ccmp],
                                                 'akm_suites': [{'oui': b'\x00\x0f\xac', 'type': 2}],
                                                 'rsn_capabilities': 0x000C},
        Enum_ElementID.Extended_supported_rates: {'rates': [{'basic': False, 'value': 48},
                                                            {'basic': False, 'value': 72}]},
        Enum_ElementID.HT_Operation: {'primary_channel': 6, 'information': 0x0004, 'basic_mcs_set': bytes(16)},
        Enum_ElementID.VHT_Capabilities: {'information': 0x0F8059B2, 'mcs_nss_set': 0xFFFA0000FFFA},
        Enum_ElementID.VHT_Operation: {'channel_width': 1, 'ccfs0': 42, 'ccfs1': 0, 'basic_mcs_nss_set': 0xFFFC},
        Enum_ElementID.Vendor_specific: {'oui': b'\x00\x50\xf2', 'data': b'\x02\x01\x01\x00'},
    }


def _ieee802_11_element_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _ieee802_11_frame(PROBE_REQUEST, {'elements': [{'id': code, 'data': dict(kwargs)}]})


def _ieee802_11_elements_extract(parsed: 'Any') -> 'Any':
    return parsed.info.body.elements


def _ieee802_11_elements_rebuild(collection: 'Any') -> 'Any':
    return _ieee802_11_frame(PROBE_REQUEST, {'elements': collection})


def _ieee802_11_extension_registry() -> 'Any':
    from pcapkit.protocols.link.ieee802_11.protocol import IEEE802_11
    return IEEE802_11.__extension__


def _ieee802_11_extension_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.ieee802_11.element_id_extension import ElementIDExtension as Enum_ElementIDExtension

    # IEEE 802.11ax-2021 sections 9.4.2.248 and 9.4.2.249: an HE STA with
    # 80 MHz in 5 GHz and HE-MCS 0-11 for one spatial stream, and an HE BSS of
    # color 1 with its VHT Operation Information present.
    return {
        Enum_ElementIDExtension.HE_Capabilities: {'mac_capabilities': 0x0000000A0801, 'phy_capabilities': 0x04,
                                                  'mcs_nss_set': b'\xfa\xff\xfa\xff'},
        Enum_ElementIDExtension.HE_Operation: {'parameters': 0x004000, 'bss_color_information': 0x01,
                                               'basic_mcs_nss_set': 0xFFFC,
                                               'vht_operation_information': b'\x01\x2a\x00'},
    }


def _ieee802_11_extension_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _ieee802_11_frame(PROBE_REQUEST, {'elements': [{'id': ELEMENT_ID_EXTENSION, 'extension': code,
                                                           'data': dict(kwargs)}]})


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('ieee802_11-management', _ieee802_11_management_registry, _ieee802_11_management_overrides,
                     _ieee802_11_management_build, _ieee802_11_parse, _ieee802_11_management_extract,
                     _ieee802_11_management_rebuild, capture=None, envelope=None),
    generator.Family('ieee802_11-element', _ieee802_11_element_registry, _ieee802_11_element_overrides,
                     _ieee802_11_element_build, _ieee802_11_parse, _ieee802_11_elements_extract,
                     _ieee802_11_elements_rebuild, capture=None, envelope=None),
    generator.Family('ieee802_11-extension', _ieee802_11_extension_registry, _ieee802_11_extension_overrides,
                     _ieee802_11_extension_build, _ieee802_11_parse, _ieee802_11_elements_extract,
                     _ieee802_11_elements_rebuild, capture=None, envelope=None),
)
