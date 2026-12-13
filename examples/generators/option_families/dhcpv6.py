# -*- coding: utf-8 -*-
"""The ``dhcpv6-option`` family: DHCPv6 options (#2973).

Each case is one option in a Solicit, after its Client Identifier option, built by
its ``_make_opt_*`` from keyword arguments. No capture is written, since no
envelope carries a UDP datagram.

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

import importlib.util
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: An IA Address option, as the identity association cases carry it.
_IAADDR = {'code': 5, 'data': {'address': '2001:db8::1', 'preferred_lifetime': 7200, 'valid_lifetime': 10800}}

#: An IA Prefix option, as the prefix delegation case carries it.
_IAPREFIX = {'code': 26, 'data': {'preferred_lifetime': 7200, 'valid_lifetime': 10800, 'prefix_length': 56,
                                  'prefix': '2001:db8:100::'}}

#: An S46 Port Parameters option, as the S46 Rule and IPv4/IPv6 Address Binding
#: cases carry it.
_PORTPARAMS = {'code': 93, 'data': {'offset': 6, 'psid_len': 8, 'psid': 0x3400}}

#: An S46 Rule option, as the softwire container cases carry it.
_S46_RULE = {'code': 89, 'data': {'f': True, 'ea_len': 16, 'prefix4_len': 24, 'ipv4_prefix': '192.0.2.0',
                                  'prefix6_len': 40, 'ipv6_prefix': '2001:db8::', 'options': (_PORTPARAMS,)}}

#: An S46 BR option, as the MAP-E and Lightweight 4over6 container cases carry it.
_S46_BR = {'code': 90, 'data': {'address': '2001:db8::1'}}

#: The arguments each decoder's options are built with, by the name
#: ``DHCPv6.__option__`` maps their codes to.
_ARGUMENTS = {
    'duid': {'type': 3, 'hardware': 1, 'address': '00:11:22:33:44:55'},
    'ia_na': {'iaid': 1, 't1': 3600, 't2': 5400, 'options': (_IAADDR,)},
    'ia_ta': {'iaid': 2, 'options': (_IAADDR,)},
    'iaaddr': _IAADDR['data'],
    'codes': {'codes': (23, 24)},
    'uint8': {'value': 255},
    'uint16': {'value': 100},
    'relay_msg': {'message': {'msg_type': 1, 'transaction_id': 0xA1B2,
                              'options': ({'code': 8, 'data': {'value': 0}},), 'remainder': b''}},
    'auth': {'protocol': 3, 'algorithm': 1, 'rdm': 0, 'replay': 1, 'info': {'type': 1, 'value': bytes(range(16))}},
    'address': {'address': '2001:db8::1'},
    'status_code': {'status': 0, 'message': 'all is well'},
    'empty': {},
    'user_class': {'classes': (b'office', b'lab')},
    'vendor_class': {'enterprise': 4491, 'classes': (b'docsis3.0',)},
    'vendor_opts': {'enterprise': 4491, 'options': ({'code': 1, 'data': b'\x01'},)},
    'identifier': {'identifier': b'eth0'},
    'msg_type': {'msg_type': 5},
    'domains': {'names': ('example.com.', 'sub.example.com.')},
    'addresses': {'addresses': ('2001:db8::1', '2001:db8::2')},
    'ia_pd': {'iaid': 3, 't1': 3600, 't2': 5400, 'options': (_IAPREFIX,)},
    'iaprefix': _IAPREFIX['data'],
    'domain': {'name': 'aftr.example.com.'},
    'uint32': {'value': 86400},
    'remote_id': {'enterprise': 4491, 'identifier': b'remote'},
    'client_fqdn': {'flags': {'s': True}, 'name': 'host.example.com.'},
    'text': {'text': 'EST5EDT4,M3.2.0/02:00,M11.1.0/02:00'},
    'url': {'text': 'http://[2001:db8::1]/boot.efi'},
    'arch_types': {'types': (7,)},
    'nii': {'type': 1, 'major': 3, 'minor': 10},
    'linklayer_addr': {'type': 1, 'address': '00:11:22:33:44:55'},
    'lq_query': {'query_type': 1, 'link_address': '2001:db8::', 'options': (_IAADDR,)},
    'client_data': {'options': ({'code': 46, 'data': {'value': 600}},)},
    'lq_relay_data': {'peer_address': '2001:db8::2',
                      'message': {'msg_type': 12, 'hop_count': 0, 'link_address': '2001:db8::',
                                  'peer_address': 'fe80::1', 'options': (), 'remainder': b''}},
    'ntp_server': {'suboptions': ({'code': 3, 'data': 'ntp.example.com.'},)},
    'mud_url': {'text': 'https://example.com/mud.json'},
    'binding_status': {'status': 1},
    'connect_flags': {'f': True},
    'dns_removal_info': {'options': ({'code': 117, 'data': {'name': 'host.example.com.'}},
                                     {'code': 119, 'data': {'f': True}})},
    'dns_flags': {'u': True, 'f': True},
    'protocol_version': {'major': 1, 'minor': 0},
    'reconfigure_data': {'time': 86400, 'key': bytes(range(16))},
    'relationship_name': {'text': 'failover-1'},
    'server_flags': {'c': True},
    'server_state': {'state': 2},
    'mip6_info': {'options': ({'code': 72, 'data': {'address': '2001:db8::1'}},)},
    'mos_addresses': {'suboptions': ({'code': 1, 'addresses': ('2001:db8::1',)},)},
    'mos_domains': {'suboptions': ({'code': 2, 'names': ('cs.example.com.',)},)},
    'mip6_hnp': {'prefix_length': 64, 'prefix': '2001:db8::'},
    'ani_att': {'att': 4},
    'ani_name': {'text': 'example-ssid'},
    'ani_bssid': {'bssid': '00:11:22:33:44:55'},
    'ia_ll': {'iaid': 4, 't1': 3600, 't2': 5400, 'options': ()},
    'lladdr': {'type': 1, 'address': '00:11:22:33:44:55', 'extra_addresses': 3, 'valid_lifetime': 3600},
    'dist_manager': {'transport': 1, 'name': 'dm.example.com.'},
    'ia_srv6_locator': {'iaid': 5, 't1': 3600, 't2': 5400, 'options': ()},
    'ialocator': {'preferred_lifetime': 7200, 'valid_lifetime': 10800, 'lb_len': 32, 'ln_len': 16,
                  'fun_len': 16, 'locator': '2001:db8:1::'},
    's46_rule': _S46_RULE['data'],
    's46_prefix': {'prefix6_len': 64, 'ipv6_prefix': '2001:db8:ffff::'},
    's46_v4v6bind': {'ipv4_address': '192.0.2.1', 'prefix6_len': 56, 'ipv6_prefix': '2001:db8:100::',
                     'options': (_PORTPARAMS,)},
    's46_portparams': _PORTPARAMS['data'],
    's46_container': {'options': (_S46_RULE, _S46_BR)},
    '4rd': {'options': ({'code': 98, 'data': {'prefix4_len': 0, 'prefix6_len': 80, 'ea_len': 32,
                                              'rule_ipv6_prefix': '2001:db8:0:0:300::'}},)},
    '4rd_map_rule': {'prefix4_len': 24, 'prefix6_len': 40, 'ea_len': 16, 'w': True, 'rule_ipv4_prefix': '192.0.2.0',
                     'rule_ipv6_prefix': '2001:db8::'},
    '4rd_non_map_rule': {'h': True, 't': True, 'traffic_class': 0x20, 'domain_pmtu': 1500},
    'geoconf_civic': {'what': 2, 'country_code': 'US',
                      'elements': ({'ca_type': 1, 'ca_value': 'CA'}, {'ca_type': 3, 'ca_value': 'San Francisco'})},
    'bootfile_param': {'parameters': ('-v', 'root=/dev/nfs')},
    'geolocation': {'lat_unc': 18, 'latitude': 37.75, 'long_unc': 18, 'longitude': -122.5, 'atype': 1, 'alt_unc': 3,
                    'altitude': 15.5, 'datum': 1},
    'rsoo': {'options': ({'code': 37, 'data': {'enterprise': 4491, 'identifier': b'remote'}},)},
    'pd_exclude': {'prefix_len': 64, 'subnet_id': b'\x40'},
    'vss': {'type': 0, 'information': 'vpn-blue'},
    'rdnss_selection': {'address': '2001:db8::53', 'prf': 1, 'names': ('example.com.',)},
    'krb_principal': {'name_type': 1, 'names': ('host', 'client.example.com')},
    'krb_realm': {'realm': 'EXAMPLE.COM'},
    # The octets of a DER Realm, which need no pycrate to write.
    'krb_kdc': {'priority': 10, 'weight': 20, 'transport_type': 2, 'port': 88, 'address': '2001:db8::88',
                'realm': b'\x1b\x0bEXAMPLE.COM'},
    'radius': {'attributes': ({'type': 1, 'value': b'user'},)},
    'addrsel': {'a': True, 'options': ({'code': 85, 'data': {'label': 1, 'precedence': 40, 'prefix_len': 32,
                                                             'prefix': '2001:db8::'}},)},
    'addrsel_table': {'label': 1, 'precedence': 40, 'prefix_len': 32, 'prefix': '2001:db8::'},
    'mpl_parameters': {'p': True, 'tunit': 1, 'se_lifetime': 60, 'dm_k': 1, 'dm_imin': 10, 'dm_imax': 5,
                       'dm_t_exp': 3, 'c_k': 1, 'c_imin': 10, 'c_imax': 5, 'c_t_exp': 3, 'domain_address': 'ff03::fc'},
    'prefix64': {'asm_length': 96, 'asm_mprefix64': 'ff0e::ffff:0:0', 'ssm_length': 96,
                 'ssm_mprefix64': 'ff3e::ffff:0:0', 'unicast_length': 96, 'uprefix64': '64:ff9b::'},
    'sztp_redirect': {'uris': ('https://sztp.example.com:8443',)},
    'slap_quad': {'quadrants': ({'quadrant': 0, 'preference': 1}, {'quadrant': 3, 'preference': 2})},
    'dnr': {'service_priority': 1, 'adn': 'resolver.example.com.', 'addresses': ('2001:db8::53',),
            'svc_params': ({'key': 1, 'value': b'\x02h2'},)},
}  # type: dict[str, dict[str, Any]]

#: A DHCPDISCOVER, which the DHCPv4 Message option carries: the BOOTP header, the
#: magic cookie and a DHCP Message Type option.
_DHCPV4_DISCOVER = bytes([1, 1, 6, 0]) + bytes(232) + bytes.fromhex('63825363') + bytes([53, 1, 1, 255])


def _dhcpv6_option_registry() -> 'Any':
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
    return DHCPv6.__option__


def _dhcpv6_option_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.dhcpv6.option import Option as Enum_Option
    from pcapkit.protocols.application.dhcp.protocol import DHCP
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

    # The DHCPv4 message is a data model, which needs the DHCP family to read it.
    arguments = dict(_ARGUMENTS, dhcpv4_msg={'message': DHCP(_DHCPV4_DISCOVER, len(_DHCPV4_DISCOVER)).info})
    overrides = {code: dict(arguments[meth]) for code, meth in DHCPv6.__option__.items() if isinstance(meth, str)}
    # A softwire container carries the options its mechanism needs (RFC 7598, section 6).
    overrides[Enum_Option.OPTION_S46_CONT_MAPT] = {
        'options': (_S46_RULE, {'code': Enum_Option.OPTION_S46_DMR, 'data': arguments['s46_prefix']})}
    overrides[Enum_Option.OPTION_S46_CONT_LW] = {
        'options': ({'code': Enum_Option.OPTION_S46_V4V6BIND, 'data': arguments['s46_v4v6bind']}, _S46_BR)}
    return overrides


def _dhcpv6_option_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.const.dhcpv6.option import Option as Enum_Option

    if code == Enum_Option.OPTION_CLIENTID:
        return _dhcpv6_message(({'code': code, 'data': dict(kwargs)},))
    return _dhcpv6_message(({'code': Enum_Option.OPTION_CLIENTID, 'data': _ARGUMENTS['duid']},
                            {'code': code, 'data': dict(kwargs)}))


def _dhcpv6_message(options: 'Any') -> 'Any':
    """A Solicit carrying ``options``."""
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6

    return DHCPv6.from_fields(msg_type=1, transaction_id=0xA1B2, options=options)


def _dhcpv6_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
    return DHCPv6(octets, len(octets))


def _dhcpv6_option_extract(parsed: 'Any') -> 'Any':
    return parsed.info.options


#: The families this module adds.
FAMILIES = (
    # No capture -- see the comment at the top of this module.
    generator.Family('dhcpv6-option', _dhcpv6_option_registry, _dhcpv6_option_overrides,
                     _dhcpv6_option_build, _dhcpv6_parse, _dhcpv6_option_extract,
                     _dhcpv6_message, capture=None, envelope=None),
)

#: Codes of :data:`FAMILIES` left out of the case list, with the reason; see
#: :data:`examples.generators.options.SKIP`. The Kerberos names are written through
#: the optional pycrate (#3632), so their options are left out where it is not
#: installed; the KDC option's case gives its realm as octets, and stays.
SKIP = {} if importlib.util.find_spec('pycrate_asn1dir') else {
    ('dhcpv6-option', name): 'its names need the optional pycrate to write'
    for name in ('OPTION_KRB_PRINCIPAL_NAME', 'OPTION_KRB_REALM_NAME', 'OPTION_KRB_DEFAULT_REALM_NAME')
}  # type: dict[tuple[str, str], str]
