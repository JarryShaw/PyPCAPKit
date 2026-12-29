# -*- coding: utf-8 -*-
"""GitHub issue #4338: a package's Mimic Mode lives in its ``mimic`` module.

The owner ruled on #4338 that Mimic Mode is defined and managed in a package's
``mimic`` module, and that its other modules keep only ``engine_verdict`` and the
calls into it. These checks read every :mod:`pcapkit` module with :mod:`ast` and
refuse, outside a ``mimic`` module:

* a read of ``MIMIC``: as an attribute, ``config.MIMIC``, through ``getattr``, or
  imported from :mod:`pcapkit.utilities.config`, as a site of its import;
* an engine :envvar:`PCAPKIT_MIMIC` names, as a string constant other than a
  docstring;
* a function named ``_mimic_*``, ``_wireshark_*`` or ``*_length_mimic``;

and inside one, a ``schema`` module imported outside ``if TYPE_CHECKING:``, and a
call to ``report``, as the reader reports (#4338, Q5 and Q7).

:data:`ALLOWLIST` holds the sites the move has yet to reach, and :data:`EXEMPT` the
modules whose engine names are not Mimic Mode's. Each is keyed by module, scope and
form with its count, so a site not listed fails, and so does one listed that is
gone: the allowlist only shrinks.

This module is unit-tier and reads no capture.

"""
from __future__ import annotations

import ast
import collections
import pathlib
import textwrap
import unittest
from typing import TYPE_CHECKING

import pcapkit
from pcapkit.utilities.conformance import _ENGINES

if TYPE_CHECKING:
    from typing import Counter, Iterator

    #: A site, as its module's path, its scope and its form.
    Key = tuple[str, str, str]

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The forms refused outside a ``mimic`` module, and inside one.
OUTSIDE = ('MIMIC read', 'engine name', 'def')
INSIDE = ('schema import', 'report call')

#: Sites whose engine names are not :envvar:`PCAPKIT_MIMIC`'s, with their counts:
#: the variable's own choices and reader, and the extraction engines and
#: third-party modules of the same names.
EXEMPT = {
    ('pcapkit/utilities/config.py', '<module>', 'engine name'): 3,
    ('pcapkit/utilities/conformance.py', '<module>', 'engine name'): 3,
    ('pcapkit/utilities/conformance.py', 'engine_verdict', 'MIMIC read'): 2,
    ('pcapkit/foundation/engines/dpkt.py', 'DPKT', 'engine name'): 1,
    ('pcapkit/foundation/engines/scapy.py', 'Scapy', 'engine name'): 1,
    ('pcapkit/foundation/extraction.py', '<module>', 'engine name'): 3,
    ('pcapkit/foundation/extraction.py', 'Extractor', 'engine name'): 2,
    ('pcapkit/foundation/extraction.py', 'Extractor.__init__', 'engine name'): 2,
    ('pcapkit/interface/core.py', '<module>', 'engine name'): 2,
    ('pcapkit/interface/misc.py', '<module>', 'engine name'): 2,
    ('pcapkit/toolkit/scapy.py', 'ipv6_reassembly', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2chain', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2dict', 'engine name'): 1,
    ('pcapkit/toolkit/scapy.py', 'packet2frame', 'engine name'): 1,
}  # type: dict[Key, int]

#: Sites still outside a ``mimic`` module, or breaking one, with their counts.
ALLOWLIST = {
    ('pcapkit/corekit/checksum/spec.py', 'no_ipv6_pseudo', 'MIMIC read'): 1,
    ('pcapkit/corekit/checksum/spec.py', 'no_ipv6_pseudo', 'engine name'): 1,
    ('pcapkit/corekit/fields/collections.py', 'OptionField._mimic_length', 'MIMIC read'): 1,
    ('pcapkit/corekit/fields/collections.py', 'OptionField._mimic_length', 'def'): 1,
    ('pcapkit/corekit/schema/domain_name.py', 'read_compressed_name', 'MIMIC read'): 1,
    ('pcapkit/corekit/schema/domain_name.py', 'read_compressed_name', 'engine name'): 1,
    ('pcapkit/foundation/reassembly/ip/reassembly.py', 'IP.reassembly', 'MIMIC read'): 8,
    ('pcapkit/foundation/reassembly/ip/reassembly.py', 'IP.reassembly', 'engine name'): 9,
    ('pcapkit/foundation/reassembly/reassembly.py', 'ReassemblyBase.__init__', 'MIMIC read'): 1,
    ('pcapkit/foundation/reassembly/reassembly.py', 'ReassemblyBase.__init__', 'engine name'): 2,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._make_attr_aggregator', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._make_attr_aggregator', 'engine name'): 2,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._make_attr_as_path', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._make_attr_as_path', 'engine name'): 1,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_attr_aggregator', 'MIMIC read'): 2,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_attr_aggregator', 'engine name'): 2,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_attr_as_path', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_attr_as_path', 'engine name'): 1,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_bgp_width', 'MIMIC read'): 2,
    ('pcapkit/protocols/application/bgpv4/protocol.py', 'BGPv4._read_bgp_width', 'engine name'): 2,
    ('pcapkit/protocols/application/dhcpv6/const.py', '<module>', 'engine name'): 54,
    ('pcapkit/protocols/application/dhcpv6/schema.py', 'dhcpv6_failover', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/dhcpv6/schema.py', 'dhcpv6_failover', 'engine name'): 1,
    ('pcapkit/protocols/application/mqttv311/const.py', '<module>', 'engine name'): 6,
    ('pcapkit/protocols/application/mqttv5/const.py', '<module>', 'engine name'): 3,
    ('pcapkit/protocols/application/ntp/const.py', '<module>', 'engine name'): 10,
    ('pcapkit/protocols/application/ntp_control/protocol.py', 'NTPControl._pad_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/ntp_control/protocol.py', 'NTPControl._pad_length', 'engine name'): 1,
    ('pcapkit/protocols/application/ntp_message/protocol.py', 'NTPMessage._split_trailer', 'MIMIC read'): 2,
    ('pcapkit/protocols/application/ntp_message/protocol.py', 'NTPMessage._split_trailer', 'engine name'): 2,
    ('pcapkit/protocols/application/ntp_message/protocol.py', 'NTPMessage.make', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/ntp_message/protocol.py', 'NTPMessage.make', 'engine name'): 2,
    ('pcapkit/protocols/application/radius/schema.py', 'RADIUS.pre_unpack', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/radius/schema.py', 'RADIUS.pre_unpack', 'engine name'): 1,
    ('pcapkit/protocols/application/rip/protocol.py', 'RIP._flag_wireshark', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/rip/protocol.py', 'RIP._flag_wireshark', 'engine name'): 1,
    ('pcapkit/protocols/application/rip/protocol.py', 'RIP._wireshark_throws', 'def'): 1,
    ('pcapkit/protocols/application/ripng/protocol.py', 'RIPng._flag_wireshark', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/ripng/protocol.py', 'RIPng._flag_wireshark', 'engine name'): 1,
    ('pcapkit/protocols/application/rsvp/protocol.py', 'RSVP._read_obj_intserv', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/rsvp/protocol.py', 'RSVP._read_obj_intserv', 'engine name'): 1,
    ('pcapkit/protocols/application/snmp/const.py', '<module>', 'engine name'): 17,
    ('pcapkit/protocols/application/snmpv1/const.py', '<module>', 'engine name'): 11,
    ('pcapkit/protocols/application/snmpv3/const.py', '<module>', 'engine name'): 6,
    ('pcapkit/protocols/application/ssl/const.py', '<module>', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._check_extension', 'engine name'): 3,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._check_placement', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._key_exchange', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_hnd_certificate_url', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_hnd_client_certificate_request', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_hnd_client_hello', 'engine name'): 2,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_hnd_compressed_certificate', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_tls_content', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._read_tls_handshake_messages', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', 'SSL._scapy_reads_raw', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', '_extension_rules', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/protocol.py', '_short_rules', 'engine name'): 2,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.empty', 'MIMIC read'): 1,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.empty', 'engine name'): 1,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.layout', 'MIMIC read'): 2,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.layout', 'engine name'): 2,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.omitted', 'MIMIC read'): 2,
    ('pcapkit/protocols/application/ssl/schema.py', '_Structures.omitted', 'engine name'): 2,
    ('pcapkit/protocols/internet/ah/protocol.py', 'AHAssociation.extend', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ah/protocol.py', 'AHAssociation.extend', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESP.__post_init__', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESP.__post_init__', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESP.make', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESP.make', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESPContext.mark_valid', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'ESPContext.mark_valid', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation._aead_inputs', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation._aead_inputs', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation.authenticated', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation.authenticated', 'engine name'): 1,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation.extend', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/esp/protocol.py', 'SecurityAssociation.extend', 'engine name'): 2,
    ('pcapkit/protocols/internet/hip/protocol.py', 'HIP._read_id_list', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/hip/protocol.py', 'HIP._read_id_list', 'engine name'): 1,
    ('pcapkit/protocols/internet/hip/schema.py', 'parameter_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/hip/schema.py', 'parameter_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/mimic.py', '<module>', 'schema import'): 3,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_address_record', 'MIMIC read'): 4,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_address_record', 'engine name'): 4,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_duplicate_address', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_duplicate_address', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_mldv2_report', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_mldv2_report', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_mp_solicitation', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_data_type_mp_solicitation', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_nd_options', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_nd_options', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_address_registration', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_address_registration', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_dnssl', 'MIMIC read'): 4,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_dnssl', 'engine name'): 4,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_link_layer_address', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_link_layer_address', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_rdnss', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_opt_rdnss', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_prefix_control_operation', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._make_prefix_control_operation', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_duplicate_address', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_duplicate_address', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mldv2_report', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mldv2_report', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mp_solicitation', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mp_solicitation', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mpl_control_message', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_mpl_control_message', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_node_information_query', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_node_information_query', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_node_information_response', 'MIMIC read'): 3,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_node_information_response', 'engine name'): 3,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_router_renumbering', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_data_type_router_renumbering', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_node_name', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_node_name', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_address_registration', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_address_registration', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_certificate', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_certificate', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_cga', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_cga', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_dnssl', 'MIMIC read'): 3,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6._read_opt_dnssl', 'engine name'): 3,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6.unpack', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/protocol.py', 'ICMPv6.unpack', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'DNSSLOption.pre_unpack', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'DNSSLOption.pre_unpack', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'DuplicateAddress', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'DuplicateAddress', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2RecordField._reads_on', 'MIMIC read'): 2,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2RecordField._reads_on', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2RecordField.shortfall', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2RecordField.shortfall', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2Report.post_process', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MLDv2Report.post_process', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MobilePrefixSolicitation', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'MobilePrefixSolicitation', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'NDOptionField._accepts_short_read', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'NDOptionField._accepts_short_read', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'NDOptionField._mimic_length', 'def'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'NDOptionField._read_by_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'NDOptionField._read_by_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', '_scapy_capture_cut', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', '_scapy_capture_cut', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', '_wireshark_additional_data', 'def'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'address_list_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'address_list_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'duplicate_address_edar', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'duplicate_address_edar', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'haad_address_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'haad_address_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'icmpv6_data_selector', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'icmpv6_data_selector', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'link_layer_address_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'link_layer_address_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_aux_data_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_aux_data_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_query_present', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_query_present', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_record_source_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_record_source_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_source_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'mldv2_source_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'nd_option_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'nd_option_length_mimic', 'engine name'): 2,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'rdnss_address_length', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/icmpv6/schema.py', 'rdnss_address_length', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv4/protocol.py', 'IPv4._ah_input', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv4/protocol.py', 'IPv4._ah_input', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv4/protocol.py', 'IPv4.read', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv4/protocol.py', 'IPv4.read', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv4/schema.py', 'option_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/ipv4/schema.py', 'option_length_mimic', 'engine name'): 2,
    ('pcapkit/protocols/internet/ipv4/schema.py', 'takes_rest', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv4/schema.py', 'takes_rest', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6._ah_input', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6._ah_input', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6._ah_options', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6._ah_options', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6.read', 'MIMIC read'): 3,
    ('pcapkit/protocols/internet/ipv6/protocol.py', 'IPv6.read', 'engine name'): 3,
    ('pcapkit/protocols/internet/ipv6_ext/schema.py', 'option_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/ipv6_ext/schema.py', 'option_length_mimic', 'engine name'): 2,
    ('pcapkit/protocols/internet/ipv6_route/protocol.py', 'IPv6_Route.read', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv6_route/protocol.py', 'IPv6_Route.read', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv6_route/schema.py', 'ipv6_route_scapy_tail', 'MIMIC read'): 1,
    ('pcapkit/protocols/internet/ipv6_route/schema.py', 'ipv6_route_scapy_tail', 'engine name'): 1,
    ('pcapkit/protocols/internet/ipv6_route/schema.py', 'srh_tlv_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/ipv6_route/schema.py', 'srh_tlv_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/internet/mh/schema.py', 'ani_suboption_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/mh/schema.py', 'ani_suboption_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/internet/mh/schema.py', 'option_length_mimic', 'def'): 1,
    ('pcapkit/protocols/internet/mh/schema.py', 'option_length_mimic', 'engine name'): 2,
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'PCAPNG._read_block_unaligned', 'MIMIC read'): 2,
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'PCAPNG._read_block_unaligned', 'engine name'): 3,
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'PCAPNG.read', 'MIMIC read'): 1,
    ('pcapkit/protocols/misc/pcapng/protocol.py', 'PCAPNG.read', 'engine name'): 2,
    ('pcapkit/protocols/misc/pcapng/schema.py', 'area_length_mimic', 'def'): 1,
    ('pcapkit/protocols/misc/pcapng/schema.py', 'area_length_mimic.mimic', 'engine name'): 2,
    ('pcapkit/protocols/transport/sctp/schema.py', 'NestedOptionField._mimic_length', 'def'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', '_scapy_parameter', 'engine name'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'cause_length_mimic', 'def'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'cause_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'chunk_length_mimic', 'def'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'chunk_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'heartbeat_parameter_length_mimic', 'def'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'heartbeat_parameter_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'parameter_length_mimic', 'def'): 1,
    ('pcapkit/protocols/transport/sctp/schema.py', 'parameter_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._make_mode_scps', 'MIMIC read'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._make_mode_scps', 'engine name'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._read_mode_exp', 'MIMIC read'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._read_mode_exp', 'engine name'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._read_mode_scps', 'MIMIC read'): 1,
    ('pcapkit/protocols/transport/tcp/protocol.py', 'TCP._read_mode_scps', 'engine name'): 1,
    ('pcapkit/protocols/transport/tcp/schema.py', 'option_length_mimic', 'def'): 1,
    ('pcapkit/protocols/transport/tcp/schema.py', 'option_length_mimic', 'engine name'): 1,
    ('pcapkit/protocols/transport/udp/protocol.py', 'UDP._next_layer_port', 'MIMIC read'): 1,
    ('pcapkit/protocols/transport/udp/protocol.py', 'UDP._next_layer_port', 'engine name'): 1,
    ('pcapkit/protocols/transport/udp/protocol.py', 'UDP._next_layer_registry', 'MIMIC read'): 1,
    ('pcapkit/protocols/transport/udp/protocol.py', 'UDP._next_layer_registry', 'engine name'): 1,
    ('pcapkit/toolkit/pcap.py', '_sctp_stops', 'MIMIC read'): 1,
    ('pcapkit/toolkit/pcap.py', '_sctp_stops', 'engine name'): 3,
}  # type: dict[Key, int]


def scope_of(scope: 'str', name: 'str') -> 'str':
    """The qualified name of ``name`` defined in ``scope``."""
    return name if scope == '<module>' else f'{scope}.{name}'


def type_checking(node: 'ast.AST') -> 'bool':
    """Whether ``node`` is an ``if TYPE_CHECKING:`` block."""
    if not isinstance(node, ast.If):
        return False
    test = node.test
    return isinstance(test, ast.Name) and test.id == 'TYPE_CHECKING' \
        or isinstance(test, ast.Attribute) and test.attr == 'TYPE_CHECKING'


def imports_schema(node: 'ast.AST') -> 'bool':
    """Whether ``node`` imports a ``schema`` module, as ``from .schema import X`` or ``from . import schema``."""
    if isinstance(node, ast.Import):
        return any(alias.name.rsplit('.', 1)[-1] == 'schema' for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or '').rsplit('.', 1)[-1] == 'schema' \
            or any(alias.name == 'schema' for alias in node.names)
    return False


def reads_mimic(node: 'ast.AST') -> 'bool':
    """Whether ``node`` reads ``MIMIC``: as an attribute, through ``getattr``, or
    imported from a ``config`` module, as :mod:`pcapkit.utilities.config`."""
    if isinstance(node, ast.Attribute):
        return node.attr == 'MIMIC' and isinstance(node.ctx, ast.Load)
    if isinstance(node, ast.ImportFrom):
        return (node.module or '').rsplit('.', 1)[-1] == 'config' and any(alias.name == 'MIMIC' for alias in node.names)
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'getattr' \
        and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and node.args[1].value == 'MIMIC'


def findings(tree: 'ast.Module', path: 'str', *, mimic: 'bool') -> 'Counter[Key]':
    """The refused sites of a module.

    Args:
        tree: The module's tree.
        path: Its path, relative to the repository.
        mimic: Whether it is a ``mimic`` module.

    Returns:
        Each site's count, keyed by ``path``, the qualified name of the function
        or class it is in, ``'<module>'`` for none, and its form.

    """
    found = collections.Counter()  # type: Counter[Key]
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body
        and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)
    }

    def visit(node: 'ast.AST', scope: 'str', checking: 'bool') -> 'None':
        for child in ast.iter_child_nodes(node):
            inner = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                inner = scope_of(scope, child.name)
                if not mimic and not isinstance(child, ast.ClassDef) and (
                        child.name.startswith(('_mimic_', '_wireshark_')) or child.name.endswith('_length_mimic')):
                    found[path, inner, 'def'] += 1
            if mimic:
                if imports_schema(child) and not checking:
                    found[path, scope, 'schema import'] += 1
                if isinstance(child, ast.Call) and (
                        isinstance(child.func, ast.Name) and child.func.id == 'report'
                        or isinstance(child.func, ast.Attribute) and child.func.attr == 'report'):
                    found[path, scope, 'report call'] += 1
            elif reads_mimic(child):
                found[path, scope, 'MIMIC read'] += 1
            elif isinstance(child, ast.Constant) and child.value in _ENGINES and id(child) not in docstrings:
                found[path, scope, 'engine name'] += 1
            visit(child, inner, checking or type_checking(child))

    visit(tree, '<module>', False)
    return found


def modules() -> 'Iterator[tuple[str, ast.Module, bool]]':
    """Each module of :mod:`pcapkit`, with its tree and whether it is a ``mimic`` module."""
    for path in sorted((ROOT / 'pcapkit').rglob('*.py')):
        yield path.relative_to(ROOT).as_posix(), ast.parse(path.read_text(encoding='utf-8')), path.name == 'mimic.py'


def compare(found: 'Counter[Key]', listed: 'dict[Key, int]') -> 'list[str]':
    """How the sites found differ from those listed.

    Returns:
        Each problem: a site found beyond its listed count, which belongs in a
        ``mimic`` module, and a listed one found fewer times, whose entry is to
        shrink or go.

    """
    problems = []  # type: list[str]
    for key in sorted(set(found) | set(listed)):
        have, want = found.get(key, 0), listed.get(key, 0)
        if have > want:
            problems.append(f'{key}: {have} found, {want} listed; move it to the mimic module')
        elif have < want:
            problems.append(f'{key}: {have} found, {want} listed; shrink or drop the entry')
    return problems


class TestFixture(unittest.TestCase):
    """Each refused form is found, a stale entry fails, and the tree read is this one's."""

    SOURCE = textwrap.dedent('''
        from typing import TYPE_CHECKING
        from pcapkit.utilities import config
        from pcapkit.utilities.config import MIMIC as _M
        """Not a docstring: 'scapy'."""
        ENGINES = {'wireshark': 1, 'dpkt': 2}
        class Reader:
            """dpkt"""
            def read(self):
                return config.MIMIC == 'scapy'
            def _mimic_read(self): ...
            def _wireshark_read(self): ...
        def nd_option_length_mimic(): ...
        def peek():
            from pcapkit.utilities.config import CHECKSUM_VERIFY
            return getattr(config, 'MIMIC', None), getattr(config, 'CHECKSUM_VERIFY'), _M
    ''')
    MIMIC = textwrap.dedent('''
        from typing import TYPE_CHECKING
        from pcapkit.protocols.internet.igmpv3.schema import GroupRecord
        from pcapkit.protocols.internet.igmpv3 import schema
        if TYPE_CHECKING:
            from pcapkit.protocols.internet.igmpv3.schema import Report
        def decide(record):
            config.MIMIC, 'scapy'
            def _mimic_x(): ...
            return report('x')
    ''')

    def test_forms_are_found(self) -> 'None':
        self.assertEqual(findings(ast.parse(self.SOURCE), 'p.py', mimic=False), {
            ('p.py', '<module>', 'MIMIC read'): 1,
            ('p.py', '<module>', 'engine name'): 2,
            ('p.py', 'Reader.read', 'MIMIC read'): 1,
            ('p.py', 'Reader.read', 'engine name'): 1,
            ('p.py', 'Reader._mimic_read', 'def'): 1,
            ('p.py', 'Reader._wireshark_read', 'def'): 1,
            ('p.py', 'nd_option_length_mimic', 'def'): 1,
            ('p.py', 'peek', 'MIMIC read'): 1,
        })
        self.assertEqual(findings(ast.parse(self.MIMIC), 'mimic.py', mimic=True), {
            ('mimic.py', '<module>', 'schema import'): 2,
            ('mimic.py', 'decide', 'report call'): 1,
        })

    def test_new_and_stale_sites_fail(self) -> 'None':
        found = collections.Counter({('p.py', 'f', 'def'): 2, ('p.py', 'g', 'def'): 1})
        self.assertEqual(compare(found, {('p.py', 'f', 'def'): 2, ('p.py', 'g', 'def'): 1}), [])
        self.assertEqual(compare(found, {('p.py', 'f', 'def'): 1, ('p.py', 'h', 'def'): 1}), [
            "('p.py', 'f', 'def'): 2 found, 1 listed; move it to the mimic module",
            "('p.py', 'g', 'def'): 1 found, 0 listed; move it to the mimic module",
            "('p.py', 'h', 'def'): 0 found, 1 listed; shrink or drop the entry",
        ])

    def test_reads_this_tree(self) -> 'None':
        self.assertEqual(pathlib.Path(pcapkit.__file__).resolve().parent, ROOT / 'pcapkit')
        self.assertTrue(any(mimic for _, _, mimic in modules()))
        self.assertFalse(set(EXEMPT) & set(ALLOWLIST))
        self.assertTrue(all(form in OUTSIDE + INSIDE for _, _, form in (*EXEMPT, *ALLOWLIST)))


class TestPlacement(unittest.TestCase):
    """Every refused site is exempt or allowlisted, and every entry still holds."""

    def test_placement(self) -> 'None':
        found = collections.Counter()  # type: Counter[Key]
        for path, tree, mimic in modules():
            found.update(findings(tree, path, mimic=mimic))
        self.maxDiff = None
        self.assertEqual(compare(found, {**EXEMPT, **ALLOWLIST}), [])
