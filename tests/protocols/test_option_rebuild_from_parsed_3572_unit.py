# -*- coding: utf-8 -*-
"""Parse -> rebuild identity, from the parsed model and from its ``to_dict()`` (#3572).

Every case of every family whose builders run the #3572 keyword check is built,
parsed, and rebuilt twice: from the parsed collection itself, and from each
item's ``to_dict()``, the form a caller edits and hands back. Both rebuilds must
give the original octets, so the keyword check cannot refuse a key the item's
own data model defines. A CAA record's ``critical``, which its builder derives
from ``flags`` and never reads, is the case that did.

The case list is :file:`examples/generators/options.py`'s, as in
:mod:`tests.protocols.test_option_roundtrip_unit`, which covers the model form
for every family; this module adds the ``to_dict()`` form. A case that does not
close is a :data:`EXPECTED_FAILURES` entry, checked in both directions.

This module is unit tier: it constructs its own octets and reads no capture.

"""

from __future__ import annotations

import functools
import importlib.util
import types
import unittest
from typing import TYPE_CHECKING, NamedTuple

from tests._support import load_source, purge_modules, time_limit
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): a sweep over every case of every keyword-checked family.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Whole seconds one case may take, as in the model-form suite.
CASE_TIMEOUT = 30


def _pairs(collection: 'Any') -> 'list[tuple[Any, Any]]':
    """Each item of a multidict collection as ``(code, item.to_dict())``."""
    return [(code, item.to_dict()) for code, item in collection.items(multi=True)]


# Every form takes the generator, the family and the parsed collection, so the
# table calls any of them alike.
# pylint: disable=unused-argument


def _from_pairs(options: 'Any', family: 'Any', parsed: 'Any') -> 'Any':
    return family.rebuild(_pairs(parsed))


def _from_records(options: 'Any', family: 'Any', parsed: 'Any') -> 'Any':
    return family.rebuild(tuple(item.to_dict() for item in parsed))


def _from_ppp(options: 'Any', family: 'Any', parsed: 'Any') -> 'Any':
    protocol, packet = parsed
    return family.rebuild((protocol, packet.to_dict()))


def _from_ipv6_route(options: 'Any', family: 'Any', info: 'Any') -> 'Any':
    from pcapkit.protocols.internet.ipv6_route.protocol import IPv6_Route

    # NOTE: The whole header's ``to_dict()``, header fields and all, as data.
    return IPv6_Route.from_fields(type=info.type, data=info.to_dict(), next=info.next,
                                  seg_left=info.seg_left, payload=b'')


def _from_pcapng_option(options: 'Any', family: 'Any', info: 'Any') -> 'Any':
    return family.rebuild(types.SimpleNamespace(type=info.type, options=_pairs(info.options)))


def _from_pcapng_block(options: 'Any', family: 'Any', info: 'Any') -> 'Any':
    return options.FAMILY_MODULES['pcapng']._pcapng_block(info.type, info.to_dict())  # pylint: disable=protected-access


# pylint: enable=unused-argument


#: How each family's parsed collection is rebuilt from ``to_dict()``, for every
#: family whose dispatcher runs the keyword check, ``_check_builder`` or
#: ``_read_fields`` (#3572).
TO_DICT_FORMS = {
    'dccp-option': _from_pairs,
    'dhcp-option': _from_records,
    'dhcpv6-option': _from_records,
    'dns-option': _from_records,
    'dns-rdata': _from_records,
    'hip-parameter': _from_pairs,
    'hopopt-option': _from_pairs,
    'icmpv6-nd-option': _from_pairs,
    'ipv4-option': _from_pairs,
    'ipv6-opts-option': _from_pairs,
    'ipv6-route-type': _from_ipv6_route,
    'mh-extension': _from_pairs,
    'mh-multicast': _from_pairs,
    'mh-option': _from_pairs,
    'mh-qos-selector': _from_pairs,
    'mh-selector': _from_pairs,
    'pcapng-option': _from_pcapng_option,
    'pcapng-record': _from_pairs,
    'pcapng-secrets': _from_pcapng_block,
    'ppp-control': _from_ppp,
    'sctp-cause': _from_pairs,
    'sctp-chunk': _from_pairs,
    'sctp-parameter': _from_pairs,
    'tcp-mptcp': _from_pairs,
    'tcp-option': _from_pairs,
}  # type: dict[str, Callable[[Any, Any, Any], Any]]

#: The families left out, and why: the keyword check does not run on them.
UNCHECKED = {
    'httpv2-frame': 'HTTPv2.make builds a frame from its fields without the keyword check',
    'icmpv4-type': 'ICMPv4.make builds a message body from its fields without the keyword check',
    'icmpv6-type': 'ICMPv6.make builds a message body from its fields without the keyword check',
    'mh-message': 'MH.make builds a message from its data without the keyword check',
    'pcapng-block': 'PCAPNG.make builds a block from its fields without the keyword check',
    'radiotap-field': 'Radiotap.make builds a field from its values without the keyword check',
    'tls-extension': 'the TLS hello builders build an extension from its fields without the keyword check',
    'tls-handshake': 'the TLS handshake builders build a message body from its data without the keyword check',
}  # type: dict[str, str]


class Gap(NamedTuple):
    """One ``to_dict()`` rebuild that does not close, and the defect that stops it."""

    #: Tracking issue.
    issue: 'int'
    #: ``'MISMATCH'`` for other octets, or ``'RAISE'``.
    status: 'str'
    #: Substring the failure detail must contain, or ``''`` for a mismatch.
    fragment: 'str'
    #: The defect, naming the function, class or method that causes it.
    defect: 'str'


#: A builder of these families takes the item's code as its first parameter,
#: ``type``, which the item's ``to_dict()`` holds too, so the dispatcher's
#: ``meth(code, **fields)`` passes it twice.
_TYPE_TWICE = Gap(3602, 'RAISE', "got multiple values for argument 'type'",
                  'ICMPv6._make_nd_options, IPv6_Route.make, MH._make_mh_options, PCAPNG._make_pcapng_options and '
                  "PCAPNG._make_nrb_records pass a to_dict()'s 'type' to a builder that takes the code as 'type'")

#: The cases of each family that :data:`_TYPE_TWICE` stops, by name.
_TYPE_TWICE_CASES = {
    'icmpv6-nd-option': (
        'Advertisement_Interval_Option', 'DHCP_Captive_Portal', 'DNS_Search_List_Option',
        'Home_Agent_Information_Option', 'MTU', 'Nonce_option', 'PREF64_option', 'Prefix_Information',
        'RA_Flags_Extension_Option', 'Recursive_DNS_Server_Option', 'Redirected_Header',
        'Route_Information_Option', 'Source_Address_List', 'Source_Link_layer_Address', 'Target_Address_List',
        'Target_Link_layer_Address',
    ),
    'ipv6-route-type': ('RPL_Source_Route_Header', 'Source_Route', 'Type_2_Routing_Header'),
    'mh-extension': ('Exp_FFFD', 'Exp_FFFE', 'Exp_FFFF', 'Multi_Prefix'),
    'mh-multicast': (
        '54_131', '54_143', '54_18', '54_22', '54_34', '56_18', '56_22', '56_34', '57_131', '57_143', '60_1',
        '60_2', '60_3', '60_4', '61_0',
    ),
    'mh-option': (
        'AUTH_OPTION_TYPE', 'Access_Network_Identifier', 'Access_Technology_Type_Option',
        'Active_Multicast_Subscription_IPv4', 'Active_Multicast_Subscription_IPv6', 'Alternate_Care_of_Address',
        'Alternate_IPv4_Care_of_Address', 'Anchored_Prefix', 'Authorization_Data',
        'Binding_Authorization_Data_for_FMIPv6', 'Binding_Identifier', 'Binding_Refresh_Advice', 'CGA_Parameters',
        'CGA_Parameters_Request', 'Care_of_Test', 'Care_of_Test_Init', 'Context_Request_Option',
        'DLIF_Link_Layer_Address', 'DLIF_Link_Local_Address', 'DNS_UPDATE_TYPE', 'Delegated_Mobile_Network_Prefix',
        'Dynamic_IP_Multicast_Selector', 'Experimental_Mobility_Option', 'Flow_Identification_Mobility_Option',
        'Flow_Summary_Mobility_Option', 'GRE_Key_Option', 'Handoff_Indicator_Option', 'Home_Network_Prefix_Option',
        'IPv4_Address_Acknowledgement', 'IPv4_Care_of_Address', 'IPv4_DHCP_Support_Mode',
        'IPv4_Default_Router_Address', 'IPv4_Home_Address', 'IPv4_Home_Address_Reply', 'IPv4_Home_Address_Request',
        'IPv4_Traffic_Offload_Selector', 'LMA_Controlled_MAG_Parameters', 'LMA_User_Plane_Address',
        'Link_local_Address_Option', 'Load_Information_Mobility_Option', 'Local_Mobility_Anchor_Address_Option',
        'Local_Prefix', 'MAG_IPv6_Address', 'MAG_Identifier', 'MAG_Multipath_Binding', 'MESG_ID_OPTION_TYPE',
        'MN_ID_OPTION_TYPE', 'Mobile_Network_Prefix_Option', 'Mobile_Node_Group_Identifier',
        'Mobile_Node_Link_layer_Identifier_Option', 'Mobile_Node_Link_local_Address_Interface_Identifier_Option',
        'Mobility_Header_IPv6_Address_Prefix', 'Mobility_Header_Link_Layer_Address_option',
        'Multicast_Acknowledgement_Option', 'Multicast_Mobility_Option', 'NAT_Detection', 'Nonce_Indices', 'Pad1',
        'PadN', 'Permanent_Home_Keygen_Token', 'Previous_MAAR', 'Quality_of_Service',
        'Redirect_Capability_Mobility_Option', 'Redirect_Mobility_Option', 'Restart_Counter',
        'Service_Selection_Mobility_Option', 'Serving_MAAR', 'Signature', 'Timestamp_Option', 'Transient_Binding',
        'Vendor_Specific_Mobility_Option',
    ),
    'mh-qos-selector': ('IPv4_Binary_Traffic_Selector', 'IPv6_Binary_Traffic_Selector'),
    'mh-selector': ('IPv4_Binary_Traffic_Selector', 'IPv6_Binary_Traffic_Selector'),
    'pcapng-option': (
        'epb_dropcount_4', 'epb_flags_2', 'epb_hash_3', 'epb_packetid_5', 'epb_queue_6', 'epb_verdict_7',
        'if_EUIaddr_7', 'if_IPv4addr_4', 'if_IPv6addr_5', 'if_MACaddr_6', 'if_description_3', 'if_fcslen_13',
        'if_filter_11', 'if_hardware_15', 'if_name_2', 'if_os_12', 'if_rxspeed_17', 'if_speed_8', 'if_tsoffset_14',
        'if_tsresol_9', 'if_txspeed_16', 'if_tzone_10', 'isb_endtime_3', 'isb_filteraccept_6', 'isb_ifdrop_5',
        'isb_ifrecv_4', 'isb_osdrop_7', 'isb_starttime_2', 'isb_usrdeliv_8', 'ns_dnsIP4addr_3', 'ns_dnsIP6addr_4',
        'ns_dnsname_2', 'opt_comment_1', 'opt_custom_19372', 'opt_custom_19373', 'opt_custom_2988',
        'opt_custom_2989', 'pack_flags_2', 'pack_hash_3',
    ),
    'pcapng-record': ('nrb_record_ipv4', 'nrb_record_ipv6'),
}  # type: dict[str, tuple[str, ...]]

#: Every case whose ``to_dict()`` rebuild does not close, and the defect that
#: stops it, grouped by defect. None of them is #3572's: each fails the same way
#: without the keyword check.
EXPECTED_FAILURES = {
    **{f'{family}/{name}': _TYPE_TWICE for family, names in _TYPE_TWICE_CASES.items() for name in names},
    # A builder takes a field under another name than its model's, so the
    # rebuild drops the value.
    'hopopt-option/CALIPSO': Gap(3602, 'MISMATCH', '', "HOPOPT._make_opt_calipso reads 'bitmap', not 'cmpt_bitmap'"),
    'hopopt-option/Jumbo_Payload': Gap(3602, 'MISMATCH', '', "HOPOPT._make_opt_jumbo reads 'len', not 'jumbo_len'"),
    'hopopt-option/Line_Identification_Option': Gap(
        3602, 'MISMATCH', '', "HOPOPT._make_opt_lio reads 'id', not 'line_id'"),
    'ipv4-option/SEC': Gap(3602, 'MISMATCH', '', "IPv4._make_opt_sec reads 'authorities', not 'flags'"),
    'ipv6-opts-option/CALIPSO': Gap(
        3602, 'MISMATCH', '', "IPv6_Opts._make_opt_calipso reads 'bitmap', not 'cmpt_bitmap'"),
    'ipv6-opts-option/Line_Identification_Option': Gap(
        3602, 'MISMATCH', '', "IPv6_Opts._make_opt_lio reads 'id', not 'line_id'"),
    'tcp-mptcp/MP_FASTCLOSE': Gap(3602, 'MISMATCH', '', "TCP._make_mptcp_fastclose reads 'key', not 'rkey'"),
    # A builder takes the value in another shape than ``to_dict()`` holds it.
    'dhcpv6-option/OPTION_DHCPV4_MSG': Gap(
        3622, 'RAISE', 'DHCPv6: [Option 87] invalid message',
        "DHCPv6._make_opt_dhcpv4_msg refuses the dict a to_dict() holds as 'message', as DHCP.from_data does"),
    'hip-parameter/HOST_ID': Gap(3602, 'RAISE', "argument for 's' must be a bytes object",
                                 "HIP._make_param_host_id packs a to_dict()'s 'hi' mapping as bytes"),
    'ipv4-option/LSR': Gap(3602, 'RAISE', 'IPv4: invalid IHL: 16',
                           "IPv4._make_opt_lsr takes the slot count as 'counts', default 10, not from 'length'"),
    'ipv4-option/RR': Gap(3602, 'RAISE', 'IPv4: invalid IHL: 16',
                          "IPv4._make_opt_rr takes the slot count as 'counts', default 10, not from 'length'"),
    'ipv4-option/SSR': Gap(3602, 'RAISE', 'IPv4: invalid IHL: 16',
                           "IPv4._make_opt_ssr takes the slot count as 'counts', default 10, not from 'length'"),
    'ipv4-option/TS': Gap(3602, 'RAISE', 'IPv4: [OptNo 68] invalid timestamp value: must be a list or a dict',
                          "IPv4._make_opt_ts refuses the tuple of 'timestamp' a to_dict() holds"),
    'tcp-option/SACK': Gap(3602, 'RAISE', "TCP: invalid [OptNo 5] left edge: 'left'",
                           "TCP._make_mode_sack unpacks each SACKBlock of 'sack' by its keys"),
}  # type: dict[str, Gap]


def _outcome(run: 'Callable[[], Any]', octets: 'bytes') -> 'tuple[str, str]':
    """Rebuild under the case deadline, and classify the result against ``octets``.

    Args:
        run: The rebuild.
        octets: What the case was built as.

    Returns:
        ``('OK', '')``, ``('MISMATCH', <hex>)``, or ``('RAISE', <exception>)``.

    """
    try:
        with time_limit(CASE_TIMEOUT):
            again = bytes(run())
    except Exception as exc:  # pylint: disable=broad-except
        return 'RAISE', f'{type(exc).__name__}: {exc}'
    if again == octets:
        return 'OK', ''
    return 'MISMATCH', f'{octets.hex()} != {again.hex()}'


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class RebuildFromParsedTests(unittest.TestCase):
    """One parse -> rebuild cycle per form, per case of each keyword-checked family."""

    #: The generator module, loaded after the purge in :meth:`setUpClass`.
    options = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        purge_modules(['pcapkit'])
        cls.options = load_source(ROOT / 'examples' / 'generators' / 'options.py', 'pcapkit_samples_options',
                                  register=True)

    def _cases(self) -> 'list[tuple[Any, Any, bytes, Any]]':
        """Each case of a swept family, with its family, octets and parsed collection."""
        found = []
        for case in self.options.cases():
            if case.family not in TO_DICT_FORMS:
                continue
            family = self.options.FAMILY_MAP[case.family]
            with time_limit(CASE_TIMEOUT):
                octets = bytes(family.build(case.code, case.kwargs))
                found.append((case, family, octets, family.extract(family.parse(octets))))
        return found

    def test_every_family_is_swept_or_unchecked(self) -> None:
        """Each family is in exactly one of :data:`TO_DICT_FORMS` and :data:`UNCHECKED`."""
        labels = sorted(family.label for family in self.options.FAMILIES)
        self.assertEqual(sorted([*TO_DICT_FORMS, *UNCHECKED]), labels)

    def test_expected_failures_name_real_cases(self) -> None:
        """Every entry names a case of a swept family."""
        labels = {case.label for case in self.options.cases() if case.family in TO_DICT_FORMS}
        self.assertEqual(sorted(set(EXPECTED_FAILURES) - labels), [])

    def test_rebuild_from_the_model_is_identity(self) -> None:
        """The parsed collection rebuilds as the octets it was parsed from."""
        cases = self._cases()
        self.assertGreater(len(cases), 200)
        for case, family, octets, parsed in cases:
            with self.subTest(case=case.label):
                self.assertEqual(_outcome(functools.partial(family.rebuild, parsed), octets), ('OK', ''))

    def test_rebuild_from_to_dict_is_identity_or_a_recorded_gap(self) -> None:
        """Each item's ``to_dict()`` rebuilds as the parsed octets, or fails exactly as recorded."""
        for case, family, octets, parsed in self._cases():
            with self.subTest(case=case.label):
                status, detail = _outcome(
                    functools.partial(TO_DICT_FORMS[case.family], self.options, family, parsed), octets)
                gap = EXPECTED_FAILURES.get(case.label)
                if gap is None:
                    self.assertEqual(status, 'OK', f'{case.label} no longer rebuilds from to_dict(): {detail}')
                    continue
                self.assertEqual(status, gap.status,
                                 f'{case.label} was recorded as {gap.status} ({gap.defect}) but came back '
                                 f'{status}: {detail}. If the defect is fixed, delete its entry.')
                self.assertIn(gap.fragment, detail)

    def test_recorded_gaps_are_a_minority(self) -> None:
        """Fewer than half of the swept cases are recorded as failing."""
        total = sum(1 for case in self.options.cases() if case.family in TO_DICT_FORMS)
        self.assertLess(len(EXPECTED_FAILURES), total // 2)


if __name__ == '__main__':
    unittest.main()
