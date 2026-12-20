# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.icmpv6`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.icmpv6.aro_status:AROStatus': 'int',
    'pcapkit.const.icmpv6.destination_unreachable_code:DestinationUnreachableCode': 'int',
    'pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix:DuplicateAddressConfirmationCodeSuffix': 'int',
    'pcapkit.const.icmpv6.duplicate_address_request_code_suffix:DuplicateAddressRequestCodeSuffix': 'int',
    'pcapkit.const.icmpv6.extended_echo_reply_code:ExtendedEchoReplyCode': 'int',
    'pcapkit.const.icmpv6.extended_echo_request_code:ExtendedEchoRequestCode': 'int',
    'pcapkit.const.icmpv6.fmipv6_message_type:FMIPv6MessageType': 'int',
    'pcapkit.const.icmpv6.home_agent_address_discovery_reply_code:HomeAgentAddressDiscoveryReplyCode': 'int',
    'pcapkit.const.icmpv6.home_agent_address_discovery_request_code:HomeAgentAddressDiscoveryRequestCode': 'int',
    'pcapkit.const.icmpv6.mobile_prefix_advertisement_code:MobilePrefixAdvertisementCode': 'int',
    'pcapkit.const.icmpv6.mobile_prefix_solicitation_code:MobilePrefixSolicitationCode': 'int',
    'pcapkit.const.icmpv6.nd_option:NDOption': 'int',
    'pcapkit.const.icmpv6.node_information_query_code:NodeInformationQueryCode': 'int',
    'pcapkit.const.icmpv6.node_information_response_code:NodeInformationResponseCode': 'int',
    'pcapkit.const.icmpv6.p_field:PField': 'int',
    'pcapkit.const.icmpv6.parameter_problem_code:ParameterProblemCode': 'int',
    'pcapkit.const.icmpv6.qtype:Qtype': 'int',
    'pcapkit.const.icmpv6.router_preference:RouterPreference': 'int',
    'pcapkit.const.icmpv6.router_renumbering_code:RouterRenumberingCode': 'int',
    'pcapkit.const.icmpv6.time_exceeded_code:TimeExceededCode': 'int',
    'pcapkit.const.icmpv6.type:Type': 'int',
}
