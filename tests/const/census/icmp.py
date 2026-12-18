# -*- coding: utf-8 -*-
"""The registries of :mod:`pcapkit.const.icmp`, for :mod:`tests.const.census`."""

#: Each registry, as ``module:QualName``, and its kind.
REGISTRIES = {
    'pcapkit.const.icmp.card_option_type:CARDOptionType': 'int',
    'pcapkit.const.icmp.cxtp_message_type:CXTPMessageType': 'int',
    'pcapkit.const.icmp.destination_unreachable_code:DestinationUnreachableCode': 'int',
    'pcapkit.const.icmp.extended_information_subtype:ExtendedInformationSubtype': 'int',
    'pcapkit.const.icmp.extension_class:ExtensionClass': 'int',
    'pcapkit.const.icmp.fmipv4_address_code:FMIPv4AddressCode': 'int',
    'pcapkit.const.icmp.fmipv4_option_type:FMIPv4OptionType': 'int',
    'pcapkit.const.icmp.interface_identification_subtype:InterfaceIdentificationSubtype': 'int',
    'pcapkit.const.icmp.interface_information_subtype:InterfaceInformationSubtype': 'flag',
    'pcapkit.const.icmp.interface_role:InterfaceRole': 'int',
    'pcapkit.const.icmp.mobility_subtype:MobilitySubtype': 'int',
    'pcapkit.const.icmp.mpls_label_stack_subtype:MPLSLabelStackSubtype': 'int',
    'pcapkit.const.icmp.parameter_problem_code:ParameterProblemCode': 'int',
    'pcapkit.const.icmp.reflect_all_subtype:ReflectAllSubtype': 'int',
    'pcapkit.const.icmp.time_exceeded_code:TimeExceededCode': 'int',
    'pcapkit.const.icmp.type:Type': 'int',
}
