# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` Constant Enumerations
=======================================================================================

.. module:: pcapkit.const.icmp

This module contains all constant enumerations of
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` implementations. Available
enumerations include:

.. list-table::

   * - :class:`ICMP_Type <pcapkit.const.icmp.type.Type>`
     - ICMP Type Numbers [*]_
   * - :class:`ICMP_DestinationUnreachableCode <pcapkit.const.icmp.destination_unreachable_code.DestinationUnreachableCode>`
     - ICMP Destination Unreachable Codes [*]_
   * - :class:`ICMP_TimeExceededCode <pcapkit.const.icmp.time_exceeded_code.TimeExceededCode>`
     - ICMP Time Exceeded Codes [*]_
   * - :class:`ICMP_ParameterProblemCode <pcapkit.const.icmp.parameter_problem_code.ParameterProblemCode>`
     - ICMP Parameter Problem Codes [*]_
   * - :class:`ICMP_ExtensionClass <pcapkit.const.icmp.extension_class.ExtensionClass>`
     - ICMP Extension Object Classes [*]_
   * - :class:`ICMP_MPLSLabelStackSubtype <pcapkit.const.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype>`
     - MPLS Label Stack Class Sub-types [*]_
   * - :class:`ICMP_InterfaceInformationSubtype <pcapkit.const.icmp.interface_information_subtype.InterfaceInformationSubtype>`
     - Interface Information Object Sub-types [*]_
   * - :class:`ICMP_InterfaceRole <pcapkit.const.icmp.interface_role.InterfaceRole>`
     - Interface Information Object Interface Roles [*]_
   * - :class:`ICMP_InterfaceIdentificationSubtype <pcapkit.const.icmp.interface_identification_subtype.InterfaceIdentificationSubtype>`
     - Interface Identification Object Sub-types [*]_
   * - :class:`ICMP_ExtendedInformationSubtype <pcapkit.const.icmp.extended_information_subtype.ExtendedInformationSubtype>`
     - Extended Information Sub-types [*]_
   * - :class:`ICMP_ReflectAllSubtype <pcapkit.const.icmp.reflect_all_subtype.ReflectAllSubtype>`
     - Reflect All Sub-types [*]_
   * - :class:`ICMP_MobilitySubtype <pcapkit.const.icmp.mobility_subtype.MobilitySubtype>`
     - Experimental Mobility Protocol Subtypes [*]_
   * - :class:`ICMP_CARDOptionType <pcapkit.const.icmp.card_option_type.CARDOptionType>`
     - CARD Option Types [*]_
   * - :class:`ICMP_CXTPMessageType <pcapkit.const.icmp.cxtp_message_type.CXTPMessageType>`
     - CXTP Message Types [*]_
   * - :class:`ICMP_FMIPv4OptionType <pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType>`
     - FMIPv4 Option Types [*]_
   * - :class:`ICMP_FMIPv4AddressCode <pcapkit.const.icmp.fmipv4_address_code.FMIPv4AddressCode>`
     - FMIPv4 New IPv4 Address Option Codes [*]_
   * - :class:`ICMP_RedirectCode <pcapkit.const.icmp.redirect_code.RedirectCode>`
     - ICMP Redirect Codes [*]_
   * - :class:`ICMP_AlternateHostAddressCode <pcapkit.const.icmp.alternate_host_address_code.AlternateHostAddressCode>`
     - ICMP Alternate Host Address Codes [*]_
   * - :class:`ICMP_RouterAdvertisementCode <pcapkit.const.icmp.router_advertisement_code.RouterAdvertisementCode>`
     - ICMP Router Advertisement Codes [*]_
   * - :class:`ICMP_PhoturisCode <pcapkit.const.icmp.photuris_code.PhoturisCode>`
     - ICMP Photuris Codes [*]_
   * - :class:`ICMP_ExtendedEchoRequestCode <pcapkit.const.icmp.extended_echo_request_code.ExtendedEchoRequestCode>`
     - ICMP Extended Echo Request Codes [*]_
   * - :class:`ICMP_ExtendedEchoReplyCode <pcapkit.const.icmp.extended_echo_reply_code.ExtendedEchoReplyCode>`
     - ICMP Extended Echo Reply Codes [*]_
   * - :class:`ICMP_EchoReplyCode <pcapkit.const.icmp.echo_reply_code.EchoReplyCode>`
     - ICMP Echo Reply Codes [*]_
   * - :class:`ICMP_SourceQuenchCode <pcapkit.const.icmp.source_quench_code.SourceQuenchCode>`
     - ICMP Source Quench Codes [*]_
   * - :class:`ICMP_EchoCode <pcapkit.const.icmp.echo_code.EchoCode>`
     - ICMP Echo Codes [*]_
   * - :class:`ICMP_RouterSolicitationCode <pcapkit.const.icmp.router_solicitation_code.RouterSolicitationCode>`
     - ICMP Router Solicitation Codes [*]_
   * - :class:`ICMP_TimestampCode <pcapkit.const.icmp.timestamp_code.TimestampCode>`
     - ICMP Timestamp Codes [*]_
   * - :class:`ICMP_TimestampReplyCode <pcapkit.const.icmp.timestamp_reply_code.TimestampReplyCode>`
     - ICMP Timestamp Reply Codes [*]_
   * - :class:`ICMP_InformationRequestCode <pcapkit.const.icmp.information_request_code.InformationRequestCode>`
     - ICMP Information Request Codes [*]_
   * - :class:`ICMP_InformationReplyCode <pcapkit.const.icmp.information_reply_code.InformationReplyCode>`
     - ICMP Information Reply Codes [*]_
   * - :class:`ICMP_AddressMaskRequestCode <pcapkit.const.icmp.address_mask_request_code.AddressMaskRequestCode>`
     - ICMP Address Mask Request Codes [*]_
   * - :class:`ICMP_AddressMaskReplyCode <pcapkit.const.icmp.address_mask_reply_code.AddressMaskReplyCode>`
     - ICMP Address Mask Reply Codes [*]_

.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-types
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-classes
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-1
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-2
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-2-if-roles
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-3
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-4
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-ext-class-6
.. [*] https://www.iana.org/assignments/ex-mobility-subtypes/ex-mobility-subtypes.xhtml#ex-mobility-subtypes-1
.. [*] https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers.xhtml#mobileip-numbers-3
   and https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-5
.. [*] https://www.rfc-editor.org/rfc/rfc4067#section-2.5
.. [*] https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers.xhtml#mobileip-numbers-3
.. [*] https://www.rfc-editor.org/rfc/rfc4988#section-6.2
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-5
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-6
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-9
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-40
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-42
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-43
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-0
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-4
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-8
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-10
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-13
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-14
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-15
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-16
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-17
.. [*] https://www.iana.org/assignments/icmp-parameters/icmp-parameters.xhtml#icmp-parameters-codes-18

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.icmp.address_mask_reply_code import \
        AddressMaskReplyCode as ICMP_AddressMaskReplyCode
    from pcapkit.const.icmp.address_mask_request_code import \
        AddressMaskRequestCode as ICMP_AddressMaskRequestCode
    from pcapkit.const.icmp.alternate_host_address_code import \
        AlternateHostAddressCode as ICMP_AlternateHostAddressCode
    from pcapkit.const.icmp.card_option_type import CARDOptionType as ICMP_CARDOptionType
    from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType as ICMP_CXTPMessageType
    from pcapkit.const.icmp.destination_unreachable_code import \
        DestinationUnreachableCode as ICMP_DestinationUnreachableCode
    from pcapkit.const.icmp.echo_code import EchoCode as ICMP_EchoCode
    from pcapkit.const.icmp.echo_reply_code import EchoReplyCode as ICMP_EchoReplyCode
    from pcapkit.const.icmp.extended_echo_reply_code import \
        ExtendedEchoReplyCode as ICMP_ExtendedEchoReplyCode
    from pcapkit.const.icmp.extended_echo_request_code import \
        ExtendedEchoRequestCode as ICMP_ExtendedEchoRequestCode
    from pcapkit.const.icmp.extended_information_subtype import \
        ExtendedInformationSubtype as ICMP_ExtendedInformationSubtype
    from pcapkit.const.icmp.extension_class import ExtensionClass as ICMP_ExtensionClass
    from pcapkit.const.icmp.fmipv4_address_code import FMIPv4AddressCode as ICMP_FMIPv4AddressCode
    from pcapkit.const.icmp.fmipv4_option_type import FMIPv4OptionType as ICMP_FMIPv4OptionType
    from pcapkit.const.icmp.information_reply_code import \
        InformationReplyCode as ICMP_InformationReplyCode
    from pcapkit.const.icmp.information_request_code import \
        InformationRequestCode as ICMP_InformationRequestCode
    from pcapkit.const.icmp.interface_identification_subtype import \
        InterfaceIdentificationSubtype as ICMP_InterfaceIdentificationSubtype
    from pcapkit.const.icmp.interface_information_subtype import \
        InterfaceInformationSubtype as ICMP_InterfaceInformationSubtype
    from pcapkit.const.icmp.interface_role import InterfaceRole as ICMP_InterfaceRole
    from pcapkit.const.icmp.mobility_subtype import MobilitySubtype as ICMP_MobilitySubtype
    from pcapkit.const.icmp.mpls_label_stack_subtype import \
        MPLSLabelStackSubtype as ICMP_MPLSLabelStackSubtype
    from pcapkit.const.icmp.parameter_problem_code import \
        ParameterProblemCode as ICMP_ParameterProblemCode
    from pcapkit.const.icmp.photuris_code import PhoturisCode as ICMP_PhoturisCode
    from pcapkit.const.icmp.redirect_code import RedirectCode as ICMP_RedirectCode
    from pcapkit.const.icmp.reflect_all_subtype import ReflectAllSubtype as ICMP_ReflectAllSubtype
    from pcapkit.const.icmp.router_advertisement_code import \
        RouterAdvertisementCode as ICMP_RouterAdvertisementCode
    from pcapkit.const.icmp.router_solicitation_code import \
        RouterSolicitationCode as ICMP_RouterSolicitationCode
    from pcapkit.const.icmp.source_quench_code import SourceQuenchCode as ICMP_SourceQuenchCode
    from pcapkit.const.icmp.time_exceeded_code import TimeExceededCode as ICMP_TimeExceededCode
    from pcapkit.const.icmp.timestamp_code import TimestampCode as ICMP_TimestampCode
    from pcapkit.const.icmp.timestamp_reply_code import \
        TimestampReplyCode as ICMP_TimestampReplyCode
    from pcapkit.const.icmp.type import Type as ICMP_Type

__all__ = [
    'ICMP_Type',
    'ICMP_DestinationUnreachableCode', 'ICMP_TimeExceededCode', 'ICMP_ParameterProblemCode',
    'ICMP_ExtensionClass', 'ICMP_MPLSLabelStackSubtype', 'ICMP_InterfaceInformationSubtype',
    'ICMP_InterfaceRole', 'ICMP_InterfaceIdentificationSubtype', 'ICMP_ExtendedInformationSubtype',
    'ICMP_ReflectAllSubtype',
    'ICMP_MobilitySubtype', 'ICMP_CARDOptionType', 'ICMP_CXTPMessageType', 'ICMP_FMIPv4OptionType',
    'ICMP_FMIPv4AddressCode',
    'ICMP_RedirectCode', 'ICMP_AlternateHostAddressCode', 'ICMP_RouterAdvertisementCode', 'ICMP_PhoturisCode',
    'ICMP_ExtendedEchoRequestCode', 'ICMP_ExtendedEchoReplyCode',
    'ICMP_EchoReplyCode', 'ICMP_SourceQuenchCode', 'ICMP_EchoCode', 'ICMP_RouterSolicitationCode',
    'ICMP_TimestampCode', 'ICMP_TimestampReplyCode', 'ICMP_InformationRequestCode', 'ICMP_InformationReplyCode',
    'ICMP_AddressMaskRequestCode', 'ICMP_AddressMaskReplyCode',
]

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'ICMP_Type': ('type', 'Type'),
    'ICMP_DestinationUnreachableCode': ('destination_unreachable_code', 'DestinationUnreachableCode'),
    'ICMP_TimeExceededCode': ('time_exceeded_code', 'TimeExceededCode'),
    'ICMP_ParameterProblemCode': ('parameter_problem_code', 'ParameterProblemCode'),
    'ICMP_ExtensionClass': ('extension_class', 'ExtensionClass'),
    'ICMP_MPLSLabelStackSubtype': ('mpls_label_stack_subtype', 'MPLSLabelStackSubtype'),
    'ICMP_InterfaceInformationSubtype': ('interface_information_subtype', 'InterfaceInformationSubtype'),
    'ICMP_InterfaceRole': ('interface_role', 'InterfaceRole'),
    'ICMP_InterfaceIdentificationSubtype': ('interface_identification_subtype', 'InterfaceIdentificationSubtype'),
    'ICMP_ExtendedInformationSubtype': ('extended_information_subtype', 'ExtendedInformationSubtype'),
    'ICMP_ReflectAllSubtype': ('reflect_all_subtype', 'ReflectAllSubtype'),
    'ICMP_MobilitySubtype': ('mobility_subtype', 'MobilitySubtype'),
    'ICMP_CARDOptionType': ('card_option_type', 'CARDOptionType'),
    'ICMP_CXTPMessageType': ('cxtp_message_type', 'CXTPMessageType'),
    'ICMP_FMIPv4OptionType': ('fmipv4_option_type', 'FMIPv4OptionType'),
    'ICMP_FMIPv4AddressCode': ('fmipv4_address_code', 'FMIPv4AddressCode'),
    'ICMP_RedirectCode': ('redirect_code', 'RedirectCode'),
    'ICMP_AlternateHostAddressCode': ('alternate_host_address_code', 'AlternateHostAddressCode'),
    'ICMP_RouterAdvertisementCode': ('router_advertisement_code', 'RouterAdvertisementCode'),
    'ICMP_PhoturisCode': ('photuris_code', 'PhoturisCode'),
    'ICMP_ExtendedEchoRequestCode': ('extended_echo_request_code', 'ExtendedEchoRequestCode'),
    'ICMP_ExtendedEchoReplyCode': ('extended_echo_reply_code', 'ExtendedEchoReplyCode'),
    'ICMP_EchoReplyCode': ('echo_reply_code', 'EchoReplyCode'),
    'ICMP_SourceQuenchCode': ('source_quench_code', 'SourceQuenchCode'),
    'ICMP_EchoCode': ('echo_code', 'EchoCode'),
    'ICMP_RouterSolicitationCode': ('router_solicitation_code', 'RouterSolicitationCode'),
    'ICMP_TimestampCode': ('timestamp_code', 'TimestampCode'),
    'ICMP_TimestampReplyCode': ('timestamp_reply_code', 'TimestampReplyCode'),
    'ICMP_InformationRequestCode': ('information_request_code', 'InformationRequestCode'),
    'ICMP_InformationReplyCode': ('information_reply_code', 'InformationReplyCode'),
    'ICMP_AddressMaskRequestCode': ('address_mask_request_code', 'AddressMaskRequestCode'),
    'ICMP_AddressMaskReplyCode': ('address_mask_reply_code', 'AddressMaskReplyCode'),
})
