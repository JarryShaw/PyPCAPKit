# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` Vendor Crawlers
=================================================================================

.. module:: pcapkit.vendor.icmp

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` implementations. Available
enumerations include:

.. list-table::

   * - :class:`ICMP_Type <pcapkit.vendor.icmp.type.Type>`
     - ICMP Type Numbers [*]_
   * - :class:`ICMP_DestinationUnreachableCode <pcapkit.vendor.icmp.destination_unreachable_code.DestinationUnreachableCode>`
     - ICMP Destination Unreachable Codes [*]_
   * - :class:`ICMP_TimeExceededCode <pcapkit.vendor.icmp.time_exceeded_code.TimeExceededCode>`
     - ICMP Time Exceeded Codes [*]_
   * - :class:`ICMP_ParameterProblemCode <pcapkit.vendor.icmp.parameter_problem_code.ParameterProblemCode>`
     - ICMP Parameter Problem Codes [*]_
   * - :class:`ICMP_ExtensionClass <pcapkit.vendor.icmp.extension_class.ExtensionClass>`
     - ICMP Extension Object Classes [*]_
   * - :class:`ICMP_MPLSLabelStackSubtype <pcapkit.vendor.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype>`
     - MPLS Label Stack Class Sub-types [*]_
   * - :class:`ICMP_InterfaceInformationSubtype <pcapkit.vendor.icmp.interface_information_subtype.InterfaceInformationSubtype>`
     - Interface Information Object Sub-types [*]_
   * - :class:`ICMP_InterfaceRole <pcapkit.vendor.icmp.interface_role.InterfaceRole>`
     - Interface Information Object Interface Roles [*]_
   * - :class:`ICMP_InterfaceIdentificationSubtype <pcapkit.vendor.icmp.interface_identification_subtype.InterfaceIdentificationSubtype>`
     - Interface Identification Object Sub-types [*]_
   * - :class:`ICMP_ExtendedInformationSubtype <pcapkit.vendor.icmp.extended_information_subtype.ExtendedInformationSubtype>`
     - Extended Information Sub-types [*]_
   * - :class:`ICMP_ReflectAllSubtype <pcapkit.vendor.icmp.reflect_all_subtype.ReflectAllSubtype>`
     - Reflect All Sub-types [*]_
   * - :class:`ICMP_MobilitySubtype <pcapkit.vendor.icmp.mobility_subtype.MobilitySubtype>`
     - Experimental Mobility Protocol Subtypes [*]_
   * - :class:`ICMP_CARDOptionType <pcapkit.vendor.icmp.card_option_type.CARDOptionType>`
     - CARD Option Types [*]_
   * - :class:`ICMP_CXTPMessageType <pcapkit.vendor.icmp.cxtp_message_type.CXTPMessageType>`
     - CXTP Message Types [*]_
   * - :class:`ICMP_FMIPv4OptionType <pcapkit.vendor.icmp.fmipv4_option_type.FMIPv4OptionType>`
     - FMIPv4 Option Types [*]_
   * - :class:`ICMP_FMIPv4AddressCode <pcapkit.vendor.icmp.fmipv4_address_code.FMIPv4AddressCode>`
     - FMIPv4 New IPv4 Address Option Codes [*]_
   * - :class:`ICMP_RedirectCode <pcapkit.vendor.icmp.redirect_code.RedirectCode>`
     - ICMP Redirect Codes [*]_
   * - :class:`ICMP_AlternateHostAddressCode <pcapkit.vendor.icmp.alternate_host_address_code.AlternateHostAddressCode>`
     - ICMP Alternate Host Address Codes [*]_
   * - :class:`ICMP_RouterAdvertisementCode <pcapkit.vendor.icmp.router_advertisement_code.RouterAdvertisementCode>`
     - ICMP Router Advertisement Codes [*]_
   * - :class:`ICMP_PhoturisCode <pcapkit.vendor.icmp.photuris_code.PhoturisCode>`
     - ICMP Photuris Codes [*]_
   * - :class:`ICMP_ExtendedEchoRequestCode <pcapkit.vendor.icmp.extended_echo_request_code.ExtendedEchoRequestCode>`
     - ICMP Extended Echo Request Codes [*]_
   * - :class:`ICMP_ExtendedEchoReplyCode <pcapkit.vendor.icmp.extended_echo_reply_code.ExtendedEchoReplyCode>`
     - ICMP Extended Echo Reply Codes [*]_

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

"""

from pcapkit.vendor.icmp.alternate_host_address_code import \
    AlternateHostAddressCode as ICMP_AlternateHostAddressCode
from pcapkit.vendor.icmp.card_option_type import CARDOptionType as ICMP_CARDOptionType
from pcapkit.vendor.icmp.cxtp_message_type import CXTPMessageType as ICMP_CXTPMessageType
from pcapkit.vendor.icmp.destination_unreachable_code import \
    DestinationUnreachableCode as ICMP_DestinationUnreachableCode
from pcapkit.vendor.icmp.extended_echo_reply_code import \
    ExtendedEchoReplyCode as ICMP_ExtendedEchoReplyCode
from pcapkit.vendor.icmp.extended_echo_request_code import \
    ExtendedEchoRequestCode as ICMP_ExtendedEchoRequestCode
from pcapkit.vendor.icmp.extended_information_subtype import \
    ExtendedInformationSubtype as ICMP_ExtendedInformationSubtype
from pcapkit.vendor.icmp.extension_class import ExtensionClass as ICMP_ExtensionClass
from pcapkit.vendor.icmp.fmipv4_address_code import FMIPv4AddressCode as ICMP_FMIPv4AddressCode
from pcapkit.vendor.icmp.fmipv4_option_type import FMIPv4OptionType as ICMP_FMIPv4OptionType
from pcapkit.vendor.icmp.interface_identification_subtype import \
    InterfaceIdentificationSubtype as ICMP_InterfaceIdentificationSubtype
from pcapkit.vendor.icmp.interface_information_subtype import \
    InterfaceInformationSubtype as ICMP_InterfaceInformationSubtype
from pcapkit.vendor.icmp.interface_role import InterfaceRole as ICMP_InterfaceRole
from pcapkit.vendor.icmp.mobility_subtype import MobilitySubtype as ICMP_MobilitySubtype
from pcapkit.vendor.icmp.mpls_label_stack_subtype import \
    MPLSLabelStackSubtype as ICMP_MPLSLabelStackSubtype
from pcapkit.vendor.icmp.parameter_problem_code import \
    ParameterProblemCode as ICMP_ParameterProblemCode
from pcapkit.vendor.icmp.photuris_code import PhoturisCode as ICMP_PhoturisCode
from pcapkit.vendor.icmp.redirect_code import RedirectCode as ICMP_RedirectCode
from pcapkit.vendor.icmp.reflect_all_subtype import ReflectAllSubtype as ICMP_ReflectAllSubtype
from pcapkit.vendor.icmp.router_advertisement_code import \
    RouterAdvertisementCode as ICMP_RouterAdvertisementCode
from pcapkit.vendor.icmp.time_exceeded_code import TimeExceededCode as ICMP_TimeExceededCode
from pcapkit.vendor.icmp.type import Type as ICMP_Type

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
]
