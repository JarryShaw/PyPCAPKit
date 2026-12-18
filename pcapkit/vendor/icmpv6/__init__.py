# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` Vendor Crawlers
=================================================================================

.. module:: pcapkit.vendor.icmpv6

This module contains all vendor crawlers of
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` implementations. Available
enumerations include:

.. list-table::

   * - :class:`ICMPv6_Type <pcapkit.vendor.icmpv6.type.Type>`
     - ICMPv6 Type Numbers [*]_
   * - :class:`ICMPv6_DestinationUnreachableCode <pcapkit.vendor.icmpv6.destination_unreachable_code.DestinationUnreachableCode>`
     - ICMPv6 Destination Unreachable Codes [*]_
   * - :class:`ICMPv6_TimeExceededCode <pcapkit.vendor.icmpv6.time_exceeded_code.TimeExceededCode>`
     - ICMPv6 Time Exceeded Codes [*]_
   * - :class:`ICMPv6_ParameterProblemCode <pcapkit.vendor.icmpv6.parameter_problem_code.ParameterProblemCode>`
     - ICMPv6 Parameter Problem Codes [*]_
   * - :class:`ICMPv6_FMIPv6MessageType <pcapkit.vendor.icmpv6.fmipv6_message_type.FMIPv6MessageType>`
     - FMIPv6 Message Types [*]_
   * - :class:`ICMPv6_NDOption <pcapkit.vendor.icmpv6.nd_option.NDOption>`
     - IPv6 Neighbor Discovery Option Formats [*]_
   * - :class:`ICMPv6_RouterPreference <pcapkit.vendor.icmpv6.router_preference.RouterPreference>`
     - Router Selection Preferences [*]_
   * - :class:`ICMPv6_Qtype <pcapkit.vendor.icmpv6.qtype.Qtype>`
     - ICMPv6 Node Information Qtypes [*]_
   * - :class:`ICMPv6_AROStatus <pcapkit.vendor.icmpv6.aro_status.AROStatus>`
     - Address Registration Option Status Values [*]_
   * - :class:`ICMPv6_DuplicateAddressRequestCodeSuffix <pcapkit.vendor.icmpv6.duplicate_address_request_code_suffix.DuplicateAddressRequestCodeSuffix>`
     - ICMPv6 Duplicate Address Request Code Suffixes [*]_
   * - :class:`ICMPv6_DuplicateAddressConfirmationCodeSuffix <pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix.DuplicateAddressConfirmationCodeSuffix>`
     - ICMPv6 Duplicate Address Confirmation Code Suffixes [*]_
   * - :class:`ICMPv6_PField <pcapkit.vendor.icmpv6.p_field.PField>`
     - ICMPv6 P-Field Values [*]_

.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-types
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-type-1
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-type-3
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-type-4
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-4
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-5
.. [*] https://www.rfc-editor.org/rfc/rfc4191.html#section-2.1
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-10
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#address-registration
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-type-157-code-suffix
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-type-158-code-suffix
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#p-field-values

"""

from pcapkit.vendor.icmpv6.aro_status import AROStatus as ICMPv6_AROStatus
from pcapkit.vendor.icmpv6.destination_unreachable_code import \
    DestinationUnreachableCode as ICMPv6_DestinationUnreachableCode
from pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix import \
    DuplicateAddressConfirmationCodeSuffix as ICMPv6_DuplicateAddressConfirmationCodeSuffix
from pcapkit.vendor.icmpv6.duplicate_address_request_code_suffix import \
    DuplicateAddressRequestCodeSuffix as ICMPv6_DuplicateAddressRequestCodeSuffix
from pcapkit.vendor.icmpv6.fmipv6_message_type import FMIPv6MessageType as ICMPv6_FMIPv6MessageType
from pcapkit.vendor.icmpv6.nd_option import NDOption as ICMPv6_NDOption
from pcapkit.vendor.icmpv6.p_field import PField as ICMPv6_PField
from pcapkit.vendor.icmpv6.parameter_problem_code import \
    ParameterProblemCode as ICMPv6_ParameterProblemCode
from pcapkit.vendor.icmpv6.qtype import Qtype as ICMPv6_Qtype
from pcapkit.vendor.icmpv6.router_preference import RouterPreference as ICMPv6_RouterPreference
from pcapkit.vendor.icmpv6.time_exceeded_code import TimeExceededCode as ICMPv6_TimeExceededCode
from pcapkit.vendor.icmpv6.type import Type as ICMPv6_Type

__all__ = [
    'ICMPv6_Type',
    'ICMPv6_DestinationUnreachableCode', 'ICMPv6_TimeExceededCode', 'ICMPv6_ParameterProblemCode',
    'ICMPv6_FMIPv6MessageType', 'ICMPv6_NDOption', 'ICMPv6_RouterPreference', 'ICMPv6_Qtype', 'ICMPv6_AROStatus',
    'ICMPv6_DuplicateAddressRequestCodeSuffix', 'ICMPv6_DuplicateAddressConfirmationCodeSuffix', 'ICMPv6_PField',
]
