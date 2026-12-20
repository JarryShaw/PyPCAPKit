===========================================================================
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6` Vendor Crawlers
===========================================================================

.. module:: pcapkit.vendor.icmpv6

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
   * - :class:`ICMPv6_RouterRenumberingCode <pcapkit.vendor.icmpv6.router_renumbering_code.RouterRenumberingCode>`
     - ICMPv6 Router Renumbering Codes [*]_
   * - :class:`ICMPv6_NodeInformationQueryCode <pcapkit.vendor.icmpv6.node_information_query_code.NodeInformationQueryCode>`
     - ICMPv6 Node Information Query Codes [*]_
   * - :class:`ICMPv6_NodeInformationResponseCode <pcapkit.vendor.icmpv6.node_information_response_code.NodeInformationResponseCode>`
     - ICMPv6 Node Information Response Codes [*]_
   * - :class:`ICMPv6_ExtendedEchoRequestCode <pcapkit.vendor.icmpv6.extended_echo_request_code.ExtendedEchoRequestCode>`
     - ICMPv6 Extended Echo Request Codes [*]_
   * - :class:`ICMPv6_ExtendedEchoReplyCode <pcapkit.vendor.icmpv6.extended_echo_reply_code.ExtendedEchoReplyCode>`
     - ICMPv6 Extended Echo Reply Codes [*]_
   * - :class:`ICMPv6_HomeAgentAddressDiscoveryRequestCode <pcapkit.vendor.icmpv6.home_agent_address_discovery_request_code.HomeAgentAddressDiscoveryRequestCode>`
     - ICMPv6 Home Agent Address Discovery Request Codes [*]_
   * - :class:`ICMPv6_HomeAgentAddressDiscoveryReplyCode <pcapkit.vendor.icmpv6.home_agent_address_discovery_reply_code.HomeAgentAddressDiscoveryReplyCode>`
     - ICMPv6 Home Agent Address Discovery Reply Codes [*]_
   * - :class:`ICMPv6_MobilePrefixSolicitationCode <pcapkit.vendor.icmpv6.mobile_prefix_solicitation_code.MobilePrefixSolicitationCode>`
     - ICMPv6 Mobile Prefix Solicitation Codes [*]_
   * - :class:`ICMPv6_MobilePrefixAdvertisementCode <pcapkit.vendor.icmpv6.mobile_prefix_advertisement_code.MobilePrefixAdvertisementCode>`
     - ICMPv6 Mobile Prefix Advertisement Codes [*]_

.. versionadded:: 1.6.0

ICMPv6 Type Numbers
====================

.. module:: pcapkit.vendor.icmpv6.type

Generates :class:`pcapkit.const.icmpv6.type.Type`.

.. autoclass:: pcapkit.vendor.icmpv6.type.Type
   :members: FLAG
   :show-inheritance:

ICMPv6 Destination Unreachable Codes
======================================

.. module:: pcapkit.vendor.icmpv6.destination_unreachable_code

Generates :class:`pcapkit.const.icmpv6.destination_unreachable_code.DestinationUnreachableCode`.

.. autoclass:: pcapkit.vendor.icmpv6.destination_unreachable_code.DestinationUnreachableCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Time Exceeded Codes
============================

.. module:: pcapkit.vendor.icmpv6.time_exceeded_code

Generates :class:`pcapkit.const.icmpv6.time_exceeded_code.TimeExceededCode`.

.. autoclass:: pcapkit.vendor.icmpv6.time_exceeded_code.TimeExceededCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Parameter Problem Codes
================================

.. module:: pcapkit.vendor.icmpv6.parameter_problem_code

Generates :class:`pcapkit.const.icmpv6.parameter_problem_code.ParameterProblemCode`.

.. autoclass:: pcapkit.vendor.icmpv6.parameter_problem_code.ParameterProblemCode
   :members: FLAG
   :show-inheritance:

FMIPv6 Message Types
====================

.. module:: pcapkit.vendor.icmpv6.fmipv6_message_type

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.fmipv6_message_type.FMIPv6MessageType`.

.. autoclass:: pcapkit.vendor.icmpv6.fmipv6_message_type.FMIPv6MessageType
   :members: FLAG, LINK
   :show-inheritance:

IPv6 Neighbor Discovery Option Formats
=======================================

.. module:: pcapkit.vendor.icmpv6.nd_option

.. versionadded:: 1.9.0

Generates :class:`pcapkit.const.icmpv6.nd_option.NDOption`.

.. autoclass:: pcapkit.vendor.icmpv6.nd_option.NDOption
   :members: FLAG
   :show-inheritance:

Router Selection Preferences
=============================

.. module:: pcapkit.vendor.icmpv6.router_preference

.. versionadded:: 1.9.0

Generates :class:`pcapkit.const.icmpv6.router_preference.RouterPreference`.

.. autoclass:: pcapkit.vendor.icmpv6.router_preference.RouterPreference
   :members: FLAG
   :show-inheritance:

ICMPv6 Node Information Qtypes
===============================

.. module:: pcapkit.vendor.icmpv6.qtype

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.qtype.Qtype`.

.. autoclass:: pcapkit.vendor.icmpv6.qtype.Qtype
   :members: FLAG
   :show-inheritance:

Address Registration Option Status Values
==========================================

.. module:: pcapkit.vendor.icmpv6.aro_status

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.aro_status.AROStatus`.

.. autoclass:: pcapkit.vendor.icmpv6.aro_status.AROStatus
   :members: FLAG
   :show-inheritance:

ICMPv6 Duplicate Address Request Code Suffixes
===============================================

.. module:: pcapkit.vendor.icmpv6.duplicate_address_request_code_suffix

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.duplicate_address_request_code_suffix.DuplicateAddressRequestCodeSuffix`.

.. autoclass:: pcapkit.vendor.icmpv6.duplicate_address_request_code_suffix.DuplicateAddressRequestCodeSuffix
   :members: FLAG
   :show-inheritance:

ICMPv6 Duplicate Address Confirmation Code Suffixes
====================================================

.. module:: pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.duplicate_address_confirmation_code_suffix.DuplicateAddressConfirmationCodeSuffix`.

.. autoclass:: pcapkit.vendor.icmpv6.duplicate_address_confirmation_code_suffix.DuplicateAddressConfirmationCodeSuffix
   :members: FLAG
   :show-inheritance:

ICMPv6 P-Field Values
======================

.. module:: pcapkit.vendor.icmpv6.p_field

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.p_field.PField`.

.. autoclass:: pcapkit.vendor.icmpv6.p_field.PField
   :members: FLAG
   :show-inheritance:

ICMPv6 Router Renumbering Codes
================================

.. module:: pcapkit.vendor.icmpv6.router_renumbering_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.router_renumbering_code.RouterRenumberingCode`.

.. autoclass:: pcapkit.vendor.icmpv6.router_renumbering_code.RouterRenumberingCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Node Information Query Codes
====================================

.. module:: pcapkit.vendor.icmpv6.node_information_query_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.node_information_query_code.NodeInformationQueryCode`.

.. autoclass:: pcapkit.vendor.icmpv6.node_information_query_code.NodeInformationQueryCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Node Information Response Codes
=======================================

.. module:: pcapkit.vendor.icmpv6.node_information_response_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.node_information_response_code.NodeInformationResponseCode`.

.. autoclass:: pcapkit.vendor.icmpv6.node_information_response_code.NodeInformationResponseCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Extended Echo Request Codes
===================================

.. module:: pcapkit.vendor.icmpv6.extended_echo_request_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.extended_echo_request_code.ExtendedEchoRequestCode`.

.. autoclass:: pcapkit.vendor.icmpv6.extended_echo_request_code.ExtendedEchoRequestCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Extended Echo Reply Codes
=================================

.. module:: pcapkit.vendor.icmpv6.extended_echo_reply_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.extended_echo_reply_code.ExtendedEchoReplyCode`.

.. autoclass:: pcapkit.vendor.icmpv6.extended_echo_reply_code.ExtendedEchoReplyCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Home Agent Address Discovery Request Codes
==================================================

.. module:: pcapkit.vendor.icmpv6.home_agent_address_discovery_request_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.home_agent_address_discovery_request_code.HomeAgentAddressDiscoveryRequestCode`.

.. autoclass:: pcapkit.vendor.icmpv6.home_agent_address_discovery_request_code.HomeAgentAddressDiscoveryRequestCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Home Agent Address Discovery Reply Codes
================================================

.. module:: pcapkit.vendor.icmpv6.home_agent_address_discovery_reply_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.home_agent_address_discovery_reply_code.HomeAgentAddressDiscoveryReplyCode`.

.. autoclass:: pcapkit.vendor.icmpv6.home_agent_address_discovery_reply_code.HomeAgentAddressDiscoveryReplyCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Mobile Prefix Solicitation Codes
========================================

.. module:: pcapkit.vendor.icmpv6.mobile_prefix_solicitation_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.mobile_prefix_solicitation_code.MobilePrefixSolicitationCode`.

.. autoclass:: pcapkit.vendor.icmpv6.mobile_prefix_solicitation_code.MobilePrefixSolicitationCode
   :members: FLAG
   :show-inheritance:

ICMPv6 Mobile Prefix Advertisement Codes
=========================================

.. module:: pcapkit.vendor.icmpv6.mobile_prefix_advertisement_code

.. versionadded:: 1.13.0

Generates :class:`pcapkit.const.icmpv6.mobile_prefix_advertisement_code.MobilePrefixAdvertisementCode`.

.. autoclass:: pcapkit.vendor.icmpv6.mobile_prefix_advertisement_code.MobilePrefixAdvertisementCode
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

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
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-16
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-17
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-18
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-type-160
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-type-161
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-21
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-22
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-23
.. [*] https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml#icmpv6-parameters-codes-24
