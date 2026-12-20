===========================================================================
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` Vendor Crawlers
===========================================================================

.. module:: pcapkit.vendor.icmp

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
   * - :class:`ICMP_EchoReplyCode <pcapkit.vendor.icmp.echo_reply_code.EchoReplyCode>`
     - ICMP Echo Reply Codes [*]_
   * - :class:`ICMP_SourceQuenchCode <pcapkit.vendor.icmp.source_quench_code.SourceQuenchCode>`
     - ICMP Source Quench Codes [*]_
   * - :class:`ICMP_EchoCode <pcapkit.vendor.icmp.echo_code.EchoCode>`
     - ICMP Echo Codes [*]_
   * - :class:`ICMP_RouterSolicitationCode <pcapkit.vendor.icmp.router_solicitation_code.RouterSolicitationCode>`
     - ICMP Router Solicitation Codes [*]_
   * - :class:`ICMP_TimestampCode <pcapkit.vendor.icmp.timestamp_code.TimestampCode>`
     - ICMP Timestamp Codes [*]_
   * - :class:`ICMP_TimestampReplyCode <pcapkit.vendor.icmp.timestamp_reply_code.TimestampReplyCode>`
     - ICMP Timestamp Reply Codes [*]_
   * - :class:`ICMP_InformationRequestCode <pcapkit.vendor.icmp.information_request_code.InformationRequestCode>`
     - ICMP Information Request Codes [*]_
   * - :class:`ICMP_InformationReplyCode <pcapkit.vendor.icmp.information_reply_code.InformationReplyCode>`
     - ICMP Information Reply Codes [*]_
   * - :class:`ICMP_AddressMaskRequestCode <pcapkit.vendor.icmp.address_mask_request_code.AddressMaskRequestCode>`
     - ICMP Address Mask Request Codes [*]_
   * - :class:`ICMP_AddressMaskReplyCode <pcapkit.vendor.icmp.address_mask_reply_code.AddressMaskReplyCode>`
     - ICMP Address Mask Reply Codes [*]_

.. versionadded:: 1.6.0

ICMP Type Numbers
=================

.. module:: pcapkit.vendor.icmp.type

Generates :class:`pcapkit.const.icmp.type.Type`.

.. autoclass:: pcapkit.vendor.icmp.type.Type
   :members: FLAG
   :show-inheritance:

ICMP Destination Unreachable Codes
===================================

.. module:: pcapkit.vendor.icmp.destination_unreachable_code

Generates :class:`pcapkit.const.icmp.destination_unreachable_code.DestinationUnreachableCode`.

.. autoclass:: pcapkit.vendor.icmp.destination_unreachable_code.DestinationUnreachableCode
   :members: FLAG
   :show-inheritance:

ICMP Time Exceeded Codes
=========================

.. module:: pcapkit.vendor.icmp.time_exceeded_code

Generates :class:`pcapkit.const.icmp.time_exceeded_code.TimeExceededCode`.

.. autoclass:: pcapkit.vendor.icmp.time_exceeded_code.TimeExceededCode
   :members: FLAG
   :show-inheritance:

ICMP Parameter Problem Codes
==============================

.. module:: pcapkit.vendor.icmp.parameter_problem_code

Generates :class:`pcapkit.const.icmp.parameter_problem_code.ParameterProblemCode`.

.. autoclass:: pcapkit.vendor.icmp.parameter_problem_code.ParameterProblemCode
   :members: FLAG
   :show-inheritance:

ICMP Extension Object Classes
=============================

.. module:: pcapkit.vendor.icmp.extension_class

Generates :class:`pcapkit.const.icmp.extension_class.ExtensionClass`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.extension_class.ExtensionClass
   :members: FLAG, LINK
   :show-inheritance:

MPLS Label Stack Class Sub-types
================================

.. module:: pcapkit.vendor.icmp.mpls_label_stack_subtype

Generates :class:`pcapkit.const.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.mpls_label_stack_subtype.MPLSLabelStackSubtype
   :members: FLAG, LINK
   :show-inheritance:

Interface Information Object Sub-types
======================================

.. module:: pcapkit.vendor.icmp.interface_information_subtype

Generates :class:`pcapkit.const.icmp.interface_information_subtype.InterfaceInformationSubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.interface_information_subtype.InterfaceInformationSubtype
   :members: FLAG, LINK
   :show-inheritance:

Interface Information Object Interface Roles
============================================

.. module:: pcapkit.vendor.icmp.interface_role

Generates :class:`pcapkit.const.icmp.interface_role.InterfaceRole`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.interface_role.InterfaceRole
   :members: FLAG, LINK
   :show-inheritance:

Interface Identification Object Sub-types
=========================================

.. module:: pcapkit.vendor.icmp.interface_identification_subtype

Generates :class:`pcapkit.const.icmp.interface_identification_subtype.InterfaceIdentificationSubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.interface_identification_subtype.InterfaceIdentificationSubtype
   :members: FLAG, LINK
   :show-inheritance:

Extended Information Sub-types
==============================

.. module:: pcapkit.vendor.icmp.extended_information_subtype

Generates :class:`pcapkit.const.icmp.extended_information_subtype.ExtendedInformationSubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.extended_information_subtype.ExtendedInformationSubtype
   :members: FLAG, LINK
   :show-inheritance:

Reflect All Sub-types
=====================

.. module:: pcapkit.vendor.icmp.reflect_all_subtype

Generates :class:`pcapkit.const.icmp.reflect_all_subtype.ReflectAllSubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.reflect_all_subtype.ReflectAllSubtype
   :members: FLAG, LINK
   :show-inheritance:

Experimental Mobility Protocol Subtypes
=======================================

.. module:: pcapkit.vendor.icmp.mobility_subtype

Generates :class:`pcapkit.const.icmp.mobility_subtype.MobilitySubtype`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.mobility_subtype.MobilitySubtype
   :members: FLAG, LINK
   :show-inheritance:

CARD Option Types
=================

.. module:: pcapkit.vendor.icmp.card_option_type

Generates :class:`pcapkit.const.icmp.card_option_type.CARDOptionType`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.card_option_type.CARDOptionType
   :members: FLAG, LINK
   :show-inheritance:

.. autodata:: pcapkit.vendor.icmp.card_option_type.ND_LINK

CXTP Message Types
==================

.. module:: pcapkit.vendor.icmp.cxtp_message_type

Generates :class:`pcapkit.const.icmp.cxtp_message_type.CXTPMessageType`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.cxtp_message_type.CXTPMessageType
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.icmp.cxtp_message_type.DATA
   :no-value:

FMIPv4 Option Types
===================

.. module:: pcapkit.vendor.icmp.fmipv4_option_type

Generates :class:`pcapkit.const.icmp.fmipv4_option_type.FMIPv4OptionType`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.fmipv4_option_type.FMIPv4OptionType
   :members: FLAG, LINK
   :show-inheritance:

FMIPv4 New IPv4 Address Option Codes
====================================

.. module:: pcapkit.vendor.icmp.fmipv4_address_code

Generates :class:`pcapkit.const.icmp.fmipv4_address_code.FMIPv4AddressCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.fmipv4_address_code.FMIPv4AddressCode
   :members: FLAG
   :show-inheritance:

.. autodata:: pcapkit.vendor.icmp.fmipv4_address_code.DATA
   :no-value:

ICMP Redirect Codes
===================

.. module:: pcapkit.vendor.icmp.redirect_code

Generates :class:`pcapkit.const.icmp.redirect_code.RedirectCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.redirect_code.RedirectCode
   :members: FLAG
   :show-inheritance:

ICMP Alternate Host Address Codes
=================================

.. module:: pcapkit.vendor.icmp.alternate_host_address_code

Generates :class:`pcapkit.const.icmp.alternate_host_address_code.AlternateHostAddressCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.alternate_host_address_code.AlternateHostAddressCode
   :members: FLAG
   :show-inheritance:

ICMP Router Advertisement Codes
===============================

.. module:: pcapkit.vendor.icmp.router_advertisement_code

Generates :class:`pcapkit.const.icmp.router_advertisement_code.RouterAdvertisementCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.router_advertisement_code.RouterAdvertisementCode
   :members: FLAG
   :show-inheritance:

ICMP Photuris Codes
===================

.. module:: pcapkit.vendor.icmp.photuris_code

Generates :class:`pcapkit.const.icmp.photuris_code.PhoturisCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.photuris_code.PhoturisCode
   :members: FLAG
   :show-inheritance:

ICMP Extended Echo Request Codes
================================

.. module:: pcapkit.vendor.icmp.extended_echo_request_code

Generates :class:`pcapkit.const.icmp.extended_echo_request_code.ExtendedEchoRequestCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.extended_echo_request_code.ExtendedEchoRequestCode
   :members: FLAG
   :show-inheritance:

ICMP Extended Echo Reply Codes
==============================

.. module:: pcapkit.vendor.icmp.extended_echo_reply_code

Generates :class:`pcapkit.const.icmp.extended_echo_reply_code.ExtendedEchoReplyCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.extended_echo_reply_code.ExtendedEchoReplyCode
   :members: FLAG
   :show-inheritance:

ICMP Echo Reply Codes
=====================

.. module:: pcapkit.vendor.icmp.echo_reply_code

Generates :class:`pcapkit.const.icmp.echo_reply_code.EchoReplyCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.echo_reply_code.EchoReplyCode
   :members: FLAG
   :show-inheritance:

ICMP Source Quench Codes
========================

.. module:: pcapkit.vendor.icmp.source_quench_code

Generates :class:`pcapkit.const.icmp.source_quench_code.SourceQuenchCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.source_quench_code.SourceQuenchCode
   :members: FLAG
   :show-inheritance:

ICMP Echo Codes
===============

.. module:: pcapkit.vendor.icmp.echo_code

Generates :class:`pcapkit.const.icmp.echo_code.EchoCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.echo_code.EchoCode
   :members: FLAG
   :show-inheritance:

ICMP Router Solicitation Codes
==============================

.. module:: pcapkit.vendor.icmp.router_solicitation_code

Generates :class:`pcapkit.const.icmp.router_solicitation_code.RouterSolicitationCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.router_solicitation_code.RouterSolicitationCode
   :members: FLAG
   :show-inheritance:

ICMP Timestamp Codes
====================

.. module:: pcapkit.vendor.icmp.timestamp_code

Generates :class:`pcapkit.const.icmp.timestamp_code.TimestampCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.timestamp_code.TimestampCode
   :members: FLAG
   :show-inheritance:

ICMP Timestamp Reply Codes
==========================

.. module:: pcapkit.vendor.icmp.timestamp_reply_code

Generates :class:`pcapkit.const.icmp.timestamp_reply_code.TimestampReplyCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.timestamp_reply_code.TimestampReplyCode
   :members: FLAG
   :show-inheritance:

ICMP Information Request Codes
==============================

.. module:: pcapkit.vendor.icmp.information_request_code

Generates :class:`pcapkit.const.icmp.information_request_code.InformationRequestCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.information_request_code.InformationRequestCode
   :members: FLAG
   :show-inheritance:

ICMP Information Reply Codes
============================

.. module:: pcapkit.vendor.icmp.information_reply_code

Generates :class:`pcapkit.const.icmp.information_reply_code.InformationReplyCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.information_reply_code.InformationReplyCode
   :members: FLAG
   :show-inheritance:

ICMP Address Mask Request Codes
===============================

.. module:: pcapkit.vendor.icmp.address_mask_request_code

Generates :class:`pcapkit.const.icmp.address_mask_request_code.AddressMaskRequestCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.address_mask_request_code.AddressMaskRequestCode
   :members: FLAG
   :show-inheritance:

ICMP Address Mask Reply Codes
=============================

.. module:: pcapkit.vendor.icmp.address_mask_reply_code

Generates :class:`pcapkit.const.icmp.address_mask_reply_code.AddressMaskReplyCode`.

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.vendor.icmp.address_mask_reply_code.AddressMaskReplyCode
   :members: FLAG
   :show-inheritance:

.. rubric:: Footnotes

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
