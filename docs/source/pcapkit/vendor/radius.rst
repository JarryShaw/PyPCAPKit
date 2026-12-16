===============================================================================
:class:`~pcapkit.protocols.application.radius.protocol.RADIUS` Vendor Crawlers
===============================================================================

.. module:: pcapkit.vendor.radius

.. list-table::

   * - :class:`RADIUS_Code <pcapkit.vendor.radius.code.Code>`
     - RADIUS Packet Type Codes [*]_
   * - :class:`RADIUS_Attribute <pcapkit.vendor.radius.attribute.Attribute>`
     - RADIUS Attribute Types [*]_
   * - :class:`RADIUS_ExtendedAttribute <pcapkit.vendor.radius.extended_attribute.ExtendedAttribute>`
     - RADIUS Attribute Types of the extended spaces [*]_
   * - :class:`RADIUS_DataType <pcapkit.vendor.radius.data_type.DataType>`
     - RADIUS Data Types [*]_
   * - :class:`RADIUS_ServiceType <pcapkit.vendor.radius.service_type.ServiceType>`
     - Values for RADIUS Attribute 6, Service-Type [*]_
   * - :class:`RADIUS_FramedProtocol <pcapkit.vendor.radius.framed_protocol.FramedProtocol>`
     - Values for RADIUS Attribute 7, Framed-Protocol [*]_
   * - :class:`RADIUS_FramedRouting <pcapkit.vendor.radius.framed_routing.FramedRouting>`
     - Values for RADIUS Attribute 10, Framed-Routing [*]_
   * - :class:`RADIUS_FramedCompression <pcapkit.vendor.radius.framed_compression.FramedCompression>`
     - Values for RADIUS Attribute 13, Framed-Compression [*]_
   * - :class:`RADIUS_LoginService <pcapkit.vendor.radius.login_service.LoginService>`
     - Values for RADIUS Attribute 15, Login-Service [*]_
   * - :class:`RADIUS_TerminationAction <pcapkit.vendor.radius.termination_action.TerminationAction>`
     - Values for RADIUS Attribute 29, Termination-Action [*]_
   * - :class:`RADIUS_AcctStatusType <pcapkit.vendor.radius.acct_status_type.AcctStatusType>`
     - Values for RADIUS Attribute 40, Acct-Status-Type [*]_
   * - :class:`RADIUS_AcctAuthentic <pcapkit.vendor.radius.acct_authentic.AcctAuthentic>`
     - Values for RADIUS Attribute 45, Acct-Authentic [*]_
   * - :class:`RADIUS_AcctTerminateCause <pcapkit.vendor.radius.acct_terminate_cause.AcctTerminateCause>`
     - Values for RADIUS Attribute 49, Acct-Terminate-Cause [*]_
   * - :class:`RADIUS_NASPortType <pcapkit.vendor.radius.nas_port_type.NASPortType>`
     - Values for RADIUS Attribute 61, NAS-Port-Type [*]_
   * - :class:`RADIUS_TunnelType <pcapkit.vendor.radius.tunnel_type.TunnelType>`
     - Values for RADIUS Attribute 64, Tunnel-Type [*]_
   * - :class:`RADIUS_TunnelMediumType <pcapkit.vendor.radius.tunnel_medium_type.TunnelMediumType>`
     - Values for RADIUS Attribute 65, Tunnel-Medium-Type [*]_
   * - :class:`RADIUS_ARAPZoneAccess <pcapkit.vendor.radius.arap_zone_access.ARAPZoneAccess>`
     - Values for RADIUS Attribute 72, ARAP-Zone-Access [*]_
   * - :class:`RADIUS_Prompt <pcapkit.vendor.radius.prompt.Prompt>`
     - Values for RADIUS Attribute 76, Prompt [*]_
   * - :class:`RADIUS_ErrorCause <pcapkit.vendor.radius.error_cause.ErrorCause>`
     - Values for RADIUS Attribute 101, Error-Cause Attribute [*]_
   * - :class:`RADIUS_OperatorNamespace <pcapkit.vendor.radius.operator_namespace.OperatorNamespace>`
     - Operator Namespace Identifier for Attribute 126 [*]_
   * - :class:`RADIUS_LocationProfile <pcapkit.vendor.radius.location_profile.LocationProfile>`
     - Location Profiles (Attribute 127, Location-Information) [*]_
   * - :class:`RADIUS_EntityType <pcapkit.vendor.radius.entity_type.EntityType>`
     - Entity Types (Attribute 127, Location-Information) [*]_
   * - :class:`RADIUS_PrivacyFlag <pcapkit.vendor.radius.privacy_flag.PrivacyFlag>`
     - Privacy Flags (Attribute 129, Basic-Location-Policy-Rules) [*]_
   * - :class:`RADIUS_LocationCapable <pcapkit.vendor.radius.location_capable.LocationCapable>`
     - Location-Capable Attribute (Attribute 131) [*]_
   * - :class:`RADIUS_RequestedLocationInfo <pcapkit.vendor.radius.requested_location_info.RequestedLocationInfo>`
     - Requested-Location-Info Attribute (Attribute 132) [*]_
   * - :class:`RADIUS_FramedManagementProtocol <pcapkit.vendor.radius.framed_management_protocol.FramedManagementProtocol>`
     - Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute [*]_
   * - :class:`RADIUS_ManagementTransportProtection <pcapkit.vendor.radius.management_transport_protection.ManagementTransportProtection>`
     - Values for RADIUS Attribute 134, Management-Transport-Protection Attribute [*]_

.. versionadded:: 1.12.0

RADIUS Packet Type Codes
========================

.. module:: pcapkit.vendor.radius.code

Generates :class:`pcapkit.const.radius.code.Code`.

.. autoclass:: pcapkit.vendor.radius.code.Code
   :members: FLAG, LINK, process
   :show-inheritance:

RADIUS Attribute Types
======================

.. module:: pcapkit.vendor.radius.attribute

Generates :class:`pcapkit.const.radius.attribute.Attribute`.

.. autoclass:: pcapkit.vendor.radius.attribute.Attribute
   :members: FLAG, LINK, rows, table, process, count
   :show-inheritance:

RADIUS Extended Attribute Types
===============================

.. module:: pcapkit.vendor.radius.extended_attribute

Generates :class:`pcapkit.const.radius.extended_attribute.ExtendedAttribute`.

.. autoclass:: pcapkit.vendor.radius.extended_attribute.ExtendedAttribute
   :members: FLAG, rows, process
   :show-inheritance:

RADIUS Data Types
=================

.. module:: pcapkit.vendor.radius.data_type

Generates :class:`pcapkit.const.radius.data_type.DataType`.

.. autoclass:: pcapkit.vendor.radius.data_type.DataType
   :members: FLAG, LINK, process
   :show-inheritance:

Values for RADIUS Attribute 6, Service-Type
===========================================

.. module:: pcapkit.vendor.radius.service_type

Generates :class:`pcapkit.const.radius.service_type.ServiceType`.

.. autoclass:: pcapkit.vendor.radius.service_type.ServiceType
   :members: FLAG, LINK, process, safe_name
   :show-inheritance:

Values for RADIUS Attribute 7, Framed-Protocol
==============================================

.. module:: pcapkit.vendor.radius.framed_protocol

Generates :class:`pcapkit.const.radius.framed_protocol.FramedProtocol`.

.. autoclass:: pcapkit.vendor.radius.framed_protocol.FramedProtocol
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 10, Framed-Routing
==============================================

.. module:: pcapkit.vendor.radius.framed_routing

Generates :class:`pcapkit.const.radius.framed_routing.FramedRouting`.

.. autoclass:: pcapkit.vendor.radius.framed_routing.FramedRouting
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 13, Framed-Compression
==================================================

.. module:: pcapkit.vendor.radius.framed_compression

Generates :class:`pcapkit.const.radius.framed_compression.FramedCompression`.

.. autoclass:: pcapkit.vendor.radius.framed_compression.FramedCompression
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 15, Login-Service
=============================================

.. module:: pcapkit.vendor.radius.login_service

Generates :class:`pcapkit.const.radius.login_service.LoginService`.

.. autoclass:: pcapkit.vendor.radius.login_service.LoginService
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 29, Termination-Action
==================================================

.. module:: pcapkit.vendor.radius.termination_action

Generates :class:`pcapkit.const.radius.termination_action.TerminationAction`.

.. autoclass:: pcapkit.vendor.radius.termination_action.TerminationAction
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 40, Acct-Status-Type
================================================

.. module:: pcapkit.vendor.radius.acct_status_type

Generates :class:`pcapkit.const.radius.acct_status_type.AcctStatusType`.

.. autoclass:: pcapkit.vendor.radius.acct_status_type.AcctStatusType
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 45, Acct-Authentic
==============================================

.. module:: pcapkit.vendor.radius.acct_authentic

Generates :class:`pcapkit.const.radius.acct_authentic.AcctAuthentic`.

.. autoclass:: pcapkit.vendor.radius.acct_authentic.AcctAuthentic
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 49, Acct-Terminate-Cause
====================================================

.. module:: pcapkit.vendor.radius.acct_terminate_cause

Generates :class:`pcapkit.const.radius.acct_terminate_cause.AcctTerminateCause`.

.. autoclass:: pcapkit.vendor.radius.acct_terminate_cause.AcctTerminateCause
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 61, NAS-Port-Type
=============================================

.. module:: pcapkit.vendor.radius.nas_port_type

Generates :class:`pcapkit.const.radius.nas_port_type.NASPortType`.

.. autoclass:: pcapkit.vendor.radius.nas_port_type.NASPortType
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 64, Tunnel-Type
===========================================

.. module:: pcapkit.vendor.radius.tunnel_type

Generates :class:`pcapkit.const.radius.tunnel_type.TunnelType`.

.. autoclass:: pcapkit.vendor.radius.tunnel_type.TunnelType
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 65, Tunnel-Medium-Type
==================================================

.. module:: pcapkit.vendor.radius.tunnel_medium_type

Generates :class:`pcapkit.const.radius.tunnel_medium_type.TunnelMediumType`.

.. autoclass:: pcapkit.vendor.radius.tunnel_medium_type.TunnelMediumType
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 72, ARAP-Zone-Access
================================================

.. module:: pcapkit.vendor.radius.arap_zone_access

Generates :class:`pcapkit.const.radius.arap_zone_access.ARAPZoneAccess`.

.. autoclass:: pcapkit.vendor.radius.arap_zone_access.ARAPZoneAccess
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 76, Prompt
======================================

.. module:: pcapkit.vendor.radius.prompt

Generates :class:`pcapkit.const.radius.prompt.Prompt`.

.. autoclass:: pcapkit.vendor.radius.prompt.Prompt
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 101, Error-Cause Attribute
======================================================

.. module:: pcapkit.vendor.radius.error_cause

Generates :class:`pcapkit.const.radius.error_cause.ErrorCause`.

.. autoclass:: pcapkit.vendor.radius.error_cause.ErrorCause
   :members: LINK
   :show-inheritance:

Operator Namespace Identifier for Attribute 126
===============================================

.. module:: pcapkit.vendor.radius.operator_namespace

Generates :class:`pcapkit.const.radius.operator_namespace.OperatorNamespace`.

.. autoclass:: pcapkit.vendor.radius.operator_namespace.OperatorNamespace
   :members: FLAG, LINK, process
   :show-inheritance:

Location Profiles (Attribute 127, Location-Information)
=======================================================

.. module:: pcapkit.vendor.radius.location_profile

Generates :class:`pcapkit.const.radius.location_profile.LocationProfile`.

.. autoclass:: pcapkit.vendor.radius.location_profile.LocationProfile
   :members: FLAG, LINK
   :show-inheritance:

Entity Types (Attribute 127, Location-Information)
==================================================

.. module:: pcapkit.vendor.radius.entity_type

Generates :class:`pcapkit.const.radius.entity_type.EntityType`.

.. autoclass:: pcapkit.vendor.radius.entity_type.EntityType
   :members: FLAG, LINK
   :show-inheritance:

Privacy Flags (Attribute 129, Basic-Location-Policy-Rules)
==========================================================

.. module:: pcapkit.vendor.radius.privacy_flag

Generates :class:`pcapkit.const.radius.privacy_flag.PrivacyFlag`.

.. autoclass:: pcapkit.vendor.radius.privacy_flag.PrivacyFlag
   :members: FLAG, LINK
   :show-inheritance:

Location-Capable Attribute (Attribute 131)
==========================================

.. module:: pcapkit.vendor.radius.location_capable

Generates :class:`pcapkit.const.radius.location_capable.LocationCapable`.

.. autoclass:: pcapkit.vendor.radius.location_capable.LocationCapable
   :members: LINK
   :show-inheritance:

Requested-Location-Info Attribute (Attribute 132)
=================================================

.. module:: pcapkit.vendor.radius.requested_location_info

Generates :class:`pcapkit.const.radius.requested_location_info.RequestedLocationInfo`.

.. autoclass:: pcapkit.vendor.radius.requested_location_info.RequestedLocationInfo
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute
=====================================================================

.. module:: pcapkit.vendor.radius.framed_management_protocol

Generates :class:`pcapkit.const.radius.framed_management_protocol.FramedManagementProtocol`.

.. autoclass:: pcapkit.vendor.radius.framed_management_protocol.FramedManagementProtocol
   :members: LINK
   :show-inheritance:

Values for RADIUS Attribute 134, Management-Transport-Protection Attribute
==========================================================================

.. module:: pcapkit.vendor.radius.management_transport_protection

Generates :class:`pcapkit.const.radius.management_transport_protection.ManagementTransportProtection`.

.. autoclass:: pcapkit.vendor.radius.management_transport_protection.ManagementTransportProtection
   :members: LINK
   :show-inheritance:

.. rubric:: Footnotes

.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-27
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-2
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-2
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#data-type
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-4
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-5
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-6
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-7
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-8
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-9
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-10
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-11
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-12
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-13
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-14
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-15
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-16
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-17
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-18
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-19
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-20
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-21
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-22
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-23
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-24
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-25
.. [*] https://www.iana.org/assignments/radius-types/radius-types.xhtml#radius-types-26
