====================================================================================
:class:`~pcapkit.protocols.application.radius.protocol.RADIUS` Constant Enumerations
====================================================================================

.. module:: pcapkit.const.radius

.. list-table::

   * - :class:`RADIUS_Code <pcapkit.const.radius.code.Code>`
     - RADIUS Packet Type Codes [*]_
   * - :class:`RADIUS_Attribute <pcapkit.const.radius.attribute.Attribute>`
     - RADIUS Attribute Types [*]_
   * - :class:`RADIUS_ExtendedAttribute <pcapkit.const.radius.extended_attribute.ExtendedAttribute>`
     - RADIUS Attribute Types of the extended spaces [*]_
   * - :class:`RADIUS_DataType <pcapkit.const.radius.data_type.DataType>`
     - RADIUS Data Types [*]_
   * - :class:`RADIUS_ServiceType <pcapkit.const.radius.service_type.ServiceType>`
     - Values for RADIUS Attribute 6, Service-Type [*]_
   * - :class:`RADIUS_FramedProtocol <pcapkit.const.radius.framed_protocol.FramedProtocol>`
     - Values for RADIUS Attribute 7, Framed-Protocol [*]_
   * - :class:`RADIUS_FramedRouting <pcapkit.const.radius.framed_routing.FramedRouting>`
     - Values for RADIUS Attribute 10, Framed-Routing [*]_
   * - :class:`RADIUS_FramedCompression <pcapkit.const.radius.framed_compression.FramedCompression>`
     - Values for RADIUS Attribute 13, Framed-Compression [*]_
   * - :class:`RADIUS_LoginService <pcapkit.const.radius.login_service.LoginService>`
     - Values for RADIUS Attribute 15, Login-Service [*]_
   * - :class:`RADIUS_TerminationAction <pcapkit.const.radius.termination_action.TerminationAction>`
     - Values for RADIUS Attribute 29, Termination-Action [*]_
   * - :class:`RADIUS_AcctStatusType <pcapkit.const.radius.acct_status_type.AcctStatusType>`
     - Values for RADIUS Attribute 40, Acct-Status-Type [*]_
   * - :class:`RADIUS_AcctAuthentic <pcapkit.const.radius.acct_authentic.AcctAuthentic>`
     - Values for RADIUS Attribute 45, Acct-Authentic [*]_
   * - :class:`RADIUS_AcctTerminateCause <pcapkit.const.radius.acct_terminate_cause.AcctTerminateCause>`
     - Values for RADIUS Attribute 49, Acct-Terminate-Cause [*]_
   * - :class:`RADIUS_NASPortType <pcapkit.const.radius.nas_port_type.NASPortType>`
     - Values for RADIUS Attribute 61, NAS-Port-Type [*]_
   * - :class:`RADIUS_TunnelType <pcapkit.const.radius.tunnel_type.TunnelType>`
     - Values for RADIUS Attribute 64, Tunnel-Type [*]_
   * - :class:`RADIUS_TunnelMediumType <pcapkit.const.radius.tunnel_medium_type.TunnelMediumType>`
     - Values for RADIUS Attribute 65, Tunnel-Medium-Type [*]_
   * - :class:`RADIUS_ARAPZoneAccess <pcapkit.const.radius.arap_zone_access.ARAPZoneAccess>`
     - Values for RADIUS Attribute 72, ARAP-Zone-Access [*]_
   * - :class:`RADIUS_Prompt <pcapkit.const.radius.prompt.Prompt>`
     - Values for RADIUS Attribute 76, Prompt [*]_
   * - :class:`RADIUS_ErrorCause <pcapkit.const.radius.error_cause.ErrorCause>`
     - Values for RADIUS Attribute 101, Error-Cause Attribute [*]_
   * - :class:`RADIUS_OperatorNamespace <pcapkit.const.radius.operator_namespace.OperatorNamespace>`
     - Operator Namespace Identifier for Attribute 126 [*]_
   * - :class:`RADIUS_LocationProfile <pcapkit.const.radius.location_profile.LocationProfile>`
     - Location Profiles (Attribute 127, Location-Information) [*]_
   * - :class:`RADIUS_EntityType <pcapkit.const.radius.entity_type.EntityType>`
     - Entity Types (Attribute 127, Location-Information) [*]_
   * - :class:`RADIUS_PrivacyFlag <pcapkit.const.radius.privacy_flag.PrivacyFlag>`
     - Privacy Flags (Attribute 129, Basic-Location-Policy-Rules) [*]_
   * - :class:`RADIUS_LocationCapable <pcapkit.const.radius.location_capable.LocationCapable>`
     - Location-Capable Attribute (Attribute 131) [*]_
   * - :class:`RADIUS_RequestedLocationInfo <pcapkit.const.radius.requested_location_info.RequestedLocationInfo>`
     - Requested-Location-Info Attribute (Attribute 132) [*]_
   * - :class:`RADIUS_FramedManagementProtocol <pcapkit.const.radius.framed_management_protocol.FramedManagementProtocol>`
     - Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute [*]_
   * - :class:`RADIUS_ManagementTransportProtection <pcapkit.const.radius.management_transport_protection.ManagementTransportProtection>`
     - Values for RADIUS Attribute 134, Management-Transport-Protection Attribute [*]_

.. versionadded:: 1.12.0

RADIUS Packet Type Codes
========================

.. module:: pcapkit.const.radius.code

Generated from :class:`pcapkit.vendor.radius.code.Code`.

.. autoclass:: pcapkit.const.radius.code.Code
   :members:
   :undoc-members:
   :show-inheritance:

RADIUS Attribute Types
======================

.. module:: pcapkit.const.radius.attribute

Generated from :class:`pcapkit.vendor.radius.attribute.Attribute`.

.. autoclass:: pcapkit.const.radius.attribute.Attribute
   :members:
   :undoc-members:
   :show-inheritance:

RADIUS Extended Attribute Types
===============================

.. module:: pcapkit.const.radius.extended_attribute

Generated from :class:`pcapkit.vendor.radius.extended_attribute.ExtendedAttribute`.

.. autoclass:: pcapkit.const.radius.extended_attribute.ExtendedAttribute
   :members:
   :undoc-members:
   :show-inheritance:

RADIUS Data Types
=================

.. module:: pcapkit.const.radius.data_type

Generated from :class:`pcapkit.vendor.radius.data_type.DataType`.

.. autoclass:: pcapkit.const.radius.data_type.DataType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 6, Service-Type
===========================================

.. module:: pcapkit.const.radius.service_type

Generated from :class:`pcapkit.vendor.radius.service_type.ServiceType`.

.. autoclass:: pcapkit.const.radius.service_type.ServiceType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 7, Framed-Protocol
==============================================

.. module:: pcapkit.const.radius.framed_protocol

Generated from :class:`pcapkit.vendor.radius.framed_protocol.FramedProtocol`.

.. autoclass:: pcapkit.const.radius.framed_protocol.FramedProtocol
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 10, Framed-Routing
==============================================

.. module:: pcapkit.const.radius.framed_routing

Generated from :class:`pcapkit.vendor.radius.framed_routing.FramedRouting`.

.. autoclass:: pcapkit.const.radius.framed_routing.FramedRouting
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 13, Framed-Compression
==================================================

.. module:: pcapkit.const.radius.framed_compression

Generated from :class:`pcapkit.vendor.radius.framed_compression.FramedCompression`.

.. autoclass:: pcapkit.const.radius.framed_compression.FramedCompression
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 15, Login-Service
=============================================

.. module:: pcapkit.const.radius.login_service

Generated from :class:`pcapkit.vendor.radius.login_service.LoginService`.

.. autoclass:: pcapkit.const.radius.login_service.LoginService
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 29, Termination-Action
==================================================

.. module:: pcapkit.const.radius.termination_action

Generated from :class:`pcapkit.vendor.radius.termination_action.TerminationAction`.

.. autoclass:: pcapkit.const.radius.termination_action.TerminationAction
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 40, Acct-Status-Type
================================================

.. module:: pcapkit.const.radius.acct_status_type

Generated from :class:`pcapkit.vendor.radius.acct_status_type.AcctStatusType`.

.. autoclass:: pcapkit.const.radius.acct_status_type.AcctStatusType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 45, Acct-Authentic
==============================================

.. module:: pcapkit.const.radius.acct_authentic

Generated from :class:`pcapkit.vendor.radius.acct_authentic.AcctAuthentic`.

.. autoclass:: pcapkit.const.radius.acct_authentic.AcctAuthentic
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 49, Acct-Terminate-Cause
====================================================

.. module:: pcapkit.const.radius.acct_terminate_cause

Generated from :class:`pcapkit.vendor.radius.acct_terminate_cause.AcctTerminateCause`.

.. autoclass:: pcapkit.const.radius.acct_terminate_cause.AcctTerminateCause
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 61, NAS-Port-Type
=============================================

.. module:: pcapkit.const.radius.nas_port_type

Generated from :class:`pcapkit.vendor.radius.nas_port_type.NASPortType`.

.. autoclass:: pcapkit.const.radius.nas_port_type.NASPortType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 64, Tunnel-Type
===========================================

.. module:: pcapkit.const.radius.tunnel_type

Generated from :class:`pcapkit.vendor.radius.tunnel_type.TunnelType`.

.. autoclass:: pcapkit.const.radius.tunnel_type.TunnelType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 65, Tunnel-Medium-Type
==================================================

.. module:: pcapkit.const.radius.tunnel_medium_type

Generated from :class:`pcapkit.vendor.radius.tunnel_medium_type.TunnelMediumType`.

.. autoclass:: pcapkit.const.radius.tunnel_medium_type.TunnelMediumType
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 72, ARAP-Zone-Access
================================================

.. module:: pcapkit.const.radius.arap_zone_access

Generated from :class:`pcapkit.vendor.radius.arap_zone_access.ARAPZoneAccess`.

.. autoclass:: pcapkit.const.radius.arap_zone_access.ARAPZoneAccess
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 76, Prompt
======================================

.. module:: pcapkit.const.radius.prompt

Generated from :class:`pcapkit.vendor.radius.prompt.Prompt`.

.. autoclass:: pcapkit.const.radius.prompt.Prompt
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 101, Error-Cause Attribute
======================================================

.. module:: pcapkit.const.radius.error_cause

Generated from :class:`pcapkit.vendor.radius.error_cause.ErrorCause`.

.. autoclass:: pcapkit.const.radius.error_cause.ErrorCause
   :members:
   :undoc-members:
   :show-inheritance:

Operator Namespace Identifier for Attribute 126
===============================================

.. module:: pcapkit.const.radius.operator_namespace

Generated from :class:`pcapkit.vendor.radius.operator_namespace.OperatorNamespace`.

.. autoclass:: pcapkit.const.radius.operator_namespace.OperatorNamespace
   :members:
   :undoc-members:
   :show-inheritance:

Location Profiles (Attribute 127, Location-Information)
=======================================================

.. module:: pcapkit.const.radius.location_profile

Generated from :class:`pcapkit.vendor.radius.location_profile.LocationProfile`.

.. autoclass:: pcapkit.const.radius.location_profile.LocationProfile
   :members:
   :undoc-members:
   :show-inheritance:

Entity Types (Attribute 127, Location-Information)
==================================================

.. module:: pcapkit.const.radius.entity_type

Generated from :class:`pcapkit.vendor.radius.entity_type.EntityType`.

.. autoclass:: pcapkit.const.radius.entity_type.EntityType
   :members:
   :undoc-members:
   :show-inheritance:

Privacy Flags (Attribute 129, Basic-Location-Policy-Rules)
==========================================================

.. module:: pcapkit.const.radius.privacy_flag

Generated from :class:`pcapkit.vendor.radius.privacy_flag.PrivacyFlag`.

.. autoclass:: pcapkit.const.radius.privacy_flag.PrivacyFlag
   :members:
   :undoc-members:
   :show-inheritance:

Location-Capable Attribute (Attribute 131)
==========================================

.. module:: pcapkit.const.radius.location_capable

Generated from :class:`pcapkit.vendor.radius.location_capable.LocationCapable`.

.. autoclass:: pcapkit.const.radius.location_capable.LocationCapable
   :members:
   :undoc-members:
   :show-inheritance:

Requested-Location-Info Attribute (Attribute 132)
=================================================

.. module:: pcapkit.const.radius.requested_location_info

Generated from :class:`pcapkit.vendor.radius.requested_location_info.RequestedLocationInfo`.

.. autoclass:: pcapkit.const.radius.requested_location_info.RequestedLocationInfo
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 133, Framed-Management-Protocol Attribute
=====================================================================

.. module:: pcapkit.const.radius.framed_management_protocol

Generated from :class:`pcapkit.vendor.radius.framed_management_protocol.FramedManagementProtocol`.

.. autoclass:: pcapkit.const.radius.framed_management_protocol.FramedManagementProtocol
   :members:
   :undoc-members:
   :show-inheritance:

Values for RADIUS Attribute 134, Management-Transport-Protection Attribute
==========================================================================

.. module:: pcapkit.const.radius.management_transport_protection

Generated from :class:`pcapkit.vendor.radius.management_transport_protection.ManagementTransportProtection`.

.. autoclass:: pcapkit.const.radius.management_transport_protection.ManagementTransportProtection
   :members:
   :undoc-members:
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
