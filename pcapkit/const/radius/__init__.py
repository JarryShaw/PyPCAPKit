# -*- coding: utf-8 -*-
# pylint: disable=unused-import
""":class:`~pcapkit.protocols.application.radius.protocol.RADIUS` Constant Enumerations
==========================================================================================

.. module:: pcapkit.const.radius

This module contains all constant enumerations of
:class:`~pcapkit.protocols.application.radius.protocol.RADIUS` implementations.
Available enumerations include:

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

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.importlib import lazy_exports

if TYPE_CHECKING:
    from pcapkit.const.radius.acct_authentic import AcctAuthentic as RADIUS_AcctAuthentic
    from pcapkit.const.radius.acct_status_type import AcctStatusType as RADIUS_AcctStatusType
    from pcapkit.const.radius.acct_terminate_cause import \
        AcctTerminateCause as RADIUS_AcctTerminateCause
    from pcapkit.const.radius.arap_zone_access import ARAPZoneAccess as RADIUS_ARAPZoneAccess
    from pcapkit.const.radius.attribute import Attribute as RADIUS_Attribute
    from pcapkit.const.radius.code import Code as RADIUS_Code
    from pcapkit.const.radius.data_type import DataType as RADIUS_DataType
    from pcapkit.const.radius.entity_type import EntityType as RADIUS_EntityType
    from pcapkit.const.radius.error_cause import ErrorCause as RADIUS_ErrorCause
    from pcapkit.const.radius.extended_attribute import \
        ExtendedAttribute as RADIUS_ExtendedAttribute
    from pcapkit.const.radius.framed_compression import \
        FramedCompression as RADIUS_FramedCompression
    from pcapkit.const.radius.framed_management_protocol import \
        FramedManagementProtocol as RADIUS_FramedManagementProtocol
    from pcapkit.const.radius.framed_protocol import FramedProtocol as RADIUS_FramedProtocol
    from pcapkit.const.radius.framed_routing import FramedRouting as RADIUS_FramedRouting
    from pcapkit.const.radius.location_capable import LocationCapable as RADIUS_LocationCapable
    from pcapkit.const.radius.location_profile import LocationProfile as RADIUS_LocationProfile
    from pcapkit.const.radius.login_service import LoginService as RADIUS_LoginService
    from pcapkit.const.radius.management_transport_protection import \
        ManagementTransportProtection as RADIUS_ManagementTransportProtection
    from pcapkit.const.radius.nas_port_type import NASPortType as RADIUS_NASPortType
    from pcapkit.const.radius.operator_namespace import \
        OperatorNamespace as RADIUS_OperatorNamespace
    from pcapkit.const.radius.privacy_flag import PrivacyFlag as RADIUS_PrivacyFlag
    from pcapkit.const.radius.prompt import Prompt as RADIUS_Prompt
    from pcapkit.const.radius.requested_location_info import \
        RequestedLocationInfo as RADIUS_RequestedLocationInfo
    from pcapkit.const.radius.service_type import ServiceType as RADIUS_ServiceType
    from pcapkit.const.radius.termination_action import \
        TerminationAction as RADIUS_TerminationAction
    from pcapkit.const.radius.tunnel_medium_type import TunnelMediumType as RADIUS_TunnelMediumType
    from pcapkit.const.radius.tunnel_type import TunnelType as RADIUS_TunnelType

__all__ = ['RADIUS_Code', 'RADIUS_Attribute', 'RADIUS_ExtendedAttribute', 'RADIUS_DataType',
           'RADIUS_ServiceType', 'RADIUS_FramedProtocol', 'RADIUS_FramedRouting', 'RADIUS_FramedCompression',
           'RADIUS_LoginService', 'RADIUS_TerminationAction', 'RADIUS_AcctStatusType', 'RADIUS_AcctAuthentic',
           'RADIUS_AcctTerminateCause', 'RADIUS_NASPortType', 'RADIUS_TunnelType', 'RADIUS_TunnelMediumType',
           'RADIUS_ARAPZoneAccess', 'RADIUS_Prompt', 'RADIUS_ErrorCause', 'RADIUS_OperatorNamespace',
           'RADIUS_LocationProfile', 'RADIUS_EntityType', 'RADIUS_PrivacyFlag', 'RADIUS_LocationCapable',
           'RADIUS_RequestedLocationInfo', 'RADIUS_FramedManagementProtocol', 'RADIUS_ManagementTransportProtection']

__getattr__, __dir__ = lazy_exports(__name__, globals(), {
    'RADIUS_Code': ('code', 'Code'),
    'RADIUS_Attribute': ('attribute', 'Attribute'),
    'RADIUS_ExtendedAttribute': ('extended_attribute', 'ExtendedAttribute'),
    'RADIUS_DataType': ('data_type', 'DataType'),
    'RADIUS_ServiceType': ('service_type', 'ServiceType'),
    'RADIUS_FramedProtocol': ('framed_protocol', 'FramedProtocol'),
    'RADIUS_FramedRouting': ('framed_routing', 'FramedRouting'),
    'RADIUS_FramedCompression': ('framed_compression', 'FramedCompression'),
    'RADIUS_LoginService': ('login_service', 'LoginService'),
    'RADIUS_TerminationAction': ('termination_action', 'TerminationAction'),
    'RADIUS_AcctStatusType': ('acct_status_type', 'AcctStatusType'),
    'RADIUS_AcctAuthentic': ('acct_authentic', 'AcctAuthentic'),
    'RADIUS_AcctTerminateCause': ('acct_terminate_cause', 'AcctTerminateCause'),
    'RADIUS_NASPortType': ('nas_port_type', 'NASPortType'),
    'RADIUS_TunnelType': ('tunnel_type', 'TunnelType'),
    'RADIUS_TunnelMediumType': ('tunnel_medium_type', 'TunnelMediumType'),
    'RADIUS_ARAPZoneAccess': ('arap_zone_access', 'ARAPZoneAccess'),
    'RADIUS_Prompt': ('prompt', 'Prompt'),
    'RADIUS_ErrorCause': ('error_cause', 'ErrorCause'),
    'RADIUS_OperatorNamespace': ('operator_namespace', 'OperatorNamespace'),
    'RADIUS_LocationProfile': ('location_profile', 'LocationProfile'),
    'RADIUS_EntityType': ('entity_type', 'EntityType'),
    'RADIUS_PrivacyFlag': ('privacy_flag', 'PrivacyFlag'),
    'RADIUS_LocationCapable': ('location_capable', 'LocationCapable'),
    'RADIUS_RequestedLocationInfo': ('requested_location_info', 'RequestedLocationInfo'),
    'RADIUS_FramedManagementProtocol': ('framed_management_protocol', 'FramedManagementProtocol'),
    'RADIUS_ManagementTransportProtection': ('management_transport_protection', 'ManagementTransportProtection'),
})
