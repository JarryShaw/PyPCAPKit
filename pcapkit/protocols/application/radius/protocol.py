# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""RADIUS - Remote Authentication Dial In User Service
=========================================================

.. module:: pcapkit.protocols.application.radius.protocol

:mod:`pcapkit.protocols.application.radius.protocol` contains
:class:`~pcapkit.protocols.application.radius.protocol.RADIUS` only,
which implements the extractor for the Remote Authentication Dial In User
Service (RADIUS) [*]_ packet of :rfc:`2865`, whose structure is described as
below:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``radius.code``            Code
   ------ ----- -------------------------- ------------------------------------
   1          8 ``radius.identifier``      Identifier
   ------ ----- -------------------------- ------------------------------------
   2         16 ``radius.length``          Length of the packet
   ------ ----- -------------------------- ------------------------------------
   4         32 ``radius.authenticator``   Authenticator
   ------ ----- -------------------------- ------------------------------------
   20       160 ``radius.attributes``      Attributes
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/RADIUS

"""
import collections
import datetime
import ipaddress
from collections.abc import Mapping
from typing import TYPE_CHECKING

from pcapkit.const.radius.attribute import Attribute as Enum_Attribute
from pcapkit.const.radius.code import Code as Enum_Code
from pcapkit.const.radius.extended_attribute import ExtendedAttribute as Enum_ExtendedAttribute
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.ipaddress import parse_ip_address
from pcapkit.corekit.schema.option_length import check_length
from pcapkit.corekit.schema.short_read import cut_at, cut_on_its_own, field_cut
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.radius.const import (RADIUS_AUTHENTICATOR_LENGTH, RADIUS_FIXED,
                                                        RADIUS_FRAGMENT_LENGTH,
                                                        RADIUS_HEADER_LENGTH, RADIUS_MAX_LENGTH,
                                                        RADIUS_MINIMUM,
                                                        RADIUS_RESERVED_EXTENDED_TYPES,
                                                        RADIUS_WIRESHARK_CODES,
                                                        RADIUS_WIRESHARK_MINIMUM)
from pcapkit.protocols.application.radius.data import RADIUS as Data_RADIUS
from pcapkit.protocols.application.radius.data import TLV as Data_TLV
from pcapkit.protocols.application.radius.data import Address as Data_Address
from pcapkit.protocols.application.radius.data import Attribute as Data_Attribute
from pcapkit.protocols.application.radius.data import AttributeValue as Data_AttributeValue
from pcapkit.protocols.application.radius.data import Extended as Data_Extended
from pcapkit.protocols.application.radius.data import \
    ExtendedVendorSpecific as Data_ExtendedVendorSpecific
from pcapkit.protocols.application.radius.data import Integer as Data_Integer
from pcapkit.protocols.application.radius.data import IPv4Prefix as Data_IPv4Prefix
from pcapkit.protocols.application.radius.data import IPv6Prefix as Data_IPv6Prefix
from pcapkit.protocols.application.radius.data import LongExtended as Data_LongExtended
from pcapkit.protocols.application.radius.data import Text as Data_Text
from pcapkit.protocols.application.radius.data import Time as Data_Time
from pcapkit.protocols.application.radius.data import TLVs as Data_TLVs
from pcapkit.protocols.application.radius.data import VendorSpecific as Data_VendorSpecific
from pcapkit.protocols.application.radius.schema import RADIUS as Schema_RADIUS
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.contextvars import constructing, frame_depth
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, Callable, DefaultDict, Iterable, Optional, Union

    from aenum import IntEnum
    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.corekit.schema.option_length import Rule
    from pcapkit.protocols.link.eap.protocol import EAP
    from pcapkit.utilities.conformance import Verdict

    #: Code of an attribute, its Type, or the ``Type.Extended-Type`` of one in
    #: an extended space.
    AttributeCode = Union[Enum_Attribute, Enum_ExtendedAttribute, int]
    #: Parser of a value registered as a callable -- the attribute's code and the
    #: value's octets, to its data model or its octets.
    AttributeParser = Callable[[AttributeCode, bytes], Union[Data_AttributeValue, bytes]]
    #: Constructor of a value registered as a callable -- the attribute's code
    #: and a data model or a mapping of its fields, to the value's octets.
    AttributeConstructor = Callable[[AttributeCode, Union[Data_AttributeValue, 'Mapping[str, Any]']], bytes]

__all__ = ['RADIUS']

#: The UDP port registry :meth:`RADIUS.index_member` reads its member from,
#: resolved there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')

#: The EAP packets EAP-Message attributes carry are parsed as, resolved at the
#: parse, as :data:`_UDP` is.
_EAP: 'ModuleDescriptor[EAP]' = ModuleDescriptor('pcapkit.protocols.link.eap.protocol', 'EAP')

#: The value registry of each ``enum`` attribute IANA keeps one for, as its title
#: names the attribute (``radius-types-4`` to ``radius-types-26``), resolved at the
#: parse, as :data:`_UDP` is (:issue:`3706`).
_VALUES = {
    Enum_Attribute.Service_Type: ModuleDescriptor('pcapkit.const.radius.service_type', 'ServiceType'),
    Enum_Attribute.Framed_Protocol: ModuleDescriptor('pcapkit.const.radius.framed_protocol', 'FramedProtocol'),
    Enum_Attribute.Framed_Routing: ModuleDescriptor('pcapkit.const.radius.framed_routing', 'FramedRouting'),
    Enum_Attribute.Framed_Compression: ModuleDescriptor('pcapkit.const.radius.framed_compression',
                                                        'FramedCompression'),
    Enum_Attribute.Login_Service: ModuleDescriptor('pcapkit.const.radius.login_service', 'LoginService'),
    Enum_Attribute.Termination_Action: ModuleDescriptor('pcapkit.const.radius.termination_action',
                                                        'TerminationAction'),
    Enum_Attribute.Acct_Status_Type: ModuleDescriptor('pcapkit.const.radius.acct_status_type', 'AcctStatusType'),
    Enum_Attribute.Acct_Authentic: ModuleDescriptor('pcapkit.const.radius.acct_authentic', 'AcctAuthentic'),
    Enum_Attribute.Acct_Terminate_Cause: ModuleDescriptor('pcapkit.const.radius.acct_terminate_cause',
                                                          'AcctTerminateCause'),
    Enum_Attribute.NAS_Port_Type: ModuleDescriptor('pcapkit.const.radius.nas_port_type', 'NASPortType'),
    Enum_Attribute.Tunnel_Type: ModuleDescriptor('pcapkit.const.radius.tunnel_type', 'TunnelType'),
    Enum_Attribute.Tunnel_Medium_Type: ModuleDescriptor('pcapkit.const.radius.tunnel_medium_type',
                                                        'TunnelMediumType'),
    Enum_Attribute.ARAP_Zone_Access: ModuleDescriptor('pcapkit.const.radius.arap_zone_access', 'ARAPZoneAccess'),
    Enum_Attribute.Prompt: ModuleDescriptor('pcapkit.const.radius.prompt', 'Prompt'),
    Enum_Attribute.Error_Cause_Attribute: ModuleDescriptor('pcapkit.const.radius.error_cause', 'ErrorCause'),
    Enum_Attribute.Location_Capable: ModuleDescriptor('pcapkit.const.radius.location_capable', 'LocationCapable'),
    Enum_Attribute.Requested_Location_Info: ModuleDescriptor('pcapkit.const.radius.requested_location_info',
                                                             'RequestedLocationInfo'),
    Enum_Attribute.Framed_Management_Protocol: ModuleDescriptor('pcapkit.const.radius.framed_management_protocol',
                                                                'FramedManagementProtocol'),
    Enum_Attribute.Management_Transport_Protection: ModuleDescriptor(
        'pcapkit.const.radius.management_transport_protection', 'ManagementTransportProtection'),
}  # type: dict[Enum_Attribute, ModuleDescriptor[IntEnum]]


def _wireshark_code(code: 'int') -> 'Literal["accept", "refuse"]':
    """What Wireshark does with a packet of ``code``: ``'accept'`` where
    :data:`~pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_CODES`
    lists it, and ``'refuse'`` otherwise, as ``is_radius`` takes it for no
    RADIUS packet."""
    return 'accept' if code in RADIUS_WIRESHARK_CODES else 'refuse'


def _wireshark_value(name: 'object', data: 'bytes') -> 'Optional[Literal["accept"]]':
    """What Wireshark does with a value breaking its data type's format.

    Args:
        name: The value's data type, by its method name in
            :attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`.
        data: Value.

    Returns:
        :obj:`None` where ``dissect_attribute_value_pairs`` or ``radius_tlv``
        flags it with ``ei_radius_invalid_length``: a value short of the octets
        :data:`~pcapkit.protocols.application.radius.const.RADIUS_WIRESHARK_MINIMUM`
        gives its data type, or a TLV short of its TLV-Type and TLV-Length, or
        whose TLV-Length is below 2 or runs past the value; ``'accept'``
        otherwise, as Wireshark only names the value wrong in its item.

    """
    if name == 'tlv':
        offset = 0
        while offset < len(data):
            if len(data) - offset < 2 or not 2 <= data[offset + 1] <= len(data) - offset:
                return None
            offset += data[offset + 1]
        return 'accept'
    if isinstance(name, str) and len(data) < RADIUS_WIRESHARK_MINIMUM.get(name, 0):
        return None
    return 'accept'


#: What each engine does with a packet breaking a rule, keyed by the rule:
#: Wireshark's ``dissect_radius`` (:file:`dissectors/packet-radius.c`) refuses
#: a Length outside 20 to 4096 and a Code it does not list, and reads every
#: other rule silently but a value it flags; Scapy 2.8.0's ``Radius``
#: (:file:`scapy/layers/radius.py`) checks none, and reads a packet short of its
#: Length on the wire; DPKT's ``UDP`` dispatches no port to its ``RADIUS``
#: (:ref:`mimic-mode-radius`).
_MIMIC_RULES = {
    'wire': {'scapy': 'accept'},
    'length': {'wireshark': 'refuse', 'scapy': 'accept'},
    'code': {'wireshark': _wireshark_code, 'scapy': 'accept'},
    'value': {'wireshark': _wireshark_value, 'scapy': 'accept'},
    'rule': {'wireshark': 'accept', 'scapy': 'accept'},
}  # type: dict[str, dict[str, Union[Verdict, Callable[..., Optional[Verdict]]]]]


class RADIUS(Application[Data_RADIUS, Schema_RADIUS],
             schema=Schema_RADIUS, data=Data_RADIUS):
    """This class implements Remote Authentication Dial In User Service.

    A UDP datagram is one packet (:rfc:`2865#section-3`), of the format the
    Accounting (:rfc:`2866#section-3`) and the Dynamic Authorization
    (:rfc:`5176#section-2.3`) packets share: the header, then the attributes to
    the end its Length gives (:rfc:`2865#section-5`). The octets past the
    Length field are padding (:rfc:`2865#section-3`), kept as
    :attr:`~pcapkit.protocols.application.radius.schema.RADIUS.trailer`. An
    attribute whose Length is below its Type and Length fields, or runs past
    the attributes, makes the packet malformed, so it is refused, as is a
    packet shorter on the wire than its Length. An attribute a capture cut ends
    inside, short of that end, keeps its octets from its Type on as
    ``remainder``, and the packet rebuilds as captured.

    Each value is decoded by the data type (:rfc:`8044#section-3`)
    :attr:`self.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
    registers for its code, and kept as raw octets where none is registered;
    a value of data type ``string``, ``concat`` or ``ifid`` is kept as raw
    octets as well, and one of data type ``enum`` reads as the member of its
    attribute's value registry that lists it, else as an integer; a
    Tunnel-Type or Tunnel-Medium-Type does only with its Tag octet ``0``
    (:rfc:`2868#section-3.1`). The value of an Extended Type attribute is
    decoded so by its ``Type.Extended-Type`` (:rfc:`6929#section-2.1`), and
    that of a Long Extended Type attribute too, unless it is a fragment of
    one, whose data has a format only once reassembled
    (:rfc:`6929#section-2.2`). The values of the EAP-Message attributes are
    joined in order and parsed as
    :class:`~pcapkit.protocols.link.eap.protocol.EAP`, kept as ``eap``
    (:rfc:`3579#section-3.1`).

    A packet breaking one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it:

    * a Code IANA leaves unassigned or reserves, and a Length outside 20 to
      4096 (:rfc:`2865#section-3`);
    * a value breaking the format of its data type (:rfc:`8044#section-3`),
      an invalid attribute (:rfc:`6929#section-2.8`), which is kept as raw
      octets;
    * a non-zero Reserved field of an ``ipv4prefix`` or an ``ipv6prefix``
      value, and an ``ipv4prefix`` of address ``0.0.0.0`` whose Prefix-Length
      is not 32 (:rfc:`8044#section-3.10`, :rfc:`8044#section-3.11`);
    * a reserved Extended-Type, 241 to 255 (:rfc:`6929#section-2.1`);
    * a Long Extended Type attribute with its M flag set whose Length is not
      255, or that no fragment of the same ``Type.Extended-Type`` follows,
      unless its T flag is set (:rfc:`8044#section-3.16`);
    * attributes of data type ``concat`` of one Type that are not consecutive
      (:rfc:`8044#section-3.6`).

    Under :envvar:`PCAPKIT_MIMIC`, each follows the engine it names, as
    :ref:`mimic-mode-radius` tabulates.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Attribute code to value method mapping, see :meth:`read` and
    #: :meth:`make`. A code is the Type of an attribute, or the
    #: ``Type.Extended-Type`` of one in an extended space, as
    #: :class:`~pcapkit.const.radius.extended_attribute.ExtendedAttribute`
    #: values it. A :obj:`str` value is the code's data type, as IANA registers
    #: it (:rfc:`8044#section-2`), naming the methods ``_read_attr_${name}`` and
    #: ``_make_attr_${name}``; any other value is a ``(parser, constructor)``
    #: pair; a code with no entry is read by :meth:`_read_attr_unknown`. An
    #: entry is registered with :meth:`register_attribute` and
    #: :func:`~pcapkit.foundation.registry.protocols.application.register_radius_attribute`.
    __attribute__ = collections.defaultdict(
        lambda: 'unknown',
        {
            Enum_Attribute.User_Name: 'text',                               # [RFC 2865]
            Enum_Attribute.User_Password: 'string',                         # [RFC 2865]
            Enum_Attribute.CHAP_Password: 'string',                         # [RFC 2865]
            Enum_Attribute.NAS_IP_Address: 'ipv4addr',                      # [RFC 2865]
            Enum_Attribute.NAS_Port: 'integer',                             # [RFC 2865]
            Enum_Attribute.Service_Type: 'enum',                            # [RFC 2865]
            Enum_Attribute.Framed_Protocol: 'enum',                         # [RFC 2865]
            Enum_Attribute.Framed_IP_Address: 'ipv4addr',                   # [RFC 2865]
            Enum_Attribute.Framed_IP_Netmask: 'ipv4addr',                   # [RFC 2865]
            Enum_Attribute.Framed_Routing: 'enum',                          # [RFC 2865]
            Enum_Attribute.Filter_Id: 'text',                               # [RFC 2865]
            Enum_Attribute.Framed_MTU: 'integer',                           # [RFC 2865]
            Enum_Attribute.Framed_Compression: 'enum',                      # [RFC 2865]
            Enum_Attribute.Login_IP_Host: 'ipv4addr',                       # [RFC 2865]
            Enum_Attribute.Login_Service: 'enum',                           # [RFC 2865]
            Enum_Attribute.Login_TCP_Port: 'integer',                       # [RFC 2865]
            Enum_Attribute.Reply_Message: 'text',                           # [RFC 2865]
            Enum_Attribute.Callback_Number: 'text',                         # [RFC 2865]
            Enum_Attribute.Callback_Id: 'text',                             # [RFC 2865]
            Enum_Attribute.Framed_Route: 'text',                            # [RFC 2865]
            Enum_Attribute.Framed_IPX_Network: 'ipv4addr',                  # [RFC 2865]
            Enum_Attribute.State: 'string',                                 # [RFC 2865]
            Enum_Attribute.Class: 'string',                                 # [RFC 2865]
            Enum_Attribute.Vendor_Specific: 'vsa',                          # [RFC 2865]
            Enum_Attribute.Session_Timeout: 'integer',                      # [RFC 2865]
            Enum_Attribute.Idle_Timeout: 'integer',                         # [RFC 2865]
            Enum_Attribute.Termination_Action: 'enum',                      # [RFC 2865]
            Enum_Attribute.Called_Station_Id: 'text',                       # [RFC 2865]
            Enum_Attribute.Calling_Station_Id: 'text',                      # [RFC 2865]
            Enum_Attribute.NAS_Identifier: 'text',                          # [RFC 2865]
            Enum_Attribute.Proxy_State: 'string',                           # [RFC 2865]
            Enum_Attribute.Login_LAT_Service: 'text',                       # [RFC 2865]
            Enum_Attribute.Login_LAT_Node: 'text',                          # [RFC 2865]
            Enum_Attribute.Login_LAT_Group: 'string',                       # [RFC 2865]
            Enum_Attribute.Framed_AppleTalk_Link: 'integer',                # [RFC 2865]
            Enum_Attribute.Framed_AppleTalk_Network: 'integer',             # [RFC 2865]
            Enum_Attribute.Framed_AppleTalk_Zone: 'text',                   # [RFC 2865]
            Enum_Attribute.Acct_Status_Type: 'enum',                        # [RFC 2866]
            Enum_Attribute.Acct_Delay_Time: 'integer',                      # [RFC 2866]
            Enum_Attribute.Acct_Input_Octets: 'integer',                    # [RFC 2866]
            Enum_Attribute.Acct_Output_Octets: 'integer',                   # [RFC 2866]
            Enum_Attribute.Acct_Session_Id: 'text',                         # [RFC 2866]
            Enum_Attribute.Acct_Authentic: 'enum',                          # [RFC 2866]
            Enum_Attribute.Acct_Session_Time: 'integer',                    # [RFC 2866]
            Enum_Attribute.Acct_Input_Packets: 'integer',                   # [RFC 2866]
            Enum_Attribute.Acct_Output_Packets: 'integer',                  # [RFC 2866]
            Enum_Attribute.Acct_Terminate_Cause: 'enum',                    # [RFC 2866]
            Enum_Attribute.Acct_Multi_Session_Id: 'text',                   # [RFC 2866]
            Enum_Attribute.Acct_Link_Count: 'integer',                      # [RFC 2866]
            Enum_Attribute.Acct_Input_Gigawords: 'integer',                 # [RFC 2869]
            Enum_Attribute.Acct_Output_Gigawords: 'integer',                # [RFC 2869]
            Enum_Attribute.Event_Timestamp: 'time',                         # [RFC 2869]
            Enum_Attribute.Egress_VLANID: 'integer',                        # [RFC 4675]
            Enum_Attribute.Ingress_Filters: 'enum',                         # [RFC 4675]
            Enum_Attribute.Egress_VLAN_Name: 'text',                        # [RFC 4675]
            Enum_Attribute.User_Priority_Table: 'string',                   # [RFC 4675]
            Enum_Attribute.CHAP_Challenge: 'string',                        # [RFC 2865]
            Enum_Attribute.NAS_Port_Type: 'enum',                           # [RFC 2865]
            Enum_Attribute.Port_Limit: 'integer',                           # [RFC 2865]
            Enum_Attribute.Login_LAT_Port: 'text',                          # [RFC 2865]
            Enum_Attribute.Tunnel_Type: 'enum',                             # [RFC 2868]
            Enum_Attribute.Tunnel_Medium_Type: 'enum',                      # [RFC 2868]
            Enum_Attribute.Tunnel_Client_Endpoint: 'text',                  # [RFC 2868]
            Enum_Attribute.Tunnel_Server_Endpoint: 'text',                  # [RFC 2868]
            Enum_Attribute.Acct_Tunnel_Connection: 'text',                  # [RFC 2867]
            Enum_Attribute.Tunnel_Password: 'string',                       # [RFC 2868]
            Enum_Attribute.ARAP_Password: 'string',                         # [RFC 2869]
            Enum_Attribute.ARAP_Features: 'string',                         # [RFC 2869]
            Enum_Attribute.ARAP_Zone_Access: 'enum',                        # [RFC 2869]
            Enum_Attribute.ARAP_Security: 'integer',                        # [RFC 2869]
            Enum_Attribute.ARAP_Security_Data: 'text',                      # [RFC 2869]
            Enum_Attribute.Password_Retry: 'integer',                       # [RFC 2869]
            Enum_Attribute.Prompt: 'enum',                                  # [RFC 2869]
            Enum_Attribute.Connect_Info: 'text',                            # [RFC 2869]
            Enum_Attribute.Configuration_Token: 'text',                     # [RFC 2869]
            Enum_Attribute.EAP_Message: 'concat',                           # [RFC 2869]
            Enum_Attribute.Message_Authenticator: 'string',                 # [RFC 2869]
            Enum_Attribute.Tunnel_Private_Group_ID: 'text',                 # [RFC 2868]
            Enum_Attribute.Tunnel_Assignment_ID: 'text',                    # [RFC 2868]
            Enum_Attribute.Tunnel_Preference: 'integer',                    # [RFC 2868]
            Enum_Attribute.ARAP_Challenge_Response: 'string',               # [RFC 2869]
            Enum_Attribute.Acct_Interim_Interval: 'integer',                # [RFC 2869]
            Enum_Attribute.Acct_Tunnel_Packets_Lost: 'integer',             # [RFC 2867]
            Enum_Attribute.NAS_Port_Id: 'text',                             # [RFC 2869]
            Enum_Attribute.Framed_Pool: 'text',                             # [RFC 2869]
            Enum_Attribute.CUI: 'string',                                   # [RFC 4372]
            Enum_Attribute.Tunnel_Client_Auth_ID: 'text',                   # [RFC 2868]
            Enum_Attribute.Tunnel_Server_Auth_ID: 'text',                   # [RFC 2868]
            Enum_Attribute.NAS_Filter_Rule: 'text',                         # [RFC 4849]
            Enum_Attribute.Originating_Line_Info: 'string',                 # [RFC 7155]
            Enum_Attribute.NAS_IPv6_Address: 'ipv6addr',                    # [RFC 3162]
            Enum_Attribute.Framed_Interface_Id: 'ifid',                     # [RFC 3162]
            Enum_Attribute.Framed_IPv6_Prefix: 'ipv6prefix',                # [RFC 3162]
            Enum_Attribute.Login_IPv6_Host: 'ipv6addr',                     # [RFC 3162]
            Enum_Attribute.Framed_IPv6_Route: 'text',                       # [RFC 3162]
            Enum_Attribute.Framed_IPv6_Pool: 'text',                        # [RFC 3162]
            Enum_Attribute.Error_Cause_Attribute: 'enum',                   # [RFC 3576]
            Enum_Attribute.EAP_Key_Name: 'string',                          # [RFC 4072]; [RFC 7268]
            Enum_Attribute.Digest_Response: 'text',                         # [RFC 5090]
            Enum_Attribute.Digest_Realm: 'text',                            # [RFC 5090]
            Enum_Attribute.Digest_Nonce: 'text',                            # [RFC 5090]
            Enum_Attribute.Digest_Response_Auth: 'text',                    # [RFC 5090]
            Enum_Attribute.Digest_Nextnonce: 'text',                        # [RFC 5090]
            Enum_Attribute.Digest_Method: 'text',                           # [RFC 5090]
            Enum_Attribute.Digest_URI: 'text',                              # [RFC 5090]
            Enum_Attribute.Digest_Qop: 'text',                              # [RFC 5090]
            Enum_Attribute.Digest_Algorithm: 'text',                        # [RFC 5090]
            Enum_Attribute.Digest_Entity_Body_Hash: 'text',                 # [RFC 5090]
            Enum_Attribute.Digest_CNonce: 'text',                           # [RFC 5090]
            Enum_Attribute.Digest_Nonce_Count: 'text',                      # [RFC 5090]
            Enum_Attribute.Digest_Username: 'text',                         # [RFC 5090]
            Enum_Attribute.Digest_Opaque: 'text',                           # [RFC 5090]
            Enum_Attribute.Digest_Auth_Param: 'text',                       # [RFC 5090]
            Enum_Attribute.Digest_AKA_Auts: 'text',                         # [RFC 5090]
            Enum_Attribute.Digest_Domain: 'text',                           # [RFC 5090]
            Enum_Attribute.Digest_Stale: 'text',                            # [RFC 5090]
            Enum_Attribute.Digest_HA1: 'text',                              # [RFC 5090]
            Enum_Attribute.SIP_AOR: 'text',                                 # [RFC 5090]
            Enum_Attribute.Delegated_IPv6_Prefix: 'ipv6prefix',             # [RFC 4818]
            Enum_Attribute.MIP6_Feature_Vector: 'integer64',                # [RFC 5447]
            Enum_Attribute.MIP6_Home_Link_Prefix: 'string',                 # [RFC 5447]
            Enum_Attribute.Operator_Name: 'text',                           # [RFC 5580]
            Enum_Attribute.Location_Information: 'string',                  # [RFC 5580]
            Enum_Attribute.Location_Data: 'string',                         # [RFC 5580]
            Enum_Attribute.Basic_Location_Policy_Rules: 'string',           # [RFC 5580]
            Enum_Attribute.Extended_Location_Policy_Rules: 'string',        # [RFC 5580]
            Enum_Attribute.Location_Capable: 'enum',                        # [RFC 5580]
            Enum_Attribute.Requested_Location_Info: 'enum',                 # [RFC 5580]
            Enum_Attribute.Framed_Management_Protocol: 'enum',              # [RFC 5607]
            Enum_Attribute.Management_Transport_Protection: 'enum',         # [RFC 5607]
            Enum_Attribute.Management_Policy_Id: 'text',                    # [RFC 5607]
            Enum_Attribute.Management_Privilege_Level: 'integer',           # [RFC 5607]
            Enum_Attribute.PKM_SS_Cert: 'concat',                           # [RFC 5904]
            Enum_Attribute.PKM_CA_Cert: 'concat',                           # [RFC 5904]
            Enum_Attribute.PKM_Config_Settings: 'string',                   # [RFC 5904]
            Enum_Attribute.PKM_Cryptosuite_List: 'string',                  # [RFC 5904]
            Enum_Attribute.PKM_SAID: 'text',                                # [RFC 5904]
            Enum_Attribute.PKM_SA_Descriptor: 'string',                     # [RFC 5904]
            Enum_Attribute.PKM_Auth_Key: 'string',                          # [RFC 5904]
            Enum_Attribute.DS_Lite_Tunnel_Name: 'string',                   # [RFC 6519]
            Enum_Attribute.Mobile_Node_Identifier: 'string',                # [RFC 6572]
            Enum_Attribute.Service_Selection: 'text',                       # [RFC 6572]
            Enum_Attribute.PMIP6_Home_LMA_IPv6_Address: 'ipv6addr',         # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_LMA_IPv6_Address: 'ipv6addr',      # [RFC 6572]
            Enum_Attribute.PMIP6_Home_LMA_IPv4_Address: 'ipv4addr',         # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_LMA_IPv4_Address: 'ipv4addr',      # [RFC 6572]
            Enum_Attribute.PMIP6_Home_HN_Prefix: 'ipv6prefix',              # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_HN_Prefix: 'ipv6prefix',           # [RFC 6572]
            Enum_Attribute.PMIP6_Home_Interface_ID: 'ifid',                 # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_Interface_ID: 'ifid',              # [RFC 6572]
            Enum_Attribute.PMIP6_Home_IPv4_HoA: 'ipv4prefix',               # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_IPv4_HoA: 'ipv4prefix',            # [RFC 6572]
            Enum_Attribute.PMIP6_Home_DHCP4_Server_Address: 'ipv4addr',     # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_DHCP4_Server_Address: 'ipv4addr',  # [RFC 6572]
            Enum_Attribute.PMIP6_Home_DHCP6_Server_Address: 'ipv6addr',     # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_DHCP6_Server_Address: 'ipv6addr',  # [RFC 6572]
            Enum_Attribute.PMIP6_Home_IPv4_Gateway: 'ipv4addr',             # [RFC 6572]
            Enum_Attribute.PMIP6_Visited_IPv4_Gateway: 'ipv4addr',          # [RFC 6572]
            Enum_Attribute.EAP_Lower_Layer: 'enum',                         # [RFC 6677]
            Enum_Attribute.GSS_Acceptor_Service_Name: 'text',               # [RFC 7055]
            Enum_Attribute.GSS_Acceptor_Host_Name: 'text',                  # [RFC 7055]
            Enum_Attribute.GSS_Acceptor_Service_Specifics: 'text',          # [RFC 7055]
            Enum_Attribute.GSS_Acceptor_Realm_Name: 'text',                 # [RFC 7055]
            Enum_Attribute.Framed_IPv6_Address: 'ipv6addr',                 # [RFC 6911]
            Enum_Attribute.DNS_Server_IPv6_Address: 'ipv6addr',             # [RFC 6911]
            Enum_Attribute.Route_IPv6_Information: 'ipv6prefix',            # [RFC 6911]
            Enum_Attribute.Delegated_IPv6_Prefix_Pool: 'text',              # [RFC 6911]
            Enum_Attribute.Stateful_IPv6_Address_Pool: 'text',              # [RFC 6911]
            Enum_Attribute.IPv6_6rd_Configuration: 'tlv',                   # [RFC 6930]
            Enum_Attribute.Allowed_Called_Station_Id: 'text',               # [RFC 7268]
            Enum_Attribute.EAP_Peer_Id: 'string',                           # [RFC 7268]
            Enum_Attribute.EAP_Server_Id: 'string',                         # [RFC 7268]
            Enum_Attribute.Mobility_Domain_Id: 'integer',                   # [RFC 7268]
            Enum_Attribute.Preauth_Timeout: 'integer',                      # [RFC 7268]
            Enum_Attribute.Network_Id_Name: 'string',                       # [RFC 7268]
            Enum_Attribute.EAPoL_Announcement: 'concat',                    # [RFC 7268]
            Enum_Attribute.WLAN_HESSID: 'text',                             # [RFC 7268]
            Enum_Attribute.WLAN_Venue_Info: 'integer',                      # [RFC 7268]
            Enum_Attribute.WLAN_Venue_Language: 'string',                   # [RFC 7268]
            Enum_Attribute.WLAN_Venue_Name: 'text',                         # [RFC 7268]
            Enum_Attribute.WLAN_Reason_Code: 'integer',                     # [RFC 7268]
            Enum_Attribute.WLAN_Pairwise_Cipher: 'integer',                 # [RFC 7268]
            Enum_Attribute.WLAN_Group_Cipher: 'integer',                    # [RFC 7268]
            Enum_Attribute.WLAN_AKM_Suite: 'integer',                       # [RFC 7268]
            Enum_Attribute.WLAN_Group_Mgmt_Cipher: 'integer',               # [RFC 7268]
            Enum_Attribute.WLAN_RF_Band: 'integer',                         # [RFC 7268]
            Enum_Attribute.Extended_Attribute_1: 'extended',                # [RFC 6929]
            Enum_Attribute.Extended_Attribute_2: 'extended',                # [RFC 6929]
            Enum_Attribute.Extended_Attribute_3: 'extended',                # [RFC 6929]
            Enum_Attribute.Extended_Attribute_4: 'extended',                # [RFC 6929]
            Enum_Attribute.Extended_Attribute_5: 'long_extended',           # [RFC 6929]
            Enum_Attribute.Extended_Attribute_6: 'long_extended',           # [RFC 6929]
            Enum_ExtendedAttribute.Frag_Status: 'integer',             # [RFC 7499]
            Enum_ExtendedAttribute.Proxy_State_Length: 'integer',      # [RFC 7499]
            Enum_ExtendedAttribute.Response_Length: 'integer',         # [RFC 7930]
            Enum_ExtendedAttribute.Original_Packet_Code: 'integer',    # [RFC 7930]
            Enum_ExtendedAttribute.IP_Port_Limit_Info: 'tlv',          # [RFC 8045, Section 3.1.1]
            Enum_ExtendedAttribute.IP_Port_Range: 'tlv',               # [RFC 8045, Section 3.1.2]
            Enum_ExtendedAttribute.IP_Port_Forwarding_Map: 'tlv',      # [RFC 8045, Section 3.1.3]
            Enum_ExtendedAttribute.Operator_NAS_Identifier: 'string',  # [RFC 8559]
            Enum_ExtendedAttribute.Softwire46_Configuration: 'tlv',    # [RFC 8658, Section 3.1]
            Enum_ExtendedAttribute.Softwire46_Priority: 'tlv',         # [RFC 8658, Section 3.2]
            Enum_ExtendedAttribute.Softwire46_Multicast: 'tlv',        # [RFC 8658, Section 3.3]
            Enum_ExtendedAttribute.User_Access_Group_ID: 'string',     # [RFC 10065]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_1: 'evs',  # [RFC 6929]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_2: 'evs',  # [RFC 6929]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_3: 'evs',  # [RFC 6929]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_4: 'evs',  # [RFC 6929]
            Enum_ExtendedAttribute.SAML_Assertion: 'text',             # [RFC 7833]
            Enum_ExtendedAttribute.SAML_Protocol: 'text',              # [RFC 7833]
            Enum_ExtendedAttribute.DHCPv6_Options: 'string',           # [RFC 9445]
            Enum_ExtendedAttribute.DHCPv4_Options: 'string',           # [RFC 9445]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_5: 'evs',  # [RFC 6929]
            Enum_ExtendedAttribute.Extended_Vendor_Specific_6: 'evs',  # [RFC 6929]
        },
    )  # type: DefaultDict[AttributeCode, str | tuple[AttributeParser, AttributeConstructor]]

    #: Keys a parse adds beyond those of
    #: :attr:`ProtocolBase.__parse_keys__ <pcapkit.protocols.protocol.ProtocolBase.__parse_keys__>`,
    #: as the ``eap`` its EAP-Message attributes parse to, which the attributes
    #: rebuild (:issue:`4079`).
    #:
    #: .. versionadded:: 1.13.0
    __parse_keys__ = ('eap',)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Remote Authentication Dial In User Service"]':
        """Name of current protocol."""
        return 'Remote Authentication Dial In User Service'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole packet."""
        return max(self._info.length, RADIUS_HEADER_LENGTH)

    @property
    def code(self) -> 'Enum_Code':
        """Code of current packet."""
        return self._info.code

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RADIUS':  # pylint: disable=unused-argument
        """Read Remote Authentication Dial In User Service.

        Structure of RADIUS packet [:rfc:`2865`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     Code      |  Identifier   |            Length             |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                         Authenticator                         |
           |                                                               |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Attributes ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If an attribute's Length is below its Type and Length
                fields, or runs past the attributes the packet's Length gives;
                if, inside a frame, the packet is shorter on the wire than its
                Length; on a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse.

        .. versionchanged:: 1.13.0

           A Length outside 20 to 4096 before a capture cut is warned of, and
           under ``'wireshark'`` refused, as on a whole packet (:issue:`3890`).

        """
        schema = self.__header__

        # NOTE: The attributes end at a capture cut, past which it leaves zeros it did not read.
        cut = cut_at(schema)
        octets = schema.attributes
        if cut is not None:
            # NOTE: Inside a frame the octets on the wire are ``length``, so a packet short of its Length
            # there is malformed (RFC 2865 section 3), as ``is_radius`` has it; Scapy reads what there is.
            if (cut.field == 'attributes' and length is not None and length < schema.length and frame_depth.get()
                    and not constructing.get()):
                report(f'{self.alias}: length {schema.length} past the {length} octet(s) on the wire',
                       structural=True, verdict=engine_verdict(_MIMIC_RULES, 'wire'))
            octets = octets[:cut.count] if cut.field == 'attributes' else b''
        # NOTE: A cut at or before the Length leaves it zeros, so its check is the short read's; past
        # it the Length was read, as ``is_radius`` reads it (#3890).
        if not (field_cut(schema, 'length') or RADIUS_HEADER_LENGTH <= schema.length <= RADIUS_MAX_LENGTH):
            report(f'{self.alias}: invalid length: {schema.length}',
                   verdict=engine_verdict(_MIMIC_RULES, 'length'))
        if not cut_on_its_own(schema, 'code'):
            # NOTE: A Code IANA leaves unassigned or reserves is invalid (RFC 2865 section 3); Wireshark
            # refuses any its table does not list, IANA's or not.
            verdict = engine_verdict(_MIMIC_RULES, 'code', schema.code)  # type: Optional[Verdict]
            if schema.code.name == 'Unassigned' or schema.code.name.startswith('Reserved'):
                report(f'{self.alias}: invalid code: {int(schema.code)}', verdict=verdict)
            else:
                report(f'{self.alias}: unknown code: {int(schema.code)}', refused=None, verdict=verdict)

        attributes, remainder = self._read_radius_attributes(octets, len(schema.attributes))
        radius = Data_RADIUS(
            code=schema.code,
            identifier=schema.identifier,
            length=schema.length,
            authenticator=schema.authenticator,
            attributes=attributes,
        )

        messages = [attribute.value for attribute in attributes if attribute.type == Enum_Attribute.EAP_Message]
        if messages:
            radius.__update__([
                ('eap', self._analyze_next_layer(_EAP.klass, b''.join(messages),  # type: ignore[arg-type]
                                                 Enum_Attribute.EAP_Message)),
            ])
        if remainder:
            radius.__update__([
                ('remainder', remainder),
            ])
        if schema.trailer:
            radius.__update__([
                ('trailer', schema.trailer),
            ])
        return self._decode_next_layer(radius, -1, 0)

    def make(self, *,
             code: 'Enum_Code | int' = Enum_Code.Access_Request,
             identifier: 'int' = 0,
             total_length: 'Optional[int]' = None,
             authenticator: 'bytes' = bytes(RADIUS_AUTHENTICATOR_LENGTH),
             attributes: 'Iterable[Data_Attribute | Mapping[str, Any]]' = (),
             remainder: 'bytes' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_RADIUS':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            code: Code.
            identifier: Identifier.
            total_length: Length field, the header included; the length of the
                packet when :data:`None`, which it has to be when given, but in
                a rebuild of a cut packet, or of one whose Length is below its
                header and which carries no attributes.
            authenticator: Authenticator, of 16 octets.
            attributes: Attributes, each its data model or a mapping of the
                model's fields: ``type``, ``value`` and optionally ``length``,
                computed when not given. ``value`` is raw octets, or the data
                model of the value or a mapping of its fields.
            remainder: Octets after the last whole attribute, of one a capture
                cut ends inside, from its Type on.
            trailer: Octets after the packet, outside the Length field;
                written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``code`` or an attribute's type is a name, or a
                value its field cannot carry; if ``authenticator`` is not of 16
                octets; if an attribute is malformed, longer than 255 octets or
                its ``length`` not its own, or a field of its value does not
                fit; if ``remainder`` holds a whole attribute, or would read
                back as no cut one; or if ``total_length`` is not the length of
                the packet.
            UnexpectedKeyword: If an attribute, or the fields of its value, hold
                a key its builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a packet breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        code_ = self._make_index(code, Enum_Code, bits=8, name='code')
        identifier = self._make_uint(identifier, bits=8, name='identifier')
        if not isinstance(authenticator, (bytes, bytearray)) or (
                len(authenticator) != RADIUS_AUTHENTICATOR_LENGTH and cut_at(self) is None):
            raise ProtocolError(f'{self.alias}: invalid authenticator: must be {RADIUS_AUTHENTICATOR_LENGTH} '
                                f'octets, not {authenticator!r}')

        octets = self._make_radius_attributes(attributes) + self._make_radius_remainder(remainder)
        size = RADIUS_HEADER_LENGTH + len(octets)
        if total_length is None:
            total_length = size
        total_length = self._make_uint(total_length, bits=16, name='length')
        # NOTE: Another Length would read back with octets moved between the attributes and the
        # trailer, unless it is below an empty header's, or a rebuild of a cut packet carries it.
        if (total_length != size and not (not octets and total_length < RADIUS_HEADER_LENGTH)
                and cut_at(self) is None):
            raise ProtocolError(f'{self.alias}: length {total_length} is not the {size} octet(s) of the packet')

        return Schema_RADIUS(
            code=code_,
            identifier=identifier,
            length=total_length,
            authenticator=bytes(authenticator),
            attributes=octets,
            payload=b'',
            trailer=trailer,
        )

    @classmethod
    def register_attribute(cls, code: 'Enum_Attribute | Enum_ExtendedAttribute',
                           meth: 'str | tuple[AttributeParser, AttributeConstructor]') -> 'None':
        """Register an attribute value parser.

        Args:
            code: Attribute type, or the ``Type.Extended-Type`` of an attribute
                in an extended space.
            meth: Method name, or a ``(parser, constructor)`` pair of
                callables, to parse and construct its value; see
                :attr:`__attribute__`.

        Warns:
            RegistryWarning: If a different entry is already registered for
                ``code``; it is overwritten. Handing back the entry already
                stored, or one equal to it, is a silent no-op, so an override
                can be undone.

        """
        incumbent = cls.__attribute__.get(code)
        if incumbent is not None and incumbent == meth:
            return
        if incumbent is not None:
            warn(f'RADIUS attribute {code} already registered, overwriting', RegistryWarning)
        cls.__attribute__[code] = meth

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.radius <pcapkit.const.reg.apptype.udp.UDP.radius>`,
            port 1812, the first of the three UDP dispatches it at
            (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.radius  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the header's."""
        return RADIUS_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RADIUS') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction; ``eap`` is left out, as
            the attributes carry it.

        .. versionchanged:: 1.13.0

           A ``length`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4083`).

        """
        return {
            'code': data.code,
            'identifier': data.identifier,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.get('length'),
            'authenticator': data.authenticator,
            'attributes': data.attributes,
            'remainder': data.get('remainder', b''),
            'trailer': data.get('trailer', b''),
        }

    def _read_radius_attributes(self, data: 'bytes', end: 'int') -> 'tuple[tuple[Data_Attribute, ...], bytes]':
        """Read attributes.

        Args:
            data: The attributes' octets, as captured.
            end: Octets of the attributes the packet's Length gives.

        Returns:
            Parsed attributes, and the octets of the one a capture cut ends
            ``data`` inside, from its Type on.

        Raises:
            ProtocolError: If an attribute's Length is below its Type and Length
                fields, or runs past ``end`` (:rfc:`2865#section-5`).

        Warns:
            ProtocolWarning: As :meth:`read` warns.

        """
        entries = []  # type: list[tuple[Enum_Attribute, int, bytes]]
        offset = 0
        while offset < len(data):
            length = data[offset + 1] if len(data) - offset >= 2 else 2
            if length < 2 or offset + length > end:
                raise ProtocolError(f'{self.alias}: invalid attribute length at octet {offset}')
            # NOTE: The Schema short read records the cut, which holds these octets back.
            if offset + length > len(data):
                break
            entries.append((Enum_Attribute.get(data[offset]), length, data[offset + 2:offset + length]))
            offset += length

        attributes = []  # type: list[Data_Attribute]
        for index, (type_, length, octets) in enumerate(entries):
            value = self._read_radius_value(type_, octets)
            # NOTE: Ext-Data is decoded apart from its attribute's value, so that its own refusal on
            # a construction is not taken back as the value's invalid attribute (#3123).
            if isinstance(value, Data_LongExtended):
                value = self._read_radius_fragment(entries, index, value)
            elif isinstance(value, Data_Extended) and isinstance(value.data, bytes):
                value = Data_Extended(extended_type=value.extended_type,
                                      data=self._read_radius_value(value.extended_type, value.data))
            attributes.append(Data_Attribute(type=type_, length=length, value=value))
        self._check_radius_concat(entries)
        return tuple(attributes), data[offset:]

    def _make_radius_attributes(self, attributes: 'Iterable[Data_Attribute | Mapping[str, Any]]') -> 'bytes':
        """Make attributes.

        Args:
            attributes: Each attribute's ``type``, ``value`` and optionally
                ``length``, as :class:`~pcapkit.protocols.application.radius.data.Attribute`
                holds them.

        Returns:
            The attributes' octets.

        Raises:
            ProtocolError: If an attribute is malformed, longer than 255
                octets, or its ``length`` is not its own.
            UnexpectedKeyword: If an attribute, or the fields of its value,
                hold a key its builder never reads (:issue:`3572`).

        """
        out = bytearray()
        for attribute in attributes:
            if not isinstance(attribute, Mapping) or 'type' not in attribute:
                raise ProtocolError(f'{self.alias}: invalid attribute: {attribute!r}')
            type_ = self._make_index(attribute['type'], Enum_Attribute, bits=8, name='attribute type')
            name = self._radius_name(type_)
            with self._read_fields(attribute, self._make_radius_attributes, name=name) as entry:
                value, length = entry.get('value', b''), entry.get('length')
            body = self._make_radius_value(type_, value)
            size = 2 + len(body)
            if size > 255:
                raise ProtocolError(f'{self.alias}: {name} {size} octets, over 255')
            if length is not None and length != size:
                raise ProtocolError(f'{self.alias}: {name} invalid length: {length}, where the attribute is '
                                    f'{size} octets')
            out += bytes((int(type_), size)) + body
        return bytes(out)

    def _make_radius_remainder(self, remainder: 'bytes') -> 'bytes':
        """Make the octets after the last whole attribute.

        Args:
            remainder: The octets.

        Returns:
            ``remainder`` itself.

        Raises:
            ProtocolError: If it is no octets; or if it is some, outside a
                rebuild of a cut packet, or of a whole attribute or one whose
                Length is below its Type and Length fields, which would not read
                back as an attribute the cut ends inside.

        """
        if not isinstance(remainder, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: invalid remainder: {remainder!r}')
        if remainder and cut_at(self) is None:
            raise ProtocolError(f'{self.alias}: invalid remainder: {bytes(remainder)!r} outside a cut packet')
        if len(remainder) >= 2 and remainder[1] <= len(remainder):
            raise ProtocolError(f'{self.alias}: invalid remainder: {bytes(remainder)!r} is no attribute a cut '
                                'ends inside')
        return bytes(remainder)

    def _read_attr_unknown(self, code: 'AttributeCode', data: 'bytes') -> 'bytes':  # pylint: disable=unused-argument
        """Read a value with no data type registered: its raw octets.

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            ``data`` itself.

        """
        return data

    def _read_attr_text(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Text':
        """Read a value of data type ``text`` (:rfc:`8044#section-3.4`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is empty or not UTF-8.

        """
        self._check_radius_size(code, 'text', data)
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ProtocolError(f'{self.alias}: {self._radius_name(code)} invalid text: {data!r}') from exc
        return Data_Text(text=text)

    def _read_attr_string(self, code: 'AttributeCode', data: 'bytes') -> 'bytes':
        """Read a value of data type ``string`` (:rfc:`8044#section-3.5`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            ``data`` itself, undistinguished octets.

        Raises:
            ProtocolError: If ``data`` is empty.

        """
        self._check_radius_size(code, 'string', data)
        return data

    def _read_attr_ipv4addr(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Address':
        """Read a value of data type ``ipv4addr`` (:rfc:`8044#section-3.8`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        self._check_radius_size(code, 'ipv4addr', data)
        return Data_Address(address=ipaddress.IPv4Address(data))

    def _read_attr_integer(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Integer':
        """Read a value of data type ``integer`` (:rfc:`8044#section-3.1`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        self._check_radius_size(code, 'integer', data)
        return Data_Integer(value=int.from_bytes(data, 'big'))

    def _read_attr_enum(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Integer':
        """Read a value of data type ``enum`` (:rfc:`8044#section-3.2`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value, as the member of its attribute's value registry where
            that lists it, else as the integer.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        self._check_radius_size(code, 'enum', data)
        value = int.from_bytes(data, 'big')
        # NOTE: Tunnel-Type and Tunnel-Medium-Type carry a Tag in their first octet (RFC 2868
        # section 3.1), so they read as a member only with Tag 0.
        registry = _VALUES.get(code)  # type: ignore[call-overload]
        if registry is not None:
            value = registry.klass._value2member_map_.get(value, value)  # pylint: disable=protected-access
        return Data_Integer(value=value)

    def _read_attr_vsa(self, code: 'AttributeCode', data: 'bytes') -> 'Data_VendorSpecific':
        """Read a value of data type ``vsa`` (:rfc:`8044#section-3.14`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is short of a Vendor-Id and a VSA-Data
                octet.

        """
        self._check_radius_size(code, 'vsa', data)
        return Data_VendorSpecific(vendor_id=int.from_bytes(data[:4], 'big'), data=data[4:])

    def _read_attr_time(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Time':
        """Read a value of data type ``time`` (:rfc:`8044#section-3.3`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 4 octets.

        """
        self._check_radius_size(code, 'time', data)
        seconds = int.from_bytes(data, 'big')
        return Data_Time(timestamp=datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc))

    def _read_attr_concat(self, code: 'AttributeCode', data: 'bytes') -> 'bytes':
        """Read a value of data type ``concat`` (:rfc:`8044#section-3.6`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            ``data`` itself, undistinguished octets.

        Raises:
            ProtocolError: If ``data`` is empty.

        """
        self._check_radius_size(code, 'concat', data)
        return data

    def _read_attr_ipv6addr(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Address':
        """Read a value of data type ``ipv6addr`` (:rfc:`8044#section-3.9`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 16 octets.

        """
        self._check_radius_size(code, 'ipv6addr', data)
        return Data_Address(address=ipaddress.IPv6Address(data))

    def _read_attr_ifid(self, code: 'AttributeCode', data: 'bytes') -> 'bytes':
        """Read a value of data type ``ifid`` (:rfc:`8044#section-3.7`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            ``data`` itself, the 8 octets of an interface identifier.

        Raises:
            ProtocolError: If ``data`` is not of 8 octets.

        """
        self._check_radius_size(code, 'ifid', data)
        return data

    def _read_attr_ipv6prefix(self, code: 'AttributeCode', data: 'bytes') -> 'Data_IPv6Prefix':
        """Read a value of data type ``ipv6prefix`` (:rfc:`8044#section-3.10`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 2 to 18 octets, its
                Prefix-Length is over 128 or over the bits of its Prefix, or a
                bit of its Prefix past the Prefix-Length is set.

        """
        name = self._radius_name(code)
        self._check_radius_size(code, 'ipv6prefix', data, (range(RADIUS_MINIMUM['ipv6prefix'], 18 + 1),))
        reserved, prefix_length, prefix = data[0], data[1], data[2:]
        if prefix_length > 128 or prefix_length > 8 * len(prefix):
            raise ProtocolError(f'{self.alias}: {name} invalid prefix length: {prefix_length}')
        try:
            network = ipaddress.IPv6Network((prefix.ljust(16, b'\x00'), prefix_length))
        except ValueError as exc:
            raise ProtocolError(f'{self.alias}: {name} invalid prefix: {prefix!r}') from exc
        if reserved:
            report(f'{self.alias}: {name} reserved field set: {reserved:#04x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        return Data_IPv6Prefix(reserved=reserved, prefix_length=prefix_length, prefix=network,
                               prefix_size=len(prefix))

    def _read_attr_integer64(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Integer':
        """Read a value of data type ``integer64`` (:rfc:`8044#section-3.12`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 8 octets.

        """
        self._check_radius_size(code, 'integer64', data)
        return Data_Integer(value=int.from_bytes(data, 'big'))

    def _read_attr_ipv4prefix(self, code: 'AttributeCode', data: 'bytes') -> 'Data_IPv4Prefix':
        """Read a value of data type ``ipv4prefix`` (:rfc:`8044#section-3.11`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is not of 6 octets, its Prefix-Length is
                over 32, or a bit of its Prefix past the Prefix-Length is set.

        """
        name = self._radius_name(code)
        self._check_radius_size(code, 'ipv4prefix', data)
        reserved, prefix_length = data[0], data[1]
        if prefix_length > 32:
            raise ProtocolError(f'{self.alias}: {name} invalid prefix length: {prefix_length}')
        try:
            network = ipaddress.IPv4Network((data[2:], prefix_length))
        except ValueError as exc:
            raise ProtocolError(f'{self.alias}: {name} invalid prefix: {data[2:]!r}') from exc
        if reserved:
            report(f'{self.alias}: {name} reserved field set: {reserved:#04x}',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        if not int(network.network_address) and prefix_length != 32:
            report(f'{self.alias}: {name} prefix length {prefix_length} of 0.0.0.0, not 32',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        return Data_IPv4Prefix(reserved=reserved, prefix_length=prefix_length, prefix=network)

    def _read_attr_tlv(self, code: 'AttributeCode', data: 'bytes') -> 'Data_TLVs':
        """Read a value of data type ``tlv`` (:rfc:`8044#section-3.13`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value; each TLV-Data as raw octets, as its attribute's
            specification alone gives its data type.

        Raises:
            ProtocolError: If a TLV-Length is below 3, or runs past ``data``.

        """
        self._check_radius_size(code, 'tlv', data)
        tlvs = []  # type: list[Data_TLV]
        offset = 0
        while offset < len(data):
            if len(data) - offset < 3 or not 3 <= data[offset + 1] <= len(data) - offset:
                raise ProtocolError(f'{self.alias}: {self._radius_name(code)} invalid TLV length at '
                                    f'octet {offset}')
            length = data[offset + 1]
            tlvs.append(Data_TLV(type=data[offset], length=length, data=data[offset + 2:offset + length]))
            offset += length
        return Data_TLVs(tlvs=tuple(tlvs))

    def _read_attr_extended(self, code: 'AttributeCode', data: 'bytes') -> 'Data_Extended':
        """Read a value of data type ``extended`` (:rfc:`8044#section-3.15`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value, its Ext-Data as raw octets, which
            :meth:`_read_radius_attributes` decodes.

        Raises:
            ProtocolError: If ``data`` is short of an Extended-Type and an
                Ext-Data octet.

        """
        self._check_radius_size(code, 'extended', data)
        return Data_Extended(extended_type=self._read_extended_type(code, data[0]), data=data[1:])

    def _read_attr_long_extended(self, code: 'AttributeCode', data: 'bytes') -> 'Data_LongExtended':
        """Read a value of data type ``long-extended`` (:rfc:`8044#section-3.16`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value, its Ext-Data as raw octets, which
            :meth:`_read_radius_fragment` decodes unless it is a fragment.

        Raises:
            ProtocolError: If ``data`` is short of an Extended-Type, the flags
                and an Ext-Data octet.

        """
        self._check_radius_size(code, 'long_extended', data)
        return Data_LongExtended(
            extended_type=self._read_extended_type(code, data[0]),
            more=bool(data[1] & 0x80),
            truncation=bool(data[1] & 0x40),
            reserved=data[1] & 0x3F,
            data=data[2:],
        )

    def _read_attr_evs(self, code: 'AttributeCode', data: 'bytes') -> 'Data_ExtendedVendorSpecific':
        """Read a value of data type ``evs`` (:rfc:`8044#section-3.17`).

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value.

        Raises:
            ProtocolError: If ``data`` is short of a Vendor-Id, a Vendor-Type
                and an EVS-Data octet.

        """
        self._check_radius_size(code, 'evs', data)
        return Data_ExtendedVendorSpecific(vendor_id=int.from_bytes(data[:4], 'big'), vendor_type=data[4],
                                           data=data[5:])

    def _make_attr_unknown(self, code: 'AttributeCode', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a value with no data type registered.

        Args:
            code: Attribute code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        if data:
            raise ProtocolError(f'{self.alias}: {self._radius_name(code)} no constructor; give its octets')
        return b''

    def _make_attr_text(self, code: 'AttributeCode', data: 'Data_Text | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``text``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``text``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``text`` is not a :obj:`str`.

        """
        text = data.get('text', '')
        if not isinstance(text, str):
            raise ProtocolError(f'{self.alias}: {self._radius_name(code)} invalid text: {text!r}')
        return text.encode('utf-8')

    def _make_attr_string(self, code: 'AttributeCode', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``string``, whose octets are given as is.

        Args:
            code: Attribute code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_attr_unknown(code, data)

    def _make_attr_ipv4addr(self, code: 'AttributeCode', data: 'Data_Address | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``ipv4addr``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``address``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``address`` is no IPv4 address.

        """
        name = f'{self.alias}: {self._radius_name(code)} address'
        return parse_ip_address(data.get('address', 0), name, version=4).packed

    def _make_attr_integer(self, code: 'AttributeCode', data: 'Data_Integer | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``integer``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``value``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` does not fit in 32 bits.

        """
        value = self._make_uint(data.get('value', 0), bits=32, name=f'{self._radius_name(code)} value')
        return self._make_pack(value, size=4)

    def _make_attr_enum(self, code: 'AttributeCode', data: 'Data_Integer | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``enum``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``value``, a member of the attribute's
                value registry or an integer.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` does not fit in 32 bits.

        """
        value = self._make_uint(data.get('value', 0), bits=32, name=f'{self._radius_name(code)} value')
        return self._make_pack(value, size=4)

    def _make_attr_vsa(self, code: 'AttributeCode', data: 'Data_VendorSpecific | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``vsa``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``vendor_id`` and ``data``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``vendor_id`` does not fit in 32 bits, or
                ``data`` is not :class:`bytes`.

        """
        name = self._radius_name(code)
        vendor_id = self._make_uint(data.get('vendor_id', 0), bits=32, name=f'{name} vendor ID')
        return self._make_pack(vendor_id, size=4) + self._make_radius_octets(code, data.get('data', b''))

    def _make_attr_time(self, code: 'AttributeCode', data: 'Data_Time | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``time``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``timestamp``, an aware
                :class:`~datetime.datetime` or the seconds since 00:00:00 UTC,
                January 1, 1970.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``timestamp`` is a naive datetime, or not a whole
                number of seconds that fits in 32 bits.

        """
        name = self._radius_name(code)
        timestamp = data.get('timestamp', 0)
        if isinstance(timestamp, datetime.datetime):
            seconds = timestamp.timestamp()
            if timestamp.tzinfo is None or seconds != int(seconds):
                raise ProtocolError(f'{self.alias}: {name} invalid timestamp: {timestamp!r}, must be aware '
                                    'and of whole seconds')
            timestamp = int(seconds)
        return self._make_pack(self._make_uint(timestamp, bits=32, name=f'{name} timestamp'), size=4)

    def _make_attr_concat(self, code: 'AttributeCode', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``concat``, whose octets are given as is.

        Args:
            code: Attribute code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_attr_unknown(code, data)

    def _make_attr_ipv6addr(self, code: 'AttributeCode', data: 'Data_Address | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``ipv6addr``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``address``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``address`` is no IPv6 address.

        """
        name = f'{self.alias}: {self._radius_name(code)} address'
        return parse_ip_address(data.get('address', 0), name, version=6).packed

    def _make_attr_ifid(self, code: 'AttributeCode', data: 'Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``ifid``, whose octets are given as is.

        Args:
            code: Attribute code.
            data: Value fields; none can be written.

        Returns:
            Empty value, for no fields.

        Raises:
            ProtocolError: If ``data`` holds a field.

        """
        return self._make_attr_unknown(code, data)

    def _make_attr_ipv6prefix(self, code: 'AttributeCode', data: 'Data_IPv6Prefix | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``ipv6prefix``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``prefix``, and optionally ``reserved``,
                zero by default, ``prefix_length``, that of ``prefix``, and
                ``prefix_size``, the fewest octets holding ``prefix``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``prefix`` is no IPv6 network, ``prefix_length``
                is not its, ``prefix_size`` is over 16, or ``reserved`` does not
                fit in an octet.

        """
        name = self._radius_name(code)
        network = self._make_radius_network(code, data, ipaddress.IPv6Network)
        size = data.get('prefix_size')
        size = self._make_uint((network.prefixlen + 7) // 8 if size is None else size, bits=8,
                               name=f'{name} prefix size')
        if size > 16:
            raise ProtocolError(f'{self.alias}: {name} prefix size {size}, over 16')
        reserved = self._make_uint(data.get('reserved', 0), bits=8, name=f'{name} reserved')
        return bytes((reserved, network.prefixlen)) + network.network_address.packed[:size]

    def _make_attr_integer64(self, code: 'AttributeCode', data: 'Data_Integer | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``integer64``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``value``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` does not fit in 64 bits.

        """
        value = self._make_uint(data.get('value', 0), bits=64, name=f'{self._radius_name(code)} value')
        return self._make_pack(value, size=8)

    def _make_attr_ipv4prefix(self, code: 'AttributeCode', data: 'Data_IPv4Prefix | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``ipv4prefix``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``prefix``, and optionally ``reserved``,
                zero by default, and ``prefix_length``, that of ``prefix``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``prefix`` is no IPv4 network, ``prefix_length``
                is not its, or ``reserved`` does not fit in an octet.

        """
        network = self._make_radius_network(code, data, ipaddress.IPv4Network)
        reserved = self._make_uint(data.get('reserved', 0), bits=8, name=f'{self._radius_name(code)} reserved')
        return bytes((reserved, network.prefixlen)) + network.network_address.packed

    def _make_attr_tlv(self, code: 'AttributeCode', data: 'Data_TLVs | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``tlv``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``tlvs``, each its ``type``, ``data`` and
                optionally ``length``, as
                :class:`~pcapkit.protocols.application.radius.data.TLV` holds
                them.

        Returns:
            Value.

        Raises:
            ProtocolError: If a TLV is malformed, longer than 255 octets, or its
                ``length`` is not its own.
            UnexpectedKeyword: If a TLV holds a key its data model does not
                define (:issue:`3600`).

        """
        name = self._radius_name(code)
        out = bytearray()
        for tlv in data.get('tlvs', ()):
            if not isinstance(tlv, Mapping) or 'type' not in tlv:
                raise ProtocolError(f'{self.alias}: {name} invalid TLV: {tlv!r}')
            with self._read_fields(tlv, self._make_attr_tlv, name=name, model=Data_TLV) as entry:
                tlv_type, value, length = entry['type'], entry.get('data', b''), entry.get('length')
            body = self._make_radius_octets(code, value)
            size = self._make_uint(2 + len(body), bits=8, name=f'{name} TLV length')
            if length is not None and length != size:
                raise ProtocolError(f'{self.alias}: {name} invalid TLV length: {length}, where the TLV is '
                                    f'{size} octets')
            out += bytes((self._make_uint(tlv_type, bits=8, name=f'{name} TLV type'), size)) + body
        return bytes(out)

    def _make_attr_extended(self, code: 'AttributeCode', data: 'Data_Extended | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``extended``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``extended_type``, the
                ``Type.Extended-Type``, and ``data``, the Ext-Data, as raw
                octets, or the data model of its value or a mapping of its
                fields.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``extended_type`` is not of ``code``, or ``data``
                is malformed.

        """
        extended_type = self._make_extended_type(code, data.get('extended_type'))
        return bytes((int(extended_type) & 0xFF,)) + self._make_radius_value(extended_type, data.get('data', b''))

    def _make_attr_long_extended(self, code: 'AttributeCode',
                                 data: 'Data_LongExtended | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``long-extended``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``extended_type`` and ``data``, as for
                :meth:`_make_attr_extended`, and optionally the ``more`` and
                ``truncation`` flags, clear by default, and ``reserved``, zero.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``extended_type`` is not of ``code``, a flag does
                not fit, or ``data`` is malformed.

        """
        name = self._radius_name(code)
        extended_type = self._make_extended_type(code, data.get('extended_type'))
        flags = (self._make_uint(data.get('more', False), bits=1, name=f'{name} M flag') << 7
                 | self._make_uint(data.get('truncation', False), bits=1, name=f'{name} T flag') << 6
                 | self._make_uint(data.get('reserved', 0), bits=6, name=f'{name} reserved'))
        return bytes((int(extended_type) & 0xFF, flags)) + self._make_radius_value(extended_type,
                                                                                   data.get('data', b''))

    def _make_attr_evs(self, code: 'AttributeCode', data: 'Data_ExtendedVendorSpecific | Mapping[str, Any]') -> 'bytes':
        """Make a value of data type ``evs``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``vendor_id``, ``vendor_type`` and
                ``data``.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``vendor_id`` does not fit in 32 bits,
                ``vendor_type`` in 8, or ``data`` is not :class:`bytes`.

        """
        name = self._radius_name(code)
        vendor_id = self._make_uint(data.get('vendor_id', 0), bits=32, name=f'{name} vendor ID')
        vendor_type = self._make_uint(data.get('vendor_type', 0), bits=8, name=f'{name} vendor type')
        return (self._make_pack(vendor_id, size=4) + bytes((vendor_type,))
                + self._make_radius_octets(code, data.get('data', b'')))

    def _read_radius_value(self, code: 'AttributeCode', data: 'bytes') -> 'Union[Data_AttributeValue, bytes]':
        """Read a value by the data type :attr:`__attribute__` registers for its code.

        Args:
            code: Attribute code.
            data: Value.

        Returns:
            Parsed value; ``data`` itself where it breaks its data type's
            format, an invalid attribute (:rfc:`6929#section-2.8`).

        Raises:
            ProtocolError: If :attr:`__attribute__` names a method the class does
                not have.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for an invalid attribute,
                as :func:`~pcapkit.utilities.conformance.report` warns.

        """
        parser, _ = self._lookup_radius_attribute(code)
        try:
            with CaughtByCaller(ProtocolError):
                return parser(code, data)
        except ProtocolError as exc:
            report(str(exc), verdict=engine_verdict(_MIMIC_RULES, 'value',
                                                    self._lookup_registry(self.__attribute__, code), data))
        return data

    def _make_radius_value(self, code: 'AttributeCode', value: 'Any') -> 'bytes':
        """Make a value by the data type :attr:`__attribute__` registers for its code.

        Args:
            code: Attribute code.
            value: Raw octets, or the value's data model or a mapping of its
                fields.

        Returns:
            Value.

        Raises:
            ProtocolError: If ``value`` is neither, or :attr:`__attribute__`
                names a method the class does not have.
            UnexpectedKeyword: If ``value`` holds a key its builder never
                reads (:issue:`3572`).

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if not isinstance(value, Mapping):
            raise ProtocolError(f'{self.alias}: {self._radius_name(code)} invalid value: {value!r}')
        _, constructor = self._lookup_radius_attribute(code)
        with self._read_fields(value, constructor, name=self._radius_name(code)) as fields:
            octets = constructor(code, fields)
        return octets

    def _read_radius_fragment(self, entries: 'list[tuple[Enum_Attribute, int, bytes]]', index: 'int',
                              value: 'Data_LongExtended') -> 'Data_LongExtended':
        """Check a Long Extended Type attribute's fragmentation, and decode its Ext-Data if it is whole.

        Args:
            entries: Each attribute's Type, Length and value octets.
            index: Index of the attribute in ``entries``.
            value: Its parsed value.

        Returns:
            ``value``, its Ext-Data decoded by its ``Type.Extended-Type`` where
            the attribute is no fragment (:rfc:`6929#section-2.2`).

        Warns:
            ProtocolWarning: On a parse or a rebuild, if its M flag is set but
                its Length is not 255, or no fragment of the same
                ``Type.Extended-Type`` follows it and its T flag is clear
                (:rfc:`8044#section-3.16`).

        """
        type_, length, octets = entries[index]
        name = self._radius_name(value.extended_type)
        if value.more:
            if length != RADIUS_FRAGMENT_LENGTH:
                report(f'{self.alias}: {name} M flag set on a {length}-octet attribute',
                       verdict=engine_verdict(_MIMIC_RULES, 'rule'))
            following = entries[index + 1] if index + 1 < len(entries) else None
            if not value.truncation and (following is None or following[0] != type_
                                         or following[2][:1] != octets[:1]):
                report(f'{self.alias}: {name} M flag set, with no fragment following',
                       verdict=engine_verdict(_MIMIC_RULES, 'rule'))
            return value
        previous = entries[index - 1] if index else None
        if previous is not None and previous[0] == type_ and previous[2][:1] == octets[:1] \
                and len(previous[2]) > 1 and previous[2][1] & 0x80:
            return value
        return Data_LongExtended(
            extended_type=value.extended_type,
            more=value.more,
            truncation=value.truncation,
            reserved=value.reserved,
            data=self._read_radius_value(value.extended_type, octets[2:]),
        )

    def _check_radius_concat(self, entries: 'list[tuple[Enum_Attribute, int, bytes]]') -> 'None':
        """Check that the attributes of data type ``concat`` of each Type are consecutive.

        Args:
            entries: Each attribute's Type, Length and value octets.

        Warns:
            ProtocolWarning: On a parse or a rebuild, once for each Type whose
                attributes are not (:rfc:`8044#section-3.6`).

        """
        seen, warned = set(), set()  # type: set[int], set[int]
        previous = None  # type: Optional[int]
        for type_, _, _ in entries:
            code = int(type_)
            if (code != previous and code in seen and code not in warned
                    and self._lookup_registry(self.__attribute__, code) == 'concat'):
                warned.add(code)
                report(f'{self.alias}: {self._radius_name(code)} attributes not consecutive',
                       verdict=engine_verdict(_MIMIC_RULES, 'rule'))
            seen.add(code)
            previous = code

    def _lookup_radius_attribute(self, code: 'AttributeCode') -> 'tuple[AttributeParser, AttributeConstructor]':
        """Look up the parser and constructor of an attribute's value.

        Args:
            code: Attribute code.

        Returns:
            What :attr:`__attribute__` holds for ``code``, as callables.

        Raises:
            ProtocolError: If :attr:`__attribute__` names a method the class does
                not have.

        """
        name = self._lookup_registry(self.__attribute__, code)
        if not isinstance(name, str):
            return name[0], name[1]
        parser = getattr(self, f'_read_attr_{name}', None)
        constructor = getattr(self, f'_make_attr_{name}', None)
        if parser is None or constructor is None:
            raise ProtocolError(f'{self.alias}: no attribute methods named {name!r}')
        return parser, constructor

    def _check_radius_size(self, code: 'AttributeCode', dtype: 'str', data: 'bytes',
                           rule: 'Optional[Rule]' = None) -> 'None':
        """Check a value's octets against those its data type takes (:rfc:`8044#section-3`).

        Args:
            code: Attribute code.
            dtype: Data type, as :attr:`__attribute__` names it.
            data: Value.
            rule: The octets it takes, the fields of a
                :class:`~pcapkit.corekit.schema.option_length.Length`;
                :data:`None` for those of
                :data:`~pcapkit.protocols.application.radius.const.RADIUS_FIXED`,
                or else at least those of
                :data:`~pcapkit.protocols.application.radius.const.RADIUS_MINIMUM`.

        Raises:
            ProtocolError: If ``data`` breaks ``rule``, as
                :func:`~pcapkit.corekit.schema.option_length.check_length`
                refuses a structural Length (:issue:`3945`).

        """
        if rule is None:
            fixed = RADIUS_FIXED.get(dtype)
            rule = (fixed, True) if fixed is not None else (RADIUS_MINIMUM[dtype], False)
        check_length(len(data), rule, {}, dtype, name=self.alias, structural=True,
                     message=lambda name, length, wants: f'{name}: {self._radius_name(code)} invalid {dtype}: '
                                                         f'{length} octet(s)')

    def _read_extended_type(self, code: 'AttributeCode', octet: 'int') -> 'Enum_ExtendedAttribute | int':
        """Read an Extended-Type as its ``Type.Extended-Type``.

        Args:
            code: Attribute type.
            octet: Extended-Type.

        Returns:
            The ``Type.Extended-Type``, as the int itself where no extended space
            holds it.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if ``octet`` is reserved
                (:rfc:`6929#section-2.1`).

        """
        value = int(code) << 8 | octet
        if octet in RADIUS_RESERVED_EXTENDED_TYPES:
            report(f'{self.alias}: {self._radius_name(value)} reserved Extended-Type',
                   verdict=engine_verdict(_MIMIC_RULES, 'rule'))
        try:
            return Enum_ExtendedAttribute.get(value)
        except ValueError:
            return value

    def _make_extended_type(self, code: 'AttributeCode', value: 'Any') -> 'Enum_ExtendedAttribute':
        """Make the ``Type.Extended-Type`` of an extended value.

        Args:
            code: Attribute type.
            value: ``Type.Extended-Type``, as an enum or an int.

        Returns:
            The ``Type.Extended-Type``.

        Raises:
            ProtocolError: If ``value`` is missing, or not of ``code``.

        """
        name = self._radius_name(code)
        if value is None:
            raise ProtocolError(f'{self.alias}: {name} no extended type')
        extended_type = self._make_index(value, Enum_ExtendedAttribute, bits=16, name=f'{name} extended type')
        if int(extended_type) >> 8 != int(code):
            raise ProtocolError(f'{self.alias}: {name} extended type {int(extended_type):#06x} is not of '
                                f'Type {int(code)}')
        return extended_type

    def _make_radius_octets(self, code: 'AttributeCode', value: 'Any') -> 'bytes':
        """Make a field of undistinguished octets.

        Args:
            code: Attribute code.
            value: The octets.

        Returns:
            ``value``.

        Raises:
            ProtocolError: If ``value`` is not :class:`bytes`.

        """
        if not isinstance(value, (bytes, bytearray)):
            raise ProtocolError(f'{self.alias}: {self._radius_name(code)} invalid data: {value!r}')
        return bytes(value)

    def _make_radius_network(self, code: 'AttributeCode', data: 'Mapping[str, Any]',
                             kind: 'type[ipaddress.IPv4Network] | type[ipaddress.IPv6Network]') -> 'Any':
        """Make the prefix of a value of data type ``ipv4prefix`` or ``ipv6prefix``.

        Args:
            code: Attribute code.
            data: Value fields, i.e. ``prefix`` and optionally ``prefix_length``.
            kind: Network class of the data type.

        Returns:
            The prefix, as ``kind``.

        Raises:
            ProtocolError: If ``prefix`` is no network of ``kind``, or
                ``prefix_length`` is not its.

        """
        name = self._radius_name(code)
        prefix = data.get('prefix', '0.0.0.0/0' if kind is ipaddress.IPv4Network else '::/0')
        try:
            network = kind(prefix)
        except (TypeError, ValueError) as exc:
            raise ProtocolError(f'{self.alias}: {name} invalid prefix: {prefix!r}') from exc
        prefix_length = data.get('prefix_length')
        if prefix_length is not None and prefix_length != network.prefixlen:
            raise ProtocolError(f'{self.alias}: {name} prefix length {prefix_length} is not that of {network}')
        return network

    @staticmethod
    def _radius_name(code: 'AttributeCode') -> 'str':
        """Name an attribute in a message.

        Args:
            code: Attribute code.

        Returns:
            ``[Attribute ${Type}]``, or ``[Attribute ${Type}.${Extended-Type}]``
            in an extended space.

        """
        value = int(code)
        return f'[Attribute {value}]' if value < 256 else f'[Attribute {value >> 8}.{value & 0xFF}]'
