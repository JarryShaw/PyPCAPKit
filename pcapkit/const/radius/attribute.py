# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""RADIUS Attribute Types
============================

.. module:: pcapkit.const.radius.attribute

This module contains the constant enumeration for **RADIUS Attribute Types**,
which is automatically generated from :class:`pcapkit.vendor.radius.attribute.Attribute`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Attribute']


class Attribute(EnumRegistry, IntEnum):
    """[Attribute] RADIUS Attribute Types"""

    #: User-Name (text) [:rfc:`2865`]
    User_Name = 1

    #: User-Password (string) [:rfc:`2865`]
    User_Password = 2

    #: CHAP-Password (string) [:rfc:`2865`]
    CHAP_Password = 3

    #: NAS-IP-Address (ipv4addr) [:rfc:`2865`]
    NAS_IP_Address = 4

    #: NAS-Port (integer) [:rfc:`2865`]
    NAS_Port = 5

    #: Service-Type (enum) [:rfc:`2865`]
    Service_Type = 6

    #: Framed-Protocol (enum) [:rfc:`2865`]
    Framed_Protocol = 7

    #: Framed-IP-Address (ipv4addr) [:rfc:`2865`]
    Framed_IP_Address = 8

    #: Framed-IP-Netmask (ipv4addr) [:rfc:`2865`]
    Framed_IP_Netmask = 9

    #: Framed-Routing (enum) [:rfc:`2865`]
    Framed_Routing = 10

    #: Filter-Id (text) [:rfc:`2865`]
    Filter_Id = 11

    #: Framed-MTU (integer) [:rfc:`2865`]
    Framed_MTU = 12

    #: Framed-Compression (enum) [:rfc:`2865`]
    Framed_Compression = 13

    #: Login-IP-Host (ipv4addr) [:rfc:`2865`]
    Login_IP_Host = 14

    #: Login-Service (enum) [:rfc:`2865`]
    Login_Service = 15

    #: Login-TCP-Port (integer) [:rfc:`2865`]
    Login_TCP_Port = 16

    #: Unassigned
    Unassigned_17 = 17

    #: Reply-Message (text) [:rfc:`2865`]
    Reply_Message = 18

    #: Callback-Number (text) [:rfc:`2865`]
    Callback_Number = 19

    #: Callback-Id (text) [:rfc:`2865`]
    Callback_Id = 20

    #: Unassigned
    Unassigned_21 = 21

    #: Framed-Route (text) [:rfc:`2865`]
    Framed_Route = 22

    #: Framed-IPX-Network (ipv4addr) [:rfc:`2865`]
    Framed_IPX_Network = 23

    #: State (string) [:rfc:`2865`]
    State = 24

    #: Class (string) [:rfc:`2865`]
    Class = 25

    #: Vendor-Specific (vsa) [:rfc:`2865`]
    Vendor_Specific = 26

    #: Session-Timeout (integer) [:rfc:`2865`]
    Session_Timeout = 27

    #: Idle-Timeout (integer) [:rfc:`2865`]
    Idle_Timeout = 28

    #: Termination-Action (enum) [:rfc:`2865`]
    Termination_Action = 29

    #: Called-Station-Id (text) [:rfc:`2865`]
    Called_Station_Id = 30

    #: Calling-Station-Id (text) [:rfc:`2865`]
    Calling_Station_Id = 31

    #: NAS-Identifier (text) [:rfc:`2865`]
    NAS_Identifier = 32

    #: Proxy-State (string) [:rfc:`2865`]
    Proxy_State = 33

    #: Login-LAT-Service (text) [:rfc:`2865`]
    Login_LAT_Service = 34

    #: Login-LAT-Node (text) [:rfc:`2865`]
    Login_LAT_Node = 35

    #: Login-LAT-Group (string) [:rfc:`2865`]
    Login_LAT_Group = 36

    #: Framed-AppleTalk-Link (integer) [:rfc:`2865`]
    Framed_AppleTalk_Link = 37

    #: Framed-AppleTalk-Network (integer) [:rfc:`2865`]
    Framed_AppleTalk_Network = 38

    #: Framed-AppleTalk-Zone (text) [:rfc:`2865`]
    Framed_AppleTalk_Zone = 39

    #: Acct-Status-Type (enum) [:rfc:`2866`]
    Acct_Status_Type = 40

    #: Acct-Delay-Time (integer) [:rfc:`2866`]
    Acct_Delay_Time = 41

    #: Acct-Input-Octets (integer) [:rfc:`2866`]
    Acct_Input_Octets = 42

    #: Acct-Output-Octets (integer) [:rfc:`2866`]
    Acct_Output_Octets = 43

    #: Acct-Session-Id (text) [:rfc:`2866`]
    Acct_Session_Id = 44

    #: Acct-Authentic (enum) [:rfc:`2866`]
    Acct_Authentic = 45

    #: Acct-Session-Time (integer) [:rfc:`2866`]
    Acct_Session_Time = 46

    #: Acct-Input-Packets (integer) [:rfc:`2866`]
    Acct_Input_Packets = 47

    #: Acct-Output-Packets (integer) [:rfc:`2866`]
    Acct_Output_Packets = 48

    #: Acct-Terminate-Cause (enum) [:rfc:`2866`]
    Acct_Terminate_Cause = 49

    #: Acct-Multi-Session-Id (text) [:rfc:`2866`]
    Acct_Multi_Session_Id = 50

    #: Acct-Link-Count (integer) [:rfc:`2866`]
    Acct_Link_Count = 51

    #: Acct-Input-Gigawords (integer) [:rfc:`2869`]
    Acct_Input_Gigawords = 52

    #: Acct-Output-Gigawords (integer) [:rfc:`2869`]
    Acct_Output_Gigawords = 53

    #: Unassigned
    Unassigned_54 = 54

    #: Event-Timestamp (time) [:rfc:`2869`]
    Event_Timestamp = 55

    #: Egress-VLANID (integer) [:rfc:`4675`]
    Egress_VLANID = 56

    #: Ingress-Filters (enum) [:rfc:`4675`]
    Ingress_Filters = 57

    #: Egress-VLAN-Name (text) [:rfc:`4675`]
    Egress_VLAN_Name = 58

    #: User-Priority-Table (string) [:rfc:`4675`]
    User_Priority_Table = 59

    #: CHAP-Challenge (string) [:rfc:`2865`]
    CHAP_Challenge = 60

    #: NAS-Port-Type (enum) [:rfc:`2865`]
    NAS_Port_Type = 61

    #: Port-Limit (integer) [:rfc:`2865`]
    Port_Limit = 62

    #: Login-LAT-Port (text) [:rfc:`2865`]
    Login_LAT_Port = 63

    #: Tunnel-Type (enum) [:rfc:`2868`]
    Tunnel_Type = 64

    #: Tunnel-Medium-Type (enum) [:rfc:`2868`]
    Tunnel_Medium_Type = 65

    #: Tunnel-Client-Endpoint (text) [:rfc:`2868`]
    Tunnel_Client_Endpoint = 66

    #: Tunnel-Server-Endpoint (text) [:rfc:`2868`]
    Tunnel_Server_Endpoint = 67

    #: Acct-Tunnel-Connection (text) [:rfc:`2867`]
    Acct_Tunnel_Connection = 68

    #: Tunnel-Password (string) [:rfc:`2868`]
    Tunnel_Password = 69

    #: ARAP-Password (string) [:rfc:`2869`]
    ARAP_Password = 70

    #: ARAP-Features (string) [:rfc:`2869`]
    ARAP_Features = 71

    #: ARAP-Zone-Access (enum) [:rfc:`2869`]
    ARAP_Zone_Access = 72

    #: ARAP-Security (integer) [:rfc:`2869`]
    ARAP_Security = 73

    #: ARAP-Security-Data (text) [:rfc:`2869`]
    ARAP_Security_Data = 74

    #: Password-Retry (integer) [:rfc:`2869`]
    Password_Retry = 75

    #: Prompt (enum) [:rfc:`2869`]
    Prompt = 76

    #: Connect-Info (text) [:rfc:`2869`]
    Connect_Info = 77

    #: Configuration-Token (text) [:rfc:`2869`]
    Configuration_Token = 78

    #: EAP-Message (concat) [:rfc:`2869`]
    EAP_Message = 79

    #: Message-Authenticator (string) [:rfc:`2869`]
    Message_Authenticator = 80

    #: Tunnel-Private-Group-ID (text) [:rfc:`2868`]
    Tunnel_Private_Group_ID = 81

    #: Tunnel-Assignment-ID (text) [:rfc:`2868`]
    Tunnel_Assignment_ID = 82

    #: Tunnel-Preference (integer) [:rfc:`2868`]
    Tunnel_Preference = 83

    #: ARAP-Challenge-Response (string) [:rfc:`2869`]
    ARAP_Challenge_Response = 84

    #: Acct-Interim-Interval (integer) [:rfc:`2869`]
    Acct_Interim_Interval = 85

    #: Acct-Tunnel-Packets-Lost (integer) [:rfc:`2867`]
    Acct_Tunnel_Packets_Lost = 86

    #: NAS-Port-Id (text) [:rfc:`2869`]
    NAS_Port_Id = 87

    #: Framed-Pool (text) [:rfc:`2869`]
    Framed_Pool = 88

    #: CUI (string) [:rfc:`4372`]
    CUI = 89

    #: Tunnel-Client-Auth-ID (text) [:rfc:`2868`]
    Tunnel_Client_Auth_ID = 90

    #: Tunnel-Server-Auth-ID (text) [:rfc:`2868`]
    Tunnel_Server_Auth_ID = 91

    #: NAS-Filter-Rule (text) [:rfc:`4849`]
    NAS_Filter_Rule = 92

    #: Unassigned
    Unassigned_93 = 93

    #: Originating-Line-Info (string) [:rfc:`7155`]
    Originating_Line_Info = 94

    #: NAS-IPv6-Address (ipv6addr) [:rfc:`3162`]
    NAS_IPv6_Address = 95

    #: Framed-Interface-Id (ifid) [:rfc:`3162`]
    Framed_Interface_Id = 96

    #: Framed-IPv6-Prefix (ipv6prefix) [:rfc:`3162`]
    Framed_IPv6_Prefix = 97

    #: Login-IPv6-Host (ipv6addr) [:rfc:`3162`]
    Login_IPv6_Host = 98

    #: Framed-IPv6-Route (text) [:rfc:`3162`]
    Framed_IPv6_Route = 99

    #: Framed-IPv6-Pool (text) [:rfc:`3162`]
    Framed_IPv6_Pool = 100

    #: Error-Cause Attribute (enum) [:rfc:`3576`]
    Error_Cause_Attribute = 101

    #: EAP-Key-Name (string) [:rfc:`4072`][:rfc:`7268`]
    EAP_Key_Name = 102

    #: Digest-Response (text) [:rfc:`5090`]
    Digest_Response = 103

    #: Digest-Realm (text) [:rfc:`5090`]
    Digest_Realm = 104

    #: Digest-Nonce (text) [:rfc:`5090`]
    Digest_Nonce = 105

    #: Digest-Response-Auth (text) [:rfc:`5090`]
    Digest_Response_Auth = 106

    #: Digest-Nextnonce (text) [:rfc:`5090`]
    Digest_Nextnonce = 107

    #: Digest-Method (text) [:rfc:`5090`]
    Digest_Method = 108

    #: Digest-URI (text) [:rfc:`5090`]
    Digest_URI = 109

    #: Digest-Qop (text) [:rfc:`5090`]
    Digest_Qop = 110

    #: Digest-Algorithm (text) [:rfc:`5090`]
    Digest_Algorithm = 111

    #: Digest-Entity-Body-Hash (text) [:rfc:`5090`]
    Digest_Entity_Body_Hash = 112

    #: Digest-CNonce (text) [:rfc:`5090`]
    Digest_CNonce = 113

    #: Digest-Nonce-Count (text) [:rfc:`5090`]
    Digest_Nonce_Count = 114

    #: Digest-Username (text) [:rfc:`5090`]
    Digest_Username = 115

    #: Digest-Opaque (text) [:rfc:`5090`]
    Digest_Opaque = 116

    #: Digest-Auth-Param (text) [:rfc:`5090`]
    Digest_Auth_Param = 117

    #: Digest-AKA-Auts (text) [:rfc:`5090`]
    Digest_AKA_Auts = 118

    #: Digest-Domain (text) [:rfc:`5090`]
    Digest_Domain = 119

    #: Digest-Stale (text) [:rfc:`5090`]
    Digest_Stale = 120

    #: Digest-HA1 (text) [:rfc:`5090`]
    Digest_HA1 = 121

    #: SIP-AOR (text) [:rfc:`5090`]
    SIP_AOR = 122

    #: Delegated-IPv6-Prefix (ipv6prefix) [:rfc:`4818`]
    Delegated_IPv6_Prefix = 123

    #: MIP6-Feature-Vector (integer64) [:rfc:`5447`]
    MIP6_Feature_Vector = 124

    #: MIP6-Home-Link-Prefix (string) [:rfc:`5447`]
    MIP6_Home_Link_Prefix = 125

    #: Operator-Name (text) [:rfc:`5580`]
    Operator_Name = 126

    #: Location-Information (string) [:rfc:`5580`]
    Location_Information = 127

    #: Location-Data (string) [:rfc:`5580`]
    Location_Data = 128

    #: Basic-Location-Policy-Rules (string) [:rfc:`5580`]
    Basic_Location_Policy_Rules = 129

    #: Extended-Location-Policy-Rules (string) [:rfc:`5580`]
    Extended_Location_Policy_Rules = 130

    #: Location-Capable (enum) [:rfc:`5580`]
    Location_Capable = 131

    #: Requested-Location-Info (enum) [:rfc:`5580`]
    Requested_Location_Info = 132

    #: Framed-Management-Protocol (enum) [:rfc:`5607`]
    Framed_Management_Protocol = 133

    #: Management-Transport-Protection (enum) [:rfc:`5607`]
    Management_Transport_Protection = 134

    #: Management-Policy-Id (text) [:rfc:`5607`]
    Management_Policy_Id = 135

    #: Management-Privilege-Level (integer) [:rfc:`5607`]
    Management_Privilege_Level = 136

    #: PKM-SS-Cert (concat) [:rfc:`5904`]
    PKM_SS_Cert = 137

    #: PKM-CA-Cert (concat) [:rfc:`5904`]
    PKM_CA_Cert = 138

    #: PKM-Config-Settings (string) [:rfc:`5904`]
    PKM_Config_Settings = 139

    #: PKM-Cryptosuite-List (string) [:rfc:`5904`]
    PKM_Cryptosuite_List = 140

    #: PKM-SAID (text) [:rfc:`5904`]
    PKM_SAID = 141

    #: PKM-SA-Descriptor (string) [:rfc:`5904`]
    PKM_SA_Descriptor = 142

    #: PKM-Auth-Key (string) [:rfc:`5904`]
    PKM_Auth_Key = 143

    #: DS-Lite-Tunnel-Name (string) [:rfc:`6519`]
    DS_Lite_Tunnel_Name = 144

    #: Mobile-Node-Identifier (string) [:rfc:`6572`]
    Mobile_Node_Identifier = 145

    #: Service-Selection (text) [:rfc:`6572`]
    Service_Selection = 146

    #: PMIP6-Home-LMA-IPv6-Address (ipv6addr) [:rfc:`6572`]
    PMIP6_Home_LMA_IPv6_Address = 147

    #: PMIP6-Visited-LMA-IPv6-Address (ipv6addr) [:rfc:`6572`]
    PMIP6_Visited_LMA_IPv6_Address = 148

    #: PMIP6-Home-LMA-IPv4-Address (ipv4addr) [:rfc:`6572`]
    PMIP6_Home_LMA_IPv4_Address = 149

    #: PMIP6-Visited-LMA-IPv4-Address (ipv4addr) [:rfc:`6572`]
    PMIP6_Visited_LMA_IPv4_Address = 150

    #: PMIP6-Home-HN-Prefix (ipv6prefix) [:rfc:`6572`]
    PMIP6_Home_HN_Prefix = 151

    #: PMIP6-Visited-HN-Prefix (ipv6prefix) [:rfc:`6572`]
    PMIP6_Visited_HN_Prefix = 152

    #: PMIP6-Home-Interface-ID (ifid) [:rfc:`6572`]
    PMIP6_Home_Interface_ID = 153

    #: PMIP6-Visited-Interface-ID (ifid) [:rfc:`6572`]
    PMIP6_Visited_Interface_ID = 154

    #: PMIP6-Home-IPv4-HoA (ipv4prefix) [:rfc:`6572`]
    PMIP6_Home_IPv4_HoA = 155

    #: PMIP6-Visited-IPv4-HoA (ipv4prefix) [:rfc:`6572`]
    PMIP6_Visited_IPv4_HoA = 156

    #: PMIP6-Home-DHCP4-Server-Address (ipv4addr) [:rfc:`6572`]
    PMIP6_Home_DHCP4_Server_Address = 157

    #: PMIP6-Visited-DHCP4-Server-Address (ipv4addr) [:rfc:`6572`]
    PMIP6_Visited_DHCP4_Server_Address = 158

    #: PMIP6-Home-DHCP6-Server-Address (ipv6addr) [:rfc:`6572`]
    PMIP6_Home_DHCP6_Server_Address = 159

    #: PMIP6-Visited-DHCP6-Server-Address (ipv6addr) [:rfc:`6572`]
    PMIP6_Visited_DHCP6_Server_Address = 160

    #: PMIP6-Home-IPv4-Gateway (ipv4addr) [:rfc:`6572`]
    PMIP6_Home_IPv4_Gateway = 161

    #: PMIP6-Visited-IPv4-Gateway (ipv4addr) [:rfc:`6572`]
    PMIP6_Visited_IPv4_Gateway = 162

    #: EAP-Lower-Layer (enum) [:rfc:`6677`]
    EAP_Lower_Layer = 163

    #: GSS-Acceptor-Service-Name (text) [:rfc:`7055`]
    GSS_Acceptor_Service_Name = 164

    #: GSS-Acceptor-Host-Name (text) [:rfc:`7055`]
    GSS_Acceptor_Host_Name = 165

    #: GSS-Acceptor-Service-Specifics (text) [:rfc:`7055`]
    GSS_Acceptor_Service_Specifics = 166

    #: GSS-Acceptor-Realm-Name (text) [:rfc:`7055`]
    GSS_Acceptor_Realm_Name = 167

    #: Framed-IPv6-Address (ipv6addr) [:rfc:`6911`]
    Framed_IPv6_Address = 168

    #: DNS-Server-IPv6-Address (ipv6addr) [:rfc:`6911`]
    DNS_Server_IPv6_Address = 169

    #: Route-IPv6-Information (ipv6prefix) [:rfc:`6911`]
    Route_IPv6_Information = 170

    #: Delegated-IPv6-Prefix-Pool (text) [:rfc:`6911`]
    Delegated_IPv6_Prefix_Pool = 171

    #: Stateful-IPv6-Address-Pool (text) [:rfc:`6911`]
    Stateful_IPv6_Address_Pool = 172

    #: IPv6-6rd-Configuration (tlv) [:rfc:`6930`]
    IPv6_6rd_Configuration = 173

    #: Allowed-Called-Station-Id (text) [:rfc:`7268`]
    Allowed_Called_Station_Id = 174

    #: EAP-Peer-Id (string) [:rfc:`7268`]
    EAP_Peer_Id = 175

    #: EAP-Server-Id (string) [:rfc:`7268`]
    EAP_Server_Id = 176

    #: Mobility-Domain-Id (integer) [:rfc:`7268`]
    Mobility_Domain_Id = 177

    #: Preauth-Timeout (integer) [:rfc:`7268`]
    Preauth_Timeout = 178

    #: Network-Id-Name (string) [:rfc:`7268`]
    Network_Id_Name = 179

    #: EAPoL-Announcement (concat) [:rfc:`7268`]
    EAPoL_Announcement = 180

    #: WLAN-HESSID (text) [:rfc:`7268`]
    WLAN_HESSID = 181

    #: WLAN-Venue-Info (integer) [:rfc:`7268`]
    WLAN_Venue_Info = 182

    #: WLAN-Venue-Language (string) [:rfc:`7268`]
    WLAN_Venue_Language = 183

    #: WLAN-Venue-Name (text) [:rfc:`7268`]
    WLAN_Venue_Name = 184

    #: WLAN-Reason-Code (integer) [:rfc:`7268`]
    WLAN_Reason_Code = 185

    #: WLAN-Pairwise-Cipher (integer) [:rfc:`7268`]
    WLAN_Pairwise_Cipher = 186

    #: WLAN-Group-Cipher (integer) [:rfc:`7268`]
    WLAN_Group_Cipher = 187

    #: WLAN-AKM-Suite (integer) [:rfc:`7268`]
    WLAN_AKM_Suite = 188

    #: WLAN-Group-Mgmt-Cipher (integer) [:rfc:`7268`]
    WLAN_Group_Mgmt_Cipher = 189

    #: WLAN-RF-Band (integer) [:rfc:`7268`]
    WLAN_RF_Band = 190

    #: Unassigned
    Unassigned_191 = 191

    #: Extended-Attribute-1 (extended) [:rfc:`6929`]
    Extended_Attribute_1 = 241

    #: Extended-Attribute-2 (extended) [:rfc:`6929`]
    Extended_Attribute_2 = 242

    #: Extended-Attribute-3 (extended) [:rfc:`6929`]
    Extended_Attribute_3 = 243

    #: Extended-Attribute-4 (extended) [:rfc:`6929`]
    Extended_Attribute_4 = 244

    #: Extended-Attribute-5 (long-extended) [:rfc:`6929`]
    Extended_Attribute_5 = 245

    #: Extended-Attribute-6 (long-extended) [:rfc:`6929`]
    Extended_Attribute_6 = 246

    @classmethod
    def _validate_value(cls, value: Any) -> None:
        """Reject ``value`` unless it passes the range check :meth:`_missing_` makes.

        Overrides :meth:`~pcapkit.corekit.enum.EnumLookup._validate_value`
        with that check and the message it raises, so
        :meth:`~pcapkit.corekit.enum.EnumRegistry.register` and
        :meth:`~pcapkit.corekit.enum.EnumLookup.get` refuse a value failing it
        in the same words (:issue:`1816`). Where :meth:`_missing_` leaves an
        in-range value unresolved, ``register`` may still mint one ``get``
        cannot find.

        Args:
            value: Value about to be looked up or minted.

        Raises:
            EnumValueError: If ``value`` fails that check. A
                :exc:`ValueError`, so an ``except ValueError`` caller is
                unaffected.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Attribute:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 255):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 192 <= value <= 223:
            #: Experimental Use [:rfc:`3575`]
            return cls._unregistered_member(value, 'Experimental_Use')
        if 224 <= value <= 240:
            #: Implementation Specific [:rfc:`3575`]
            return cls._unregistered_member(value, 'Implementation_Specific')
        if 247 <= value <= 255:
            #: Reserved [:rfc:`3575`]
            return cls._unregistered_member(value, 'Reserved')
        return cls._unregistered_member(value, 'Unassigned')
