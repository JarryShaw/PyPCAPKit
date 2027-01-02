# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""DHCPv6 Option Codes
=========================

.. module:: pcapkit.const.dhcpv6.option

This module contains the constant enumeration for **DHCPv6 Option Codes**,
which is automatically generated from :class:`pcapkit.vendor.dhcpv6.option.Option`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Option']


class Option(EnumRegistry, IntEnum):
    """[Option] DHCPv6 Option Codes"""

    #: Reserved
    Reserved_0 = 0

    #: OPTION_CLIENTID [:rfc:`9915`]
    OPTION_CLIENTID = 1

    #: OPTION_SERVERID [:rfc:`9915`]
    OPTION_SERVERID = 2

    #: OPTION_IA_NA [:rfc:`9915`]
    OPTION_IA_NA = 3

    #: OPTION_IA_TA (Obsolete) [:rfc:`9915`]
    OPTION_IA_TA = 4

    #: OPTION_IAADDR [:rfc:`9915`]
    OPTION_IAADDR = 5

    #: OPTION_ORO [:rfc:`9915`]
    OPTION_ORO = 6

    #: OPTION_PREFERENCE [:rfc:`9915`]
    OPTION_PREFERENCE = 7

    #: OPTION_ELAPSED_TIME [:rfc:`9915`]
    OPTION_ELAPSED_TIME = 8

    #: OPTION_RELAY_MSG [:rfc:`9915`]
    OPTION_RELAY_MSG = 9

    #: Unassigned
    Unassigned_10 = 10

    #: OPTION_AUTH [:rfc:`9915`]
    OPTION_AUTH = 11

    #: OPTION_UNICAST (Obsolete) [:rfc:`9915`]
    OPTION_UNICAST = 12

    #: OPTION_STATUS_CODE [:rfc:`9915`]
    OPTION_STATUS_CODE = 13

    #: OPTION_RAPID_COMMIT [:rfc:`9915`]
    OPTION_RAPID_COMMIT = 14

    #: OPTION_USER_CLASS [:rfc:`9915`]
    OPTION_USER_CLASS = 15

    #: OPTION_VENDOR_CLASS [:rfc:`9915`]
    OPTION_VENDOR_CLASS = 16

    #: OPTION_VENDOR_OPTS [:rfc:`9915`]
    OPTION_VENDOR_OPTS = 17

    #: OPTION_INTERFACE_ID [:rfc:`9915`]
    OPTION_INTERFACE_ID = 18

    #: OPTION_RECONF_MSG [:rfc:`9915`]
    OPTION_RECONF_MSG = 19

    #: OPTION_RECONF_ACCEPT [:rfc:`9915`]
    OPTION_RECONF_ACCEPT = 20

    #: OPTION_SIP_SERVER_D [:rfc:`3319`]
    OPTION_SIP_SERVER_D = 21

    #: OPTION_SIP_SERVER_A [:rfc:`3319`]
    OPTION_SIP_SERVER_A = 22

    #: OPTION_DNS_SERVERS [:rfc:`3646`]
    OPTION_DNS_SERVERS = 23

    #: OPTION_DOMAIN_LIST [:rfc:`3646`]
    OPTION_DOMAIN_LIST = 24

    #: OPTION_IA_PD [:rfc:`3633`][:rfc:`9915`]
    OPTION_IA_PD = 25

    #: OPTION_IAPREFIX [:rfc:`3633`][:rfc:`9915`]
    OPTION_IAPREFIX = 26

    #: OPTION_NIS_SERVERS [:rfc:`3898`]
    OPTION_NIS_SERVERS = 27

    #: OPTION_NISP_SERVERS [:rfc:`3898`]
    OPTION_NISP_SERVERS = 28

    #: OPTION_NIS_DOMAIN_NAME [:rfc:`3898`]
    OPTION_NIS_DOMAIN_NAME = 29

    #: OPTION_NISP_DOMAIN_NAME [:rfc:`3898`]
    OPTION_NISP_DOMAIN_NAME = 30

    #: OPTION_SNTP_SERVERS [:rfc:`4075`]
    OPTION_SNTP_SERVERS = 31

    #: OPTION_INFORMATION_REFRESH_TIME [:rfc:`4242`][:rfc:`9915`]
    OPTION_INFORMATION_REFRESH_TIME = 32

    #: OPTION_BCMCS_SERVER_D [:rfc:`4280`]
    OPTION_BCMCS_SERVER_D = 33

    #: OPTION_BCMCS_SERVER_A [:rfc:`4280`]
    OPTION_BCMCS_SERVER_A = 34

    #: Unassigned
    Unassigned_35 = 35

    #: OPTION_GEOCONF_CIVIC [:rfc:`4776`]
    OPTION_GEOCONF_CIVIC = 36

    #: OPTION_REMOTE_ID [:rfc:`4649`]
    OPTION_REMOTE_ID = 37

    #: OPTION_SUBSCRIBER_ID [:rfc:`4580`]
    OPTION_SUBSCRIBER_ID = 38

    #: OPTION_CLIENT_FQDN [:rfc:`4704`]
    OPTION_CLIENT_FQDN = 39

    #: OPTION_PANA_AGENT [:rfc:`5192`]
    OPTION_PANA_AGENT = 40

    #: OPTION_NEW_POSIX_TIMEZONE [:rfc:`4833`]
    OPTION_NEW_POSIX_TIMEZONE = 41

    #: OPTION_NEW_TZDB_TIMEZONE [:rfc:`4833`]
    OPTION_NEW_TZDB_TIMEZONE = 42

    #: OPTION_ERO [:rfc:`4994`]
    OPTION_ERO = 43

    #: OPTION_LQ_QUERY [:rfc:`5007`]
    OPTION_LQ_QUERY = 44

    #: OPTION_CLIENT_DATA [:rfc:`5007`]
    OPTION_CLIENT_DATA = 45

    #: OPTION_CLT_TIME [:rfc:`5007`]
    OPTION_CLT_TIME = 46

    #: OPTION_LQ_RELAY_DATA [:rfc:`5007`]
    OPTION_LQ_RELAY_DATA = 47

    #: OPTION_LQ_CLIENT_LINK [:rfc:`5007`]
    OPTION_LQ_CLIENT_LINK = 48

    #: OPTION_MIP6_HNIDF [:rfc:`6610`]
    OPTION_MIP6_HNIDF = 49

    #: OPTION_MIP6_VDINF [:rfc:`6610`]
    OPTION_MIP6_VDINF = 50

    #: OPTION_V6_LOST [:rfc:`5223`]
    OPTION_V6_LOST = 51

    #: OPTION_CAPWAP_AC_V6 [:rfc:`5417`]
    OPTION_CAPWAP_AC_V6 = 52

    #: OPTION_RELAY_ID [:rfc:`5460`]
    OPTION_RELAY_ID = 53

    #: OPTION-IPv6_Address-MoS [:rfc:`5678`]
    OPTION_IPv6_Address_MoS = 54

    #: OPTION-IPv6_FQDN-MoS [:rfc:`5678`]
    OPTION_IPv6_FQDN_MoS = 55

    #: OPTION_NTP_SERVER [:rfc:`5908`]
    OPTION_NTP_SERVER = 56

    #: OPTION_V6_ACCESS_DOMAIN [:rfc:`5986`]
    OPTION_V6_ACCESS_DOMAIN = 57

    #: OPTION_SIP_UA_CS_LIST [:rfc:`6011`]
    OPTION_SIP_UA_CS_LIST = 58

    #: OPT_BOOTFILE_URL [:rfc:`5970`]
    OPT_BOOTFILE_URL = 59

    #: OPT_BOOTFILE_PARAM [:rfc:`5970`]
    OPT_BOOTFILE_PARAM = 60

    #: OPTION_CLIENT_ARCH_TYPE [:rfc:`5970`]
    OPTION_CLIENT_ARCH_TYPE = 61

    #: OPTION_NII [:rfc:`5970`]
    OPTION_NII = 62

    #: OPTION_GEOLOCATION [:rfc:`6225`]
    OPTION_GEOLOCATION = 63

    #: OPTION_AFTR_NAME [:rfc:`6334`]
    OPTION_AFTR_NAME = 64

    #: OPTION_ERP_LOCAL_DOMAIN_NAME [:rfc:`6440`]
    OPTION_ERP_LOCAL_DOMAIN_NAME = 65

    #: OPTION_RSOO [:rfc:`6422`]
    OPTION_RSOO = 66

    #: OPTION_PD_EXCLUDE [:rfc:`6603`]
    OPTION_PD_EXCLUDE = 67

    #: OPTION_VSS [:rfc:`6607`]
    OPTION_VSS = 68

    #: OPTION_MIP6_IDINF [:rfc:`6610`]
    OPTION_MIP6_IDINF = 69

    #: OPTION_MIP6_UDINF [:rfc:`6610`]
    OPTION_MIP6_UDINF = 70

    #: OPTION_MIP6_HNP [:rfc:`6610`]
    OPTION_MIP6_HNP = 71

    #: OPTION_MIP6_HAA [:rfc:`6610`]
    OPTION_MIP6_HAA = 72

    #: OPTION_MIP6_HAF [:rfc:`6610`]
    OPTION_MIP6_HAF = 73

    #: OPTION_RDNSS_SELECTION [:rfc:`6731`]
    OPTION_RDNSS_SELECTION = 74

    #: OPTION_KRB_PRINCIPAL_NAME [:rfc:`6784`]
    OPTION_KRB_PRINCIPAL_NAME = 75

    #: OPTION_KRB_REALM_NAME [:rfc:`6784`]
    OPTION_KRB_REALM_NAME = 76

    #: OPTION_KRB_DEFAULT_REALM_NAME [:rfc:`6784`]
    OPTION_KRB_DEFAULT_REALM_NAME = 77

    #: OPTION_KRB_KDC [:rfc:`6784`]
    OPTION_KRB_KDC = 78

    #: OPTION_CLIENT_LINKLAYER_ADDR [:rfc:`6939`]
    OPTION_CLIENT_LINKLAYER_ADDR = 79

    #: OPTION_LINK_ADDRESS [:rfc:`6977`]
    OPTION_LINK_ADDRESS = 80

    #: OPTION_RADIUS [:rfc:`7037`]
    OPTION_RADIUS = 81

    #: OPTION_SOL_MAX_RT [:rfc:`7083`][:rfc:`9915`]
    OPTION_SOL_MAX_RT = 82

    #: OPTION_INF_MAX_RT [:rfc:`7083`][:rfc:`9915`]
    OPTION_INF_MAX_RT = 83

    #: OPTION_ADDRSEL [:rfc:`7078`]
    OPTION_ADDRSEL = 84

    #: OPTION_ADDRSEL_TABLE [:rfc:`7078`]
    OPTION_ADDRSEL_TABLE = 85

    #: OPTION_V6_PCP_SERVER [:rfc:`7291`]
    OPTION_V6_PCP_SERVER = 86

    #: OPTION_DHCPV4_MSG [:rfc:`7341`]
    OPTION_DHCPV4_MSG = 87

    #: OPTION_DHCP4_O_DHCP6_SERVER [:rfc:`7341`]
    OPTION_DHCP4_O_DHCP6_SERVER = 88

    #: OPTION_S46_RULE [:rfc:`7598`]
    OPTION_S46_RULE = 89

    #: OPTION_S46_BR [:rfc:`7598`][:rfc:`8539`]
    OPTION_S46_BR = 90

    #: OPTION_S46_DMR [:rfc:`7598`]
    OPTION_S46_DMR = 91

    #: OPTION_S46_V4V6BIND [:rfc:`7598`]
    OPTION_S46_V4V6BIND = 92

    #: OPTION_S46_PORTPARAMS [:rfc:`7598`]
    OPTION_S46_PORTPARAMS = 93

    #: OPTION_S46_CONT_MAPE [:rfc:`7598`]
    OPTION_S46_CONT_MAPE = 94

    #: OPTION_S46_CONT_MAPT [:rfc:`7598`]
    OPTION_S46_CONT_MAPT = 95

    #: OPTION_S46_CONT_LW [:rfc:`7598`]
    OPTION_S46_CONT_LW = 96

    #: OPTION_4RD [:rfc:`7600`]
    OPTION_4RD = 97

    #: OPTION_4RD_MAP_RULE [:rfc:`7600`]
    OPTION_4RD_MAP_RULE = 98

    #: OPTION_4RD_NON_MAP_RULE [:rfc:`7600`]
    OPTION_4RD_NON_MAP_RULE = 99

    #: OPTION_LQ_BASE_TIME [:rfc:`7653`]
    OPTION_LQ_BASE_TIME = 100

    #: OPTION_LQ_START_TIME [:rfc:`7653`]
    OPTION_LQ_START_TIME = 101

    #: OPTION_LQ_END_TIME [:rfc:`7653`]
    OPTION_LQ_END_TIME = 102

    #: DHCP Captive-Portal [:rfc:`8910`]
    DHCP_Captive_Portal = 103

    #: OPTION_MPL_PARAMETERS [:rfc:`7774`]
    OPTION_MPL_PARAMETERS = 104

    #: OPTION_ANI_ATT [:rfc:`7839`]
    OPTION_ANI_ATT = 105

    #: OPTION_ANI_NETWORK_NAME [:rfc:`7839`]
    OPTION_ANI_NETWORK_NAME = 106

    #: OPTION_ANI_AP_NAME [:rfc:`7839`]
    OPTION_ANI_AP_NAME = 107

    #: OPTION_ANI_AP_BSSID [:rfc:`7839`]
    OPTION_ANI_AP_BSSID = 108

    #: OPTION_ANI_OPERATOR_ID [:rfc:`7839`]
    OPTION_ANI_OPERATOR_ID = 109

    #: OPTION_ANI_OPERATOR_REALM [:rfc:`7839`]
    OPTION_ANI_OPERATOR_REALM = 110

    #: OPTION_S46_PRIORITY [:rfc:`8026`]
    OPTION_S46_PRIORITY = 111

    #: OPTION_MUD_URL_V6 [:rfc:`8520`]
    OPTION_MUD_URL_V6 = 112

    #: OPTION_V6_PREFIX64 [:rfc:`8115`]
    OPTION_V6_PREFIX64 = 113

    #: OPTION_F_BINDING_STATUS [:rfc:`8156`]
    OPTION_F_BINDING_STATUS = 114

    #: OPTION_F_CONNECT_FLAGS [:rfc:`8156`]
    OPTION_F_CONNECT_FLAGS = 115

    #: OPTION_F_DNS_REMOVAL_INFO [:rfc:`8156`]
    OPTION_F_DNS_REMOVAL_INFO = 116

    #: OPTION_F_DNS_HOST_NAME [:rfc:`8156`]
    OPTION_F_DNS_HOST_NAME = 117

    #: OPTION_F_DNS_ZONE_NAME [:rfc:`8156`]
    OPTION_F_DNS_ZONE_NAME = 118

    #: OPTION_F_DNS_FLAGS [:rfc:`8156`]
    OPTION_F_DNS_FLAGS = 119

    #: OPTION_F_EXPIRATION_TIME [:rfc:`8156`]
    OPTION_F_EXPIRATION_TIME = 120

    #: OPTION_F_MAX_UNACKED_BNDUPD [:rfc:`8156`]
    OPTION_F_MAX_UNACKED_BNDUPD = 121

    #: OPTION_F_MCLT [:rfc:`8156`]
    OPTION_F_MCLT = 122

    #: OPTION_F_PARTNER_LIFETIME [:rfc:`8156`]
    OPTION_F_PARTNER_LIFETIME = 123

    #: OPTION_F_PARTNER_LIFETIME_SENT [:rfc:`8156`]
    OPTION_F_PARTNER_LIFETIME_SENT = 124

    #: OPTION_F_PARTNER_DOWN_TIME [:rfc:`8156`]
    OPTION_F_PARTNER_DOWN_TIME = 125

    #: OPTION_F_PARTNER_RAW_CLT_TIME [:rfc:`8156`]
    OPTION_F_PARTNER_RAW_CLT_TIME = 126

    #: OPTION_F_PROTOCOL_VERSION [:rfc:`8156`]
    OPTION_F_PROTOCOL_VERSION = 127

    #: OPTION_F_KEEPALIVE_TIME [:rfc:`8156`]
    OPTION_F_KEEPALIVE_TIME = 128

    #: OPTION_F_RECONFIGURE_DATA [:rfc:`8156`]
    OPTION_F_RECONFIGURE_DATA = 129

    #: OPTION_F_RELATIONSHIP_NAME [:rfc:`8156`]
    OPTION_F_RELATIONSHIP_NAME = 130

    #: OPTION_F_SERVER_FLAGS [:rfc:`8156`]
    OPTION_F_SERVER_FLAGS = 131

    #: OPTION_F_SERVER_STATE [:rfc:`8156`]
    OPTION_F_SERVER_STATE = 132

    #: OPTION_F_START_TIME_OF_STATE [:rfc:`8156`]
    OPTION_F_START_TIME_OF_STATE = 133

    #: OPTION_F_STATE_EXPIRATION_TIME [:rfc:`8156`]
    OPTION_F_STATE_EXPIRATION_TIME = 134

    #: OPTION_RELAY_PORT [:rfc:`8357`]
    OPTION_RELAY_PORT = 135

    #: OPTION_V6_SZTP_REDIRECT [:rfc:`8572`]
    OPTION_V6_SZTP_REDIRECT = 136

    #: OPTION_S46_BIND_IPV6_PREFIX [:rfc:`8539`]
    OPTION_S46_BIND_IPV6_PREFIX = 137

    #: OPTION_IA_LL [:rfc:`8947`]
    OPTION_IA_LL = 138

    #: OPTION_LLADDR [:rfc:`8947`]
    OPTION_LLADDR = 139

    #: OPTION_SLAP_QUAD [:rfc:`8948`]
    OPTION_SLAP_QUAD = 140

    #: OPTION_V6_DOTS_RI [:rfc:`8973`]
    OPTION_V6_DOTS_RI = 141

    #: OPTION_V6_DOTS_ADDRESS [:rfc:`8973`]
    OPTION_V6_DOTS_ADDRESS = 142

    #: OPTION-IPv6_Address-ANDSF [:rfc:`6153`]
    OPTION_IPv6_Address_ANDSF = 143

    #: OPTION_V6_DNR [:rfc:`9463`]
    OPTION_V6_DNR = 144

    #: OPTION_REGISTERED_DOMAIN [:rfc:`9527#section-4.1`]
    OPTION_REGISTERED_DOMAIN = 145

    #: OPTION_FORWARD_DIST_MANAGER [:rfc:`9527#section-4.2`]
    OPTION_FORWARD_DIST_MANAGER = 146

    #: OPTION_REVERSE_DIST_MANAGER [:rfc:`9527#section-4.3`]
    OPTION_REVERSE_DIST_MANAGER = 147

    #: OPTION_ADDR_REG_ENABLE [:rfc:`9686`]
    OPTION_ADDR_REG_ENABLE = 148

    #: OPTION_IA_SRV6_LOCATOR [:rfc:`10038`]
    OPTION_IA_SRV6_LOCATOR = 149

    #: OPTION_IALOCATOR [:rfc:`10038`]
    OPTION_IALOCATOR = 150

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
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> Option:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0x0000 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 151 <= value <= 65535:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
