# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""EAP Method Types
======================

.. module:: pcapkit.const.eap.method_type

This module contains the constant enumeration for **EAP Method Types**,
which is automatically generated from :class:`pcapkit.vendor.eap.method_type.MethodType`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['MethodType']


class MethodType(EnumRegistry, IntEnum):
    """[MethodType] EAP Method Types"""

    #: Reserved
    Reserved_0 = 0

    #: Identity [:rfc:`3748`]
    Identity = 1

    #: Notification [:rfc:`3748`]
    Notification = 2

    #: Legacy Nak [:rfc:`3748`]
    Legacy_Nak = 3

    #: MD5-Challenge [:rfc:`3748`]
    MD5_Challenge = 4

    #: One-Time Password (OTP) [:rfc:`3748`]
    One_Time_Password = 5

    #: Generic Token Card (GTC) [:rfc:`3748`]
    Generic_Token_Card = 6

    #: Allocated [:rfc:`3748`]
    Allocated_7 = 7

    #: Allocated [:rfc:`3748`]
    Allocated_8 = 8

    #: RSA Public Key Authentication [William Whelan]
    RSA_Public_Key_Authentication = 9

    #: DSS Unilateral [William Nace]
    DSS_Unilateral = 10

    #: KEA [William Nace]
    KEA = 11

    #: KEA-VALIDATE [William Nace]
    KEA_VALIDATE = 12

    #: EAP-TLS [:rfc:`5216`]
    EAP_TLS = 13

    #: Defender Token (AXENT) [Michael Rosselli]
    Defender_Token = 14

    #: RSA Security SecurID EAP [Magnus Nystrom]
    RSA_Security_SecurID_EAP = 15

    #: Arcot Systems EAP [Rob Jerdonek]
    Arcot_Systems_EAP = 16

    #: EAP-Cisco Wireless [Stuart Norman]
    EAP_Cisco_Wireless = 17

    #: GSM Subscriber Identity Modules (EAP-SIM) [:rfc:`4186`]
    GSM_Subscriber_Identity_Modules = 18

    #: SRP-SHA1 [James Carlson]
    SRP_SHA1 = 19

    #: Unassigned
    Unassigned_20 = 20

    #: EAP-TTLS [:rfc:`5281`]
    EAP_TTLS = 21

    #: Remote Access Service [Steven Fields]
    Remote_Access_Service = 22

    #: EAP-AKA Authentication [:rfc:`4187`]
    EAP_AKA_Authentication = 23

    #: EAP-3Com Wireless [Albert Young]
    EAP_3Com_Wireless = 24

    #: PEAP [Ashwin Palekar]
    PEAP = 25

    #: MS-EAP-Authentication [Ashwin Palekar]
    MS_EAP_Authentication = 26

    #: Mutual Authentication w/Key Exchange (MAKE) [Romain Berrendonner]
    Mutual_Authentication_w_Key_Exchange = 27

    #: CRYPTOCard [Stephen M Webb]
    CRYPTOCard = 28

    #: EAP-MSCHAP-V2 [Darran Potter]
    EAP_MSCHAP_V2 = 29

    #: DynamID [Pascal Merlin]
    DynamID = 30

    #: Rob EAP [Sana Ullah]
    Rob_EAP = 31

    #: Protected One-Time Password [:rfc:`4793`][Magnus Nystrom]
    Protected_One_Time_Password = 32

    #: MS-Authentication-TLV [Ashwin Palekar]
    MS_Authentication_TLV = 33

    #: SentriNET [Joe Kelleher]
    SentriNET = 34

    #: EAP-Actiontec Wireless [Victor Chang]
    EAP_Actiontec_Wireless = 35

    #: Cogent Systems Biometrics Authentication EAP [John Xiong]
    Cogent_Systems_Biometrics_Authentication_EAP = 36

    #: AirFortress EAP [Richard Hibbard]
    AirFortress_EAP = 37

    #: EAP-HTTP Digest [Oliver K Tavakoli]
    EAP_HTTP_Digest = 38

    #: SecureSuite EAP [Matt Clements]
    SecureSuite_EAP = 39

    #: DeviceConnect EAP [David Pitard]
    DeviceConnect_EAP = 40

    #: EAP-SPEKE [Don Zick]
    EAP_SPEKE = 41

    #: EAP-MOBAC [Tom Rixom]
    EAP_MOBAC = 42

    #: EAP-FAST [:rfc:`4851`]
    EAP_FAST = 43

    #: ZoneLabs EAP (ZLXEAP) [Darrin Bogue]
    ZoneLabs_EAP = 44

    #: EAP-Link [Don Zick]
    EAP_Link = 45

    #: EAP-PAX [T Charles Clancy]
    EAP_PAX = 46

    #: EAP-PSK [:rfc:`4764`]
    EAP_PSK = 47

    #: EAP-SAKE [:rfc:`4763`]
    EAP_SAKE = 48

    #: EAP-IKEv2 [:rfc:`5106`]
    EAP_IKEv2 = 49

    #: EAP-AKA' [:rfc:`9048`]
    EAP_AKA_prime = 50

    #: EAP-GPSK [:rfc:`5433`]
    EAP_GPSK = 51

    #: EAP-pwd [:rfc:`5931`]
    EAP_pwd = 52

    #: EAP-EKE Version 1 [:rfc:`6124`]
    EAP_EKE_Version_1 = 53

    #: EAP Method Type for PT-EAP [:rfc:`7171`]
    EAP_Method_Type_for_PT_EAP = 54

    #: TEAP [:rfc:`9930`]
    TEAP = 55

    #: EAP-NOOB [:rfc:`9140`]
    EAP_NOOB = 56

    #: EAP-EDHOC [RFC-ietf-emu-eap-edhoc-12]
    EAP_EDHOC = 57

    #: Reserved for the Expanded Type [:rfc:`3748`]
    Reserved_for_the_Expanded_Type = 254

    #: Experimental [:rfc:`3748`]
    Experimental = 255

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
        if not (isinstance(value, int) and 0 <= value <= 4294967295):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> MethodType:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 4294967295):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 58 <= value <= 191:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 192 <= value <= 253:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 256 <= value <= 4294967295:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        return super()._missing_(value)
