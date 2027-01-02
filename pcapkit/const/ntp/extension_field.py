# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""NTP Extension Field Types
===============================

.. module:: pcapkit.const.ntp.extension_field

This module contains the constant enumeration for **NTP Extension Field Types**,
which is automatically generated from :class:`pcapkit.vendor.ntp.extension_field.ExtensionField`.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['ExtensionField']


class ExtensionField(EnumRegistry, IntEnum):
    """[ExtensionField] NTP Extension Field Types"""

    #: Crypto-NAK; authentication failure [:rfc:`5905`]
    Crypto_NAK_authentication_failure = 0x0000

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0002 = 0x0002

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0102 = 0x0102

    #: Unique Identifier [:rfc:`8915#section-5.3`]
    Unique_Identifier = 0x0104

    #: Network Correction [:rfc:`10030`]
    Network_Correction = 0x010a

    #: No-Operation Request [:rfc:`5906`]
    No_Operation_Request = 0x0200

    #: Association Message Request [:rfc:`5906`]
    Association_Message_Request = 0x0201

    #: Certificate Message Request [:rfc:`5906`]
    Certificate_Message_Request = 0x0202

    #: Cookie Message Request [:rfc:`5906`]
    Cookie_Message_Request = 0x0203

    #: Autokey Message Request [:rfc:`5906`]
    Autokey_Message_Request = 0x0204

    #: NTS Cookie [:rfc:`8915#section-5.4`]
    NTS_Cookie = 0x0204

    #: Leapseconds Message Request [:rfc:`5906`]
    Leapseconds_Message_Request = 0x0205

    #: Sign Message Request [:rfc:`5906`]
    Sign_Message_Request = 0x0206

    #: IFF Identity Message Request [:rfc:`5906`]
    IFF_Identity_Message_Request = 0x0207

    #: GQ Identity Message Request [:rfc:`5906`]
    GQ_Identity_Message_Request = 0x0208

    #: MV Identity Message Request [:rfc:`5906`]
    MV_Identity_Message_Request = 0x0209

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0302 = 0x0302

    #: NTS Cookie Placeholder [:rfc:`8915#section-5.5`]
    NTS_Cookie_Placeholder = 0x0304

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0402 = 0x0402

    #: NTS Authenticator and Encrypted Extension Fields [:rfc:`8915#section-5.6`]
    NTS_Authenticator_and_Encrypted_Extension_Fields = 0x0404

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0502 = 0x0502

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0602 = 0x0602

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0702 = 0x0702

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0802 = 0x0802

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x0902 = 0x0902

    #: UDP Checksum Complement [:rfc:`7821`]
    UDP_Checksum_Complement = 0x2005

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8002 = 0x8002

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8102 = 0x8102

    #: No-Operation Response [:rfc:`5906`]
    No_Operation_Response = 0x8200

    #: Association Message Response [:rfc:`5906`]
    Association_Message_Response = 0x8201

    #: Certificate Message Response [:rfc:`5906`]
    Certificate_Message_Response = 0x8202

    #: Cookie Message Response [:rfc:`5906`]
    Cookie_Message_Response = 0x8203

    #: Autokey Message Response [:rfc:`5906`]
    Autokey_Message_Response = 0x8204

    #: Leapseconds Message Response [:rfc:`5906`]
    Leapseconds_Message_Response = 0x8205

    #: Sign Message Response [:rfc:`5906`]
    Sign_Message_Response = 0x8206

    #: IFF Identity Message Response [:rfc:`5906`]
    IFF_Identity_Message_Response = 0x8207

    #: GQ Identity Message Response [:rfc:`5906`]
    GQ_Identity_Message_Response = 0x8208

    #: MV Identity Message Response [:rfc:`5906`]
    MV_Identity_Message_Response = 0x8209

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8302 = 0x8302

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8402 = 0x8402

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8502 = 0x8502

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8602 = 0x8602

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8702 = 0x8702

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8802 = 0x8802

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0x8902 = 0x8902

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc002 = 0xc002

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc102 = 0xc102

    #: No-Operation Error Response [:rfc:`5906`]
    No_Operation_Error_Response = 0xc200

    #: Association Message Error Response [:rfc:`5906`]
    Association_Message_Error_Response = 0xc201

    #: Certificate Message Error Response [:rfc:`5906`]
    Certificate_Message_Error_Response = 0xc202

    #: Cookie Message Error Response [:rfc:`5906`]
    Cookie_Message_Error_Response = 0xc203

    #: Autokey Message Error Response [:rfc:`5906`]
    Autokey_Message_Error_Response = 0xc204

    #: Leapseconds Message Error Response [:rfc:`5906`]
    Leapseconds_Message_Error_Response = 0xc205

    #: Sign Message Error Response [:rfc:`5906`]
    Sign_Message_Error_Response = 0xc206

    #: IFF Identity Message Error Response [:rfc:`5906`]
    IFF_Identity_Message_Error_Response = 0xc207

    #: GQ Identity Message Error Response [:rfc:`5906`]
    GQ_Identity_Message_Error_Response = 0xc208

    #: MV Identity Message Error Response [:rfc:`5906`]
    MV_Identity_Message_Error_Response = 0xc209

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc302 = 0xc302

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc402 = 0xc402

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc502 = 0xc502

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc602 = 0xc602

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc702 = 0xc702

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc802 = 0xc802

    #: Reserved for historic reasons [:rfc:`9748`]
    Reserved_for_historic_reasons_0xc902 = 0xc902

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
        if not (isinstance(value, int) and 0 <= value <= 0xFFFF):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: int) -> ExtensionField:
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 0xFFFF):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 0xf000 <= value <= 0xffff:
            #: Reserved for Private or Experimental Use [:rfc:`9748`]
            return cls._unregistered_member(value, 'Reserved_for_Private_or_Experimental_Use')
        return cls._unregistered_member(value, 'Unassigned')
