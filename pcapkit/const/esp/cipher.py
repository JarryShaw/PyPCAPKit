# -*- coding: utf-8 -*-
# pylint: disable=line-too-long,consider-using-f-string
"""Transform Type 1 - Encryption Algorithm Transform IDs
===========================================================

.. module:: pcapkit.const.esp.cipher

This module contains the constant enumeration for **Transform Type 1 - Encryption Algorithm Transform IDs**,
which is automatically generated from :class:`pcapkit.vendor.esp.cipher.Cipher`.

"""

from typing import TYPE_CHECKING

from aenum import IntEnum

from pcapkit.corekit.enum import EnumRegistry
from pcapkit.utilities.exceptions import EnumValueError

if TYPE_CHECKING:
    from typing import Any

__all__ = ['Cipher']


class Cipher(EnumRegistry, IntEnum):
    """[Cipher] Transform Type 1 - Encryption Algorithm Transform IDs"""

    #: Reserved [:rfc:`7296`]
    Reserved_0 = 0

    #: ENCR_DES_IV64 (DEPRECATED [:rfc:`9395`])
    ENCR_DES_IV64 = 1

    #: Alias of :attr:`Cipher.ENCR_DES_IV64`.
    DES_IV64 = 1

    #: ENCR_DES [:rfc:`2405`] (DEPRECATED [:rfc:`8247`])
    ENCR_DES = 2

    #: Alias of :attr:`Cipher.ENCR_DES`.
    DES = 2

    #: ENCR_3DES [:rfc:`2451`]
    ENCR_3DES = 3

    #: ENCR_RC5 [:rfc:`2451`] (DEPRECATED [:rfc:`9395`])
    ENCR_RC5 = 4

    #: Alias of :attr:`Cipher.ENCR_RC5`.
    RC5 = 4

    #: ENCR_IDEA [:rfc:`2451`] (DEPRECATED [:rfc:`9395`])
    ENCR_IDEA = 5

    #: Alias of :attr:`Cipher.ENCR_IDEA`.
    IDEA = 5

    #: ENCR_CAST [:rfc:`2451`] (DEPRECATED [:rfc:`9395`])
    ENCR_CAST = 6

    #: Alias of :attr:`Cipher.ENCR_CAST`.
    CAST = 6

    #: ENCR_BLOWFISH [:rfc:`2451`] (DEPRECATED [:rfc:`9395`])
    ENCR_BLOWFISH = 7

    #: Alias of :attr:`Cipher.ENCR_BLOWFISH`.
    BLOWFISH = 7

    #: ENCR_3IDEA (DEPRECATED [:rfc:`9395`])
    ENCR_3IDEA = 8

    #: ENCR_DES_IV32 (DEPRECATED [:rfc:`9395`])
    ENCR_DES_IV32 = 9

    #: Alias of :attr:`Cipher.ENCR_DES_IV32`.
    DES_IV32 = 9

    #: Reserved [:rfc:`7296`]
    Reserved_10 = 10

    #: ENCR_NULL [:rfc:`2410`]
    ENCR_NULL = 11

    #: Alias of :attr:`Cipher.ENCR_NULL`.
    NULL = 11

    #: ENCR_AES_CBC [:rfc:`3602`]
    ENCR_AES_CBC = 12

    #: Alias of :attr:`Cipher.ENCR_AES_CBC`.
    AES_CBC = 12

    #: ENCR_AES_CTR [:rfc:`3686`]
    ENCR_AES_CTR = 13

    #: Alias of :attr:`Cipher.ENCR_AES_CTR`.
    AES_CTR = 13

    #: ENCR_AES_CCM_8 [:rfc:`4309`]
    ENCR_AES_CCM_8 = 14

    #: Alias of :attr:`Cipher.ENCR_AES_CCM_8`.
    AES_CCM_8 = 14

    #: ENCR_AES_CCM_12 [:rfc:`4309`]
    ENCR_AES_CCM_12 = 15

    #: Alias of :attr:`Cipher.ENCR_AES_CCM_12`.
    AES_CCM_12 = 15

    #: ENCR_AES_CCM_16 [:rfc:`4309`]
    ENCR_AES_CCM_16 = 16

    #: Alias of :attr:`Cipher.ENCR_AES_CCM_16`.
    AES_CCM_16 = 16

    #: Unassigned
    Unassigned_17 = 17

    #: ENCR_AES_GCM_8 [:rfc:`4106`][:rfc:`8247`]
    ENCR_AES_GCM_8 = 18

    #: Alias of :attr:`Cipher.ENCR_AES_GCM_8`.
    AES_GCM_8 = 18

    #: ENCR_AES_GCM_12 [:rfc:`4106`][:rfc:`8247`]
    ENCR_AES_GCM_12 = 19

    #: Alias of :attr:`Cipher.ENCR_AES_GCM_12`.
    AES_GCM_12 = 19

    #: ENCR_AES_GCM_16 [:rfc:`4106`][:rfc:`8247`]
    ENCR_AES_GCM_16 = 20

    #: Alias of :attr:`Cipher.ENCR_AES_GCM_16`.
    AES_GCM_16 = 20

    #: ENCR_NULL_AUTH_AES_GMAC [:rfc:`4543`]
    ENCR_NULL_AUTH_AES_GMAC = 21

    #: Alias of :attr:`Cipher.ENCR_NULL_AUTH_AES_GMAC`.
    NULL_AUTH_AES_GMAC = 21

    #: Reserved for IEEE P1619 XTS-AES [Matt Ball]
    Reserved_for_IEEE_P1619_XTS_AES = 22

    #: ENCR_CAMELLIA_CBC [:rfc:`5529`]
    ENCR_CAMELLIA_CBC = 23

    #: Alias of :attr:`Cipher.ENCR_CAMELLIA_CBC`.
    CAMELLIA_CBC = 23

    #: ENCR_CAMELLIA_CTR [:rfc:`5529`]
    ENCR_CAMELLIA_CTR = 24

    #: Alias of :attr:`Cipher.ENCR_CAMELLIA_CTR`.
    CAMELLIA_CTR = 24

    #: ENCR_CAMELLIA_CCM_8 [:rfc:`5529`][:rfc:`8247`]
    ENCR_CAMELLIA_CCM_8 = 25

    #: Alias of :attr:`Cipher.ENCR_CAMELLIA_CCM_8`.
    CAMELLIA_CCM_8 = 25

    #: ENCR_CAMELLIA_CCM_12 [:rfc:`5529`][:rfc:`8247`]
    ENCR_CAMELLIA_CCM_12 = 26

    #: Alias of :attr:`Cipher.ENCR_CAMELLIA_CCM_12`.
    CAMELLIA_CCM_12 = 26

    #: ENCR_CAMELLIA_CCM_16 [:rfc:`5529`][:rfc:`8247`]
    ENCR_CAMELLIA_CCM_16 = 27

    #: Alias of :attr:`Cipher.ENCR_CAMELLIA_CCM_16`.
    CAMELLIA_CCM_16 = 27

    #: ENCR_CHACHA20_POLY1305 [:rfc:`7634`]
    ENCR_CHACHA20_POLY1305 = 28

    #: Alias of :attr:`Cipher.ENCR_CHACHA20_POLY1305`.
    CHACHA20_POLY1305 = 28

    #: ENCR_AES_CCM_8_IIV [:rfc:`8750`]
    ENCR_AES_CCM_8_IIV = 29

    #: Alias of :attr:`Cipher.ENCR_AES_CCM_8_IIV`.
    AES_CCM_8_IIV = 29

    #: ENCR_AES_GCM_16_IIV [:rfc:`8750`]
    ENCR_AES_GCM_16_IIV = 30

    #: Alias of :attr:`Cipher.ENCR_AES_GCM_16_IIV`.
    AES_GCM_16_IIV = 30

    #: ENCR_CHACHA20_POLY1305_IIV [:rfc:`8750`]
    ENCR_CHACHA20_POLY1305_IIV = 31

    #: Alias of :attr:`Cipher.ENCR_CHACHA20_POLY1305_IIV`.
    CHACHA20_POLY1305_IIV = 31

    #: ENCR_KUZNYECHIK_MGM_KTREE [:rfc:`9227`]
    ENCR_KUZNYECHIK_MGM_KTREE = 32

    #: Alias of :attr:`Cipher.ENCR_KUZNYECHIK_MGM_KTREE`.
    KUZNYECHIK_MGM_KTREE = 32

    #: ENCR_MAGMA_MGM_KTREE [:rfc:`9227`]
    ENCR_MAGMA_MGM_KTREE = 33

    #: Alias of :attr:`Cipher.ENCR_MAGMA_MGM_KTREE`.
    MAGMA_MGM_KTREE = 33

    #: ENCR_KUZNYECHIK_MGM_MAC_KTREE [:rfc:`9227`]
    ENCR_KUZNYECHIK_MGM_MAC_KTREE = 34

    #: Alias of :attr:`Cipher.ENCR_KUZNYECHIK_MGM_MAC_KTREE`.
    KUZNYECHIK_MGM_MAC_KTREE = 34

    #: ENCR_MAGMA_MGM_MAC_KTREE [:rfc:`9227`]
    ENCR_MAGMA_MGM_MAC_KTREE = 35

    #: Alias of :attr:`Cipher.ENCR_MAGMA_MGM_MAC_KTREE`.
    MAGMA_MGM_MAC_KTREE = 35

    #: ENCR_ARIA_CBC [draft-hong-ipsecme-aria-esp-00]
    ENCR_ARIA_CBC = 36

    #: Alias of :attr:`Cipher.ENCR_ARIA_CBC`.
    ARIA_CBC = 36

    #: ENCR_ARIA_CTR [draft-hong-ipsecme-aria-esp-00]
    ENCR_ARIA_CTR = 37

    #: Alias of :attr:`Cipher.ENCR_ARIA_CTR`.
    ARIA_CTR = 37

    #: ENCR_ARIA_GCM_8 [draft-hong-ipsecme-aria-esp-00]
    ENCR_ARIA_GCM_8 = 38

    #: Alias of :attr:`Cipher.ENCR_ARIA_GCM_8`.
    ARIA_GCM_8 = 38

    #: ENCR_ARIA_GCM_12 [draft-hong-ipsecme-aria-esp-00]
    ENCR_ARIA_GCM_12 = 39

    #: Alias of :attr:`Cipher.ENCR_ARIA_GCM_12`.
    ARIA_GCM_12 = 39

    #: ENCR_ARIA_GCM_16 [draft-hong-ipsecme-aria-esp-00]
    ENCR_ARIA_GCM_16 = 40

    #: Alias of :attr:`Cipher.ENCR_ARIA_GCM_16`.
    ARIA_GCM_16 = 40

    @classmethod
    def _validate_value(cls, value: 'Any') -> 'None':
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
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise EnumValueError('%r is not a valid %s' % (value, cls.__name__))

    @classmethod
    def _missing_(cls, value: 'int') -> 'Cipher':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        """
        if not (isinstance(value, int) and 0 <= value <= 65535):
            raise ValueError('%r is not a valid %s' % (value, cls.__name__))
        if 41 <= value <= 1023:
            #: Unassigned
            return cls._unregistered_member(value, 'Unassigned')
        if 1024 <= value <= 65535:
            #: Reserved for Private Use [:rfc:`7296`]
            return cls._unregistered_member(value, 'Reserved_for_Private_Use')
        return super()._missing_(value)
