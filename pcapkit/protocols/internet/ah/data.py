# -*- coding: utf-8 -*-
"""data model for AH protocol"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from typing import Optional

    from pcapkit.const.reg.transtype import TransType
    from pcapkit.protocols.internet.ah.protocol import AHStatus

__all__ = ['AH']


@info_final
class AH(Protocol):
    """Data model for AH protocol.

    .. versionchanged:: 1.5.0

       New required field ``reserved`` (:issue:`1327`).

    .. versionchanged:: 1.11.0

       New optional fields ``status``, ``error`` and ``esn`` (:issue:`2965`).

    """

    #: Next header.
    next: TransType
    #: Header length, in octets, decoded from the Payload Len field.
    length: int
    #: Reserved.
    reserved: int
    #: Security parameters index.
    spi: int
    #: Sequence number field.
    seq: int
    #: Integrity check value, with the padding :rfc:`4302#section-2.6` aligns
    #: the header with.
    icv: bytes

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`icv`, present only under an
        #: :class:`~pcapkit.protocols.internet.ah.protocol.AHContext`.
        status: AHStatus
        #: Why :attr:`status` is not
        #: :attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.VERIFIED`,
        #: or :data:`None` when it is; present with :attr:`status`.
        error: Optional[str]
        #: Full Extended Sequence Number the ICV was verified under, or
        #: :data:`None` when the Security Association uses none or no sequence
        #: number was extended, as under
        #: :attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.NO_SA` or
        #: :attr:`~pcapkit.protocols.internet.ah.protocol.AHStatus.NO_IP_HEADER`;
        #: present with :attr:`status`.
        esn: Optional[int]

        def __init__(self, next: TransType, length: int, reserved: int, spi: int, seq: int, icv: bytes) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin,line-too-long
