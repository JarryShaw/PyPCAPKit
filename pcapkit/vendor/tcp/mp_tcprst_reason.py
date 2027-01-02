# -*- coding: utf-8 -*-
"""MPTCP MP_TCPRST Reason Codes
==================================

.. module:: pcapkit.vendor.tcp.mp_tcprst_reason

This module contains the vendor crawler for **MPTCP MP_TCPRST Reason Codes**,
which is automatically generating :class:`pcapkit.const.tcp.mp_tcprst_reason.MPTCPRSTReason`.

The registry is IANA's ``Code, Meaning, Reference`` table of the reason an
``MP_TCPRST`` option gives (:rfc:`8684#section-3.6`), read as
:class:`~pcapkit.vendor.tcp.encryption_protocol.EncryptionProtocol` reads its
own.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from pcapkit.vendor.tcp.encryption_protocol import EncryptionProtocol

__all__ = ['MPTCPRSTReason']


class MPTCPRSTReason(EncryptionProtocol):
    """MPTCP MP_TCPRST Reason Codes [:rfc:`8684`]"""

    #: Value limit checker.
    FLAG = 'isinstance(value, int) and 0x00 <= value <= 0xFF'
    #: Link to registry.
    LINK = 'https://www.iana.org/assignments/tcp-parameters/mptcp-mp-tcprst-reason-codes.csv'


if __name__ == '__main__':
    MPTCPRSTReason()
