# -*- coding: utf-8 -*-
"""data models for SNMPv2c

The PDUs it carries are the family's, in :mod:`pcapkit.protocols.application.snmp.data`.

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.protocols.application.snmp.data import PDU, BulkPDU

__all__ = ['SNMPv2c']


@info_final
class SNMPv2c(Protocol):
    """Data model for an SNMPv2c ``Message`` (:rfc:`1901#section-3`)."""

    #: version, ``1``.
    version: int
    #: community.
    community: bytes
    #: The PDU its ``data`` carries (:rfc:`3416#section-3`).
    pdu: PDU | BulkPDU

    if TYPE_CHECKING:
        #: The message as captured, present only where its BER encoding is not the
        #: one :meth:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c.make`
        #: writes from the fields above.
        raw: bytes

        def __init__(self, version: int, community: bytes, pdu: PDU | BulkPDU) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
