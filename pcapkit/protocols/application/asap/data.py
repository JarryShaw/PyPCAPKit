# -*- coding: utf-8 -*-
"""data models for ASAP protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.rserpool.asap_message_type import ASAPMessageType as Enum_ASAPMessageType
    from pcapkit.protocols.application.rserpool.data import Parameter as Data_Parameter

__all__ = ['ASAP']


@info_final
class ASAP(Protocol):
    """Data model for an ASAP message (:rfc:`5352#section-2.2`).

    .. versionadded:: 1.12.0

    """

    #: Message Type.
    type: Enum_ASAPMessageType
    #: Message Flags, the octet as captured.
    flags: int
    #: Message Length, of the message without its padding.
    length: int
    #: Parameters, in order.
    parameters: tuple[Data_Parameter, ...]
    #: Padding, as captured.
    padding: bytes

    if TYPE_CHECKING:
        #: Server Identifier, of an ASAP_ENDPOINT_KEEP_ALIVE and an
        #: ASAP_SERVER_ANNOUNCE message.
        server_id: int

        def __init__(self, type: Enum_ASAPMessageType, flags: int, length: int, parameters: tuple[Data_Parameter, ...], padding: bytes) -> None: ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
