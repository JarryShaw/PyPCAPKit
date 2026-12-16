# -*- coding: utf-8 -*-
"""data models for ENRP protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Protocol

if TYPE_CHECKING:
    from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType as Enum_ENRPMessageType
    from pcapkit.const.rserpool.update_action import UpdateAction as Enum_UpdateAction
    from pcapkit.protocols.application.rserpool.data import Parameter as Data_Parameter

__all__ = ['ENRP']


@info_final
class ENRP(Protocol):
    """Data model for an ENRP message (:rfc:`5353#section-2`).

    .. versionadded:: 1.12.0

    """

    #: Message Type.
    type: 'Enum_ENRPMessageType'
    #: Message Flags, the octet as captured.
    flags: 'int'
    #: Message Length, of the message without its padding.
    length: 'int'
    #: Sending Server's ID.
    sender: 'int'
    #: Receiving Server's ID.
    receiver: 'int'
    #: Parameters, in order.
    parameters: 'tuple[Data_Parameter, ...]'
    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        #: Update Action, of an ENRP_HANDLE_UPDATE message.
        update_action: 'Enum_UpdateAction'
        #: Reserved, of an ENRP_HANDLE_UPDATE message.
        reserved: 'int'
        #: Targeting Server's ID, of an ENRP_INIT_TAKEOVER, an ENRP_INIT_TAKEOVER_ACK
        #: and an ENRP_TAKEOVER_SERVER message.
        target: 'int'

        def __init__(self, type: 'Enum_ENRPMessageType', flags: 'int', length: 'int', sender: 'int', receiver: 'int', parameters: 'tuple[Data_Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
