# -*- coding: utf-8 -*-
"""ENRP - Endpoint Handlespace Redundancy Protocol
=====================================================

.. module:: pcapkit.protocols.application.enrp.protocol

:mod:`pcapkit.protocols.application.enrp.protocol` holds
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP`, the extractor for the
Endpoint Handlespace Redundancy Protocol (ENRP) [:rfc:`5353`] of the RSerPool
family, which ENRP servers speak among themselves. It is bound to SCTP payload
protocol identifier 12
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.ENRP`);
its UDP port is not.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.rserpool.enrp_message_type import ENRPMessageType as Enum_ENRPMessageType
from pcapkit.const.rserpool.update_action import UpdateAction as Enum_UpdateAction
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.enrp.const import (ENRP_FLAGS, ENRP_LENGTHS, ENRP_REJECT,
                                                      ENRP_TARGET, ENRP_TYPES, ENRP_UPDATE,
                                                      ENRP_UPDATE_ACTIONS)
from pcapkit.protocols.application.enrp.data import ENRP as Data_ENRP
from pcapkit.protocols.application.enrp.schema import ENRP as Schema_ENRP
from pcapkit.protocols.application.rserpool.const import _MIMIC_RULES
from pcapkit.protocols.application.rserpool.protocol import RSerPool
from pcapkit.utilities.conformance import engine_verdict, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.sctp import SCTP as AppType_SCTP

__all__ = ['ENRP']

#: The SCTP port registry :meth:`ENRP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_SCTP: 'ModuleDescriptor[AppType_SCTP]' = ModuleDescriptor('pcapkit.const.reg.apptype.sctp', 'SCTP')


class ENRP(RSerPool[Data_ENRP, Schema_ENRP],
           data=Data_ENRP, schema=Schema_ENRP):
    """This class implements Endpoint Handlespace Redundancy Protocol.

    An SCTP user message is one message, of the format
    :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool` reads: the
    header, the Sending and Receiving Server's IDs every message carries, the Update
    Action and reserved field of an ENRP_HANDLE_UPDATE or the Targeting Server's ID of
    a takeover message, then the parameters. A Message Type :rfc:`5353#section-2` does
    not define is refused, as its value has no format to read. Besides the rules the
    family base lists, a message breaking one of these warns on a parse and is
    refused on a construction, unless :data:`~pcapkit.utilities.config.MIMIC` is
    ``'wireshark'``:

    * a flag its Message Type does not define (:rfc:`5354#section-4`);
    * an ENRP_HANDLE_TABLE_REQUEST or ENRP_LIST_REQUEST of a Message Length other
      than 12 (:rfc:`5353#section-2.2`, :rfc:`5353#section-2.5`);
    * an Update Action other than ADD_PE and DEL_PE, or a reserved field other than
      zero (:rfc:`5353#section-2.4`);
    * an ENRP_HANDLE_TABLE_RESPONSE or ENRP_LIST_RESPONSE whose R flag is set,
      holding a parameter (:rfc:`5353#section-2.3`, :rfc:`5353#section-2.6`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Endpoint Handlespace Redundancy Protocol"]':
        """Name of current protocol."""
        return 'Endpoint Handlespace Redundancy Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message and padding."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ENRP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ENRP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_ENRP':  # pylint: disable=unused-argument
        """Read Endpoint Handlespace Redundancy Protocol (ENRP).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is malformed or of a Message Type
                :rfc:`5353` does not define; or, on a construction, if it breaks a
                format or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``.

        """
        data = self.__header__.data
        code, flags, size = self._read_header(data)
        if code not in ENRP_TYPES:
            raise ProtocolError(f'ENRP: unsupported message type: {code:#04x}')
        kind = Enum_ENRPMessageType.get(code)
        start = 16 if code == ENRP_UPDATE or code in ENRP_TARGET else 12
        if size < start:
            raise ProtocolError(f'ENRP: invalid message length: {size}, too short for the fields of {kind.name}')
        self._read_flags(flags, ENRP_FLAGS.get(code, 0))
        if code in ENRP_LENGTHS and size != ENRP_LENGTHS[code]:
            nonconforming(f'ENRP: invalid message length: {size} for {kind.name}, not {ENRP_LENGTHS[code]}',
                          mimic=engine_verdict(_MIMIC_RULES, 'rserpool'))

        extra = []  # type: list[tuple[str, Any]]
        if code == ENRP_UPDATE:
            action = int.from_bytes(data[12:14], 'big')
            reserved = int.from_bytes(data[14:16], 'big')
            if action not in ENRP_UPDATE_ACTIONS:
                nonconforming(f'ENRP: invalid update action: {action:#06x}',
                              mimic=engine_verdict(_MIMIC_RULES, 'rserpool'))
            if reserved:
                nonconforming(f'ENRP: invalid reserved field: {reserved:#06x}, not zero',
                              mimic=engine_verdict(_MIMIC_RULES, 'rserpool'))
            extra = [('update_action', Enum_UpdateAction.get(action)), ('reserved', reserved)]
        elif code in ENRP_TARGET:
            extra = [('target', int.from_bytes(data[12:16], 'big'))]

        parameters = self._read_parameters(data[start:size])
        if parameters and flags & ENRP_REJECT.get(code, 0):
            nonconforming(f'ENRP: invalid {kind.name}: R flag set, but {len(parameters)} parameter(s) held',
                          mimic=engine_verdict(_MIMIC_RULES, 'rserpool'))
        enrp = Data_ENRP(type=kind, flags=flags, length=size,
                         sender=int.from_bytes(data[4:8], 'big'), receiver=int.from_bytes(data[8:12], 'big'),
                         parameters=parameters, padding=self._read_message_padding(data, size))
        if extra:
            enrp.__update__(extra)
        return enrp

    def make(self, *,
             type: 'Optional[Enum_ENRPMessageType | int]' = None,  # pylint: disable=redefined-builtin
             flags: 'int' = 0,
             sender: 'int' = 0,
             receiver: 'int' = 0,
             update_action: 'Optional[Enum_UpdateAction | int]' = None,
             reserved: 'Optional[int]' = None,
             target: 'Optional[int]' = None,
             parameters: 'Optional[Iterable[Mapping[str, Any]]]' = None,
             padding: 'Optional[bytes | bytearray]' = None,
             **kwargs: 'Any') -> 'Schema_ENRP':
        """Make (construct) packet data.

        Args:
            type: Message Type, a
                :class:`~pcapkit.const.rserpool.enrp_message_type.ENRPMessageType`
                member or its :class:`int` code.
            flags: Message Flags, the octet.
            sender: Sending Server's ID.
            receiver: Receiving Server's ID.
            update_action: Update Action, of an ENRP_HANDLE_UPDATE alone, a
                :class:`~pcapkit.const.rserpool.update_action.UpdateAction` member or
                its :class:`int` code.
            reserved: Reserved, of an ENRP_HANDLE_UPDATE alone; :obj:`None` for zero.
            target: Targeting Server's ID, of a takeover message alone.
            parameters: Parameters, each a mapping of its fields, as :meth:`read`
                returns them; :obj:`None` for none.
            padding: Padding; :obj:`None` writes the zeros that end the message on a
                32-bit word.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is not given, is a name or a :obj:`bool`, or
                does not fit in 8 bits; if ``update_action``, ``reserved`` or
                ``target`` is given for another type, or ``update_action`` or
                ``target`` is not given for its own; if a field does not fit; or if
                a parameter cannot be made.

        """
        if type is None:
            raise ProtocolError("ENRP: invalid format: no 'type' given")
        kind = self._make_index(type, Enum_ENRPMessageType, bits=8, name='message type')
        code = int(kind)
        if (update_action is None) == (code == ENRP_UPDATE) or (reserved is not None and code != ENRP_UPDATE):
            raise ProtocolError(f'ENRP: invalid update action: {update_action!r} for {kind!r}')
        if (target is None) == (code in ENRP_TARGET):
            raise ProtocolError(f'ENRP: invalid targeting server ID: {target!r} for {kind!r}')

        fixed = (self._make_pack(self._make_uint(sender, bits=32, name="sending server's ID"), size=4)
                 + self._make_pack(self._make_uint(receiver, bits=32, name="receiving server's ID"), size=4))
        if update_action is not None:
            action = self._make_index(update_action, Enum_UpdateAction, bits=16, name='update action')
            fixed += (self._make_pack(int(action), size=2)
                      + self._make_pack(self._make_uint(reserved or 0, bits=16, name='reserved'), size=2))
        if target is not None:
            fixed += self._make_pack(self._make_uint(target, bits=32, name="targeting server's ID"), size=4)
        return Schema_ENRP(data=self._make_message(code, flags, fixed, parameters, padding))

    @classmethod
    def index_member(cls) -> 'AppType_SCTP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.enrp_sctp <pcapkit.const.reg.apptype.sctp.SCTP.enrp_sctp>`,
            SCTP port 9901.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _SCTP.klass.enrp_sctp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[12]':
        """Return an estimated length for the object, the octets of the message
        header and the server IDs every message carries."""
        return 12

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_ENRP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'type': data.type,
            'flags': data.flags,
            'sender': data.sender,
            'receiver': data.receiver,
            'update_action': data.get('update_action'),
            'reserved': data.get('reserved'),
            'target': data.get('target'),
            'parameters': data.parameters,
            'padding': data.padding,
        }
