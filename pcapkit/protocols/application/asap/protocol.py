# -*- coding: utf-8 -*-
"""ASAP - Aggregate Server Access Protocol
=============================================

.. module:: pcapkit.protocols.application.asap.protocol

:mod:`pcapkit.protocols.application.asap.protocol` holds
:class:`~pcapkit.protocols.application.asap.protocol.ASAP`, the extractor for the
Aggregate Server Access Protocol (ASAP) [:rfc:`5352`] of the RSerPool family, which
pool elements and pool users speak with an ENRP server and with each other. It is
bound to SCTP payload protocol identifier 11
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.ASAP`);
its TCP and UDP ports are not.

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.rserpool.asap_message_type import ASAPMessageType as Enum_ASAPMessageType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.protocols.application.asap.const import (ASAP_ANNOUNCE_TRANSPORTS, ASAP_FLAGS,
                                                      ASAP_SERVER_ID, ASAP_TYPES)
from pcapkit.protocols.application.asap.data import ASAP as Data_ASAP
from pcapkit.protocols.application.asap.schema import ASAP as Schema_ASAP
from pcapkit.protocols.application.rserpool.const import _MIMIC_RULES
from pcapkit.protocols.application.rserpool.protocol import RSerPool
from pcapkit.utilities.conformance import engine_verdict, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.reg.apptype.sctp import SCTP as AppType_SCTP

__all__ = ['ASAP']

#: The SCTP port registry :meth:`ASAP.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_SCTP: 'ModuleDescriptor[AppType_SCTP]' = ModuleDescriptor('pcapkit.const.reg.apptype.sctp', 'SCTP')


class ASAP(RSerPool[Data_ASAP, Schema_ASAP],
           data=Data_ASAP, schema=Schema_ASAP):
    """This class implements Aggregate Server Access Protocol.

    An SCTP user message is one message (:rfc:`5352#section-2.1`), of the format
    :class:`~pcapkit.protocols.application.rserpool.protocol.RSerPool` reads: the
    header, the Server Identifier where an ASAP_ENDPOINT_KEEP_ALIVE and an
    ASAP_SERVER_ANNOUNCE carry it, then the parameters. A Message Type
    :rfc:`5352#section-2.2` does not define is refused, as its value has no format
    to read. Besides the rules the family base lists, a message breaking one of these
    warns on a parse and is refused on a construction, unless
    :data:`~pcapkit.utilities.config.MIMIC` is ``'wireshark'``:

    * a flag its Message Type does not define (:rfc:`5354#section-4`);
    * an ASAP_SERVER_ANNOUNCE holding other than SCTP and TCP Transport parameters
      (:rfc:`5352#section-2.2.10`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Aggregate Server Access Protocol"]':
        """Name of current protocol."""
        return 'Aggregate Server Access Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its message and padding."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["ASAP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('ASAP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_ASAP':  # pylint: disable=unused-argument
        """Read Aggregate Server Access Protocol (ASAP).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is malformed or of a Message Type
                :rfc:`5352` does not define; or, on a construction, if it breaks a
                format or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule, unless :data:`~pcapkit.utilities.config.MIMIC` is
                ``'wireshark'``.

        """
        data = self.__header__.data
        code, flags, size = self._read_header(data)
        if code not in ASAP_TYPES:
            raise ProtocolError(f'ASAP: unsupported message type: {code:#04x}')
        kind = Enum_ASAPMessageType.get(code)
        start = 8 if code in ASAP_SERVER_ID else 4
        if size < start:
            raise ProtocolError(f'ASAP: invalid message length: {size}, too short for the server identifier')
        self._read_flags(flags, ASAP_FLAGS.get(code, 0))
        parameters = self._read_parameters(data[start:size])
        if code == Enum_ASAPMessageType.ASAP_SERVER_ANNOUNCE and any(
                int(item.type) not in ASAP_ANNOUNCE_TRANSPORTS for item in parameters):
            nonconforming(f'ASAP: invalid {kind.name} message: holds {self._names(parameters)}, '
                          'not SCTP and TCP transports', mimic=engine_verdict(_MIMIC_RULES, 'rserpool'))

        asap = Data_ASAP(type=kind, flags=flags, length=size, parameters=parameters,
                         padding=self._read_message_padding(data, size))
        if code in ASAP_SERVER_ID:
            asap.__update__(server_id=int.from_bytes(data[4:8], 'big'))
        return asap

    def make(self, *,
             type: 'Optional[Enum_ASAPMessageType | int]' = None,  # pylint: disable=redefined-builtin
             flags: 'int' = 0,
             server_id: 'Optional[int]' = None,
             parameters: 'Optional[Iterable[Mapping[str, Any]]]' = None,
             padding: 'Optional[bytes | bytearray]' = None,
             **kwargs: 'Any') -> 'Schema_ASAP':
        """Make (construct) packet data.

        Args:
            type: Message Type, a
                :class:`~pcapkit.const.rserpool.asap_message_type.ASAPMessageType`
                member or its :class:`int` code.
            flags: Message Flags, the octet.
            server_id: Server Identifier, of an ASAP_ENDPOINT_KEEP_ALIVE and an
                ASAP_SERVER_ANNOUNCE alone.
            parameters: Parameters, each a mapping of its fields, as :meth:`read`
                returns them; :obj:`None` for none.
            padding: Padding; :obj:`None` writes the zeros that end the message on a
                32-bit word.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is not given, is a name or a :obj:`bool`, or
                does not fit in 8 bits; if ``server_id`` is given for another type,
                or not given or not 32 bits for one of these; or if a parameter
                cannot be made.

        """
        if type is None:
            raise ProtocolError("ASAP: invalid format: no 'type' given")
        kind = self._make_index(type, Enum_ASAPMessageType, bits=8, name='message type')
        if (server_id is None) == (int(kind) in ASAP_SERVER_ID):
            raise ProtocolError(f'ASAP: invalid server identifier: {server_id!r} for {kind!r}')
        fixed = b''
        if server_id is not None:
            fixed = self._make_pack(self._make_uint(server_id, bits=32, name='server identifier'), size=4)
        return Schema_ASAP(data=self._make_message(int(kind), flags, fixed, parameters, padding))

    @classmethod
    def index_member(cls) -> 'AppType_SCTP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`SCTP.asap_sctp <pcapkit.const.reg.apptype.sctp.SCTP.asap_sctp>`,
            SCTP port 3863.
            :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
            dispatches by payload protocol identifier rather than by port, so
            this value keys no dispatch (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _SCTP.klass.asap_sctp  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object, the octets of the message header."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_ASAP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'type': data.type,
            'flags': data.flags,
            'server_id': data.get('server_id'),
            'parameters': data.parameters,
            'padding': data.padding,
        }
