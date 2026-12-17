# -*- coding: utf-8 -*-
"""BGPv2 - Border Gateway Protocol, BGP-2
============================================

.. module:: pcapkit.protocols.application.bgpv2.protocol

:mod:`pcapkit.protocols.application.bgpv2.protocol` contains
:class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2`, which implements the
extractor for the Border Gateway Protocol [*]_ message of :rfc:`1163`, BGP-2 as
Appendix 3 of :rfc:`1267` names it, a member of the
:class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, at TCP port 179
(:rfc:`1163#section-2`). The message header is:

.. table::

   ====== ===== ========================== ====================================
   Octets Bits  Name                       Description
   ====== ===== ========================== ====================================
   0          0 ``bgp.marker``             Marker
   ------ ----- -------------------------- ------------------------------------
   16       128 ``bgp.length``             Length of the message
   ------ ----- -------------------------- ------------------------------------
   18       144 ``bgp.type``               Type
   ------ ----- -------------------------- ------------------------------------
   19       152 ``bgp.message``            Message, by Type
   ====== ===== ========================== ====================================

.. [*] https://en.wikipedia.org/wiki/Border_Gateway_Protocol

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgpv2.open_message_error import OpenMessageError as Enum_OpenMessageError
from pcapkit.protocols.application.bgp.const import BGP_HEADER_LENGTH, BGP_MARKER
from pcapkit.protocols.application.bgp.protocol import BGP
from pcapkit.protocols.application.bgpv2.data import BGPv2 as Data_BGPv2
from pcapkit.protocols.application.bgpv2.data import Open as Data_Open
from pcapkit.protocols.application.bgpv2.schema import BGPv2 as Schema_BGPv2
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.application.bgp.data import Message as Data_Message
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['BGPv2']


class BGPv2(BGP[Data_BGPv2, Schema_BGPv2],
            schema=Schema_BGPv2, data=Data_BGPv2):
    """This class implements the Border Gateway Protocol of :rfc:`1163`, BGP-2.

    A message is its header, the Marker, Length and Type, then the octets its
    Length leaves (:rfc:`1163#section-4.1`): an OPEN (:rfc:`1163#section-4.2`),
    an UPDATE (:rfc:`1163#section-4.3`), a KEEPALIVE (:rfc:`1163#section-4.4`)
    or a NOTIFICATION (:rfc:`1163#section-4.5`); that of another Type is kept as
    raw octets. A Length below 19, a message shorter on the wire than its Length
    or than the fixed fields of its Type, an OPEN of a version other than 2, and
    path attributes or a path attribute running past what holds them are
    refused, as no layout is known past them.

    A message breaking one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it:

    * a Type other than 1 to 4, a Length over 4096, that of a KEEPALIVE other
      than 19, and that of an UPDATE below 37 (:rfc:`1163#section-6.1`);
    * in an OPEN, a Marker not all ones (:rfc:`1163#section-4.1`), and
      Authentication Data after an Authentication Code of zero
      (:rfc:`1163#section-6.2`);
    * Attribute Flags whose unused bits are set, whose Optional, Transitive or
      Partial bit conflicts with the Attribute Type Code, or whose Extended
      Length bit is set for a value of up to 255 octets (:rfc:`1163#section-4.3`);
    * an unrecognized attribute marked well-known, a value of a length its Type
      Code does not take, kept as raw octets, an ORIGIN other than 0 to 2, an AS
      appearing twice in an AS_PATH, a NEXT_HOP that is no host address, an
      attribute appearing twice, a mandatory one missing, Networks of a length
      no number of them takes, kept as raw octets, and a Network that is no
      network number (:rfc:`1163#section-6.3`);
    * an Error code other than 1 to 6, and an Error subcode its code does not
      define, in a NOTIFICATION (:rfc:`1163#section-6.4`).

    A non-zero Authentication Code, whose mechanism lies outside the RFC
    (:rfc:`1163#section-4.2`), warns on a construction too. Under
    :envvar:`PCAPKIT_MIMIC`, each is checked as unset, as :ref:`mimic-mode-bgp`
    has it.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Border Gateway Protocol"]':
        """Name of current protocol."""
        return 'Border Gateway Protocol'

    @property
    def alias(self) -> 'Literal["BGP-2"]':
        """Acronym of current protocol, as Appendix 3 of :rfc:`1267` names it."""
        return 'BGP-2'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole message."""
        return self._info.length

    @property
    def type(self) -> 'Enum_MessageType':
        """Type of current message."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["BGP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's name, ``BGP``, as
            :rfc:`1163` names it.

        """
        return ('BGP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_BGPv2':  # pylint: disable=unused-argument
        """Read Border Gateway Protocol, BGP-2.

        Structure of BGP-2 message header [:rfc:`1163`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           +                                                               +
           |                                                               |
           +                                                               +
           |                           Marker                              |
           +                                                               +
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |          Length               |      Type     |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is one the class docstring refuses; on
                a construction, as the warnings below are.

        Warns:
            ProtocolWarning: On a rebuild as on a parse.

        """
        if length is None:
            length = len(self)
        schema = self.__header__
        self._check_classful_header(schema, length)

        type_ = schema.type
        if type_ == Enum_MessageType.OPEN:
            message = self._read_open(schema.marker, schema.message)  # type: Data_Message | bytes
        else:
            message = self._read_classful_message(type_, schema.message, Enum_OpenMessageError)
        bgp = Data_BGPv2(
            marker=schema.marker,
            length=schema.length,
            type=type_,
            message=message,
        )
        # NOTE: The rest of the segment may open with a further message (#2536).
        return self._decode_next_layer(bgp, -1, length - schema.length)

    def make(self, *,
             marker: 'bytes' = BGP_MARKER,
             total_length: 'Optional[int]' = None,
             type: 'Enum_MessageType | int' = Enum_MessageType.KEEPALIVE,  # pylint: disable=redefined-builtin
             message: 'Optional[bytes | Data_Message | Mapping[str, Any]]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_BGPv2':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            marker: Marker, of 16 octets.
            total_length: Length field, the header included; the length of the
                message when :data:`None`, which it has to be when given.
            type: Type.
            message: The message past the header: raw octets, or the data model
                of its Type's format or a mapping of its fields; omitted
                (:data:`None`), the Type's own default is built, as for ``{}``.
            payload: Octets after the message, e.g. the next one in the segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type``, or a code among the fields, is a name or
                a value its field cannot carry; if ``marker`` is not of 16
                octets; if ``message`` is none of the forms above, or a field of
                it does not fit or is not its own; or if ``total_length`` is not
                the length of the message.
            UnexpectedKeyword: If ``message``, or a mapping nested in it, holds a
                key its builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a message breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        marker = self._make_octets(marker, size=16, name='marker')
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        body = self._make_classful_message(type_, message, self._make_open)
        return Schema_BGPv2(
            marker=marker,
            length=self._make_classful_length(total_length, body),
            type=type_,
            message=body,
            payload=payload,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the header's."""
        return BGP_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_BGPv2') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'marker': data.marker,
            # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
            'total_length': data.length,
            'type': data.type,
            'message': data.message,
            'payload': cls._make_payload(data),
        }

    def _read_open(self, marker: 'bytes', data: 'bytes') -> 'Data_Open':
        """Read an OPEN message (:rfc:`1163#section-4.2`).

        Structure of BGP-2 OPEN message:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+
           |    Version    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     My Autonomous System      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Hold Time           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Auth. Code   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                       Authentication Data                     |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            marker: Marker of the message.
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If the Version is not 2, or the message ends inside
                the fields before the Authentication Data.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as
                :meth:`~pcapkit.protocols.application.bgp.protocol.BGP._check_classful_open`
                warns.

        """
        version = self._read_uint(data, size=1, what='[Type 1] Version')
        if version != 2:
            raise ProtocolError(f'{self.alias}: [Type 1] unsupported version: {version}')
        code = self._read_uint(data, 5, size=1, what='[Type 1] Authentication Code')
        self._check_classful_open(marker, code, data[6:])
        return Data_Open(
            version=version,
            my_as=int.from_bytes(data[1:3], 'big'),
            hold_time=int.from_bytes(data[3:5], 'big'),
            authentication_code=code,
            authentication_data=data[6:],
        )

    def _make_open(self, data: 'Data_Open | Mapping[str, Any]') -> 'bytes':
        """Make an OPEN message.

        Args:
            data: Message fields, i.e. ``version``, 2 by default, ``my_as``,
                ``hold_time``, ``authentication_code`` and
                ``authentication_data``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit.

        """
        version = self._make_uint(data.get('version', 2), bits=8, name='[Type 1] version')
        my_as = self._make_uint(data.get('my_as', 0), bits=16, name='[Type 1] My Autonomous System')
        hold_time = self._make_uint(data.get('hold_time', 0), bits=16, name='[Type 1] Hold Time')
        code = self._make_uint(data.get('authentication_code', 0), bits=8, name='[Type 1] Authentication Code')
        auth = self._make_classful_octets(data.get('authentication_data', b''), '[Type 1] Authentication Data')
        return bytes((version,)) + my_as.to_bytes(2, 'big') + hold_time.to_bytes(2, 'big') + bytes((code,)) + auth
