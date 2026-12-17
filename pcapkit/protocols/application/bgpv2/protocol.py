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
from pcapkit.protocols.application.bgp.const import BGP_HEADER_LENGTH, BGP_MARKER
from pcapkit.protocols.application.bgp.protocol import BGP
from pcapkit.protocols.application.bgpv2.data import BGPv2 as Data_BGPv2
from pcapkit.protocols.application.bgpv2.schema import BGPv2 as Schema_BGPv2

if TYPE_CHECKING:
    from typing import Any, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['BGPv2']


class BGPv2(BGP[Data_BGPv2, Schema_BGPv2],
            schema=Schema_BGPv2, data=Data_BGPv2):
    """This class implements the Border Gateway Protocol of :rfc:`1163`, BGP-2.

    A message is its header, the Marker, Length and Type, then the octets its
    Length leaves (:rfc:`1163#section-4.1`), kept as raw octets, none for a
    KEEPALIVE (:rfc:`1163#section-4.4`). A Length below 19, and a message shorter
    on the wire than its Length, are refused, as no layout is known past them. A
    message opening its segment that the capture cut short, inside a frame whose
    lengths hold it, is read, the octets past its header kept as captured, zeros
    past the cut, and rebuilt as captured, as
    :class:`~pcapkit.protocols.application.bgpv4.protocol.BGPv4` reads one
    (:issue:`3842`).

    A message breaking one of these format rules warns on a parse and is refused
    on a construction, as :ref:`rfc-conformance` has it: a Type other than 1 to
    4, a Length over 4096, and that of a KEEPALIVE other than 19
    (:rfc:`1163#section-6.1`). Under :envvar:`PCAPKIT_MIMIC`, each is checked as
    unset, as :ref:`mimic-mode-bgp` has it.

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

        bgp = Data_BGPv2(
            marker=schema.marker,
            length=schema.length,
            type=schema.type,
            message=schema.message,
        )
        return self._decode_next_layer(bgp, -1, length - schema.length)

    def make(self, *,
             marker: 'bytes' = BGP_MARKER,
             total_length: 'Optional[int]' = None,
             type: 'Enum_MessageType | int' = Enum_MessageType.KEEPALIVE,  # pylint: disable=redefined-builtin
             message: 'Optional[bytes]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_BGPv2':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            marker: Marker, of 16 octets.
            total_length: Length field, the header included; the length of the
                message when :data:`None`, which it has to be when given.
            type: Type.
            message: The message past the header, as raw octets; omitted
                (:data:`None`), none.
            payload: Octets after the message, e.g. the next one in the segment.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name or a value its field cannot
                carry; if ``marker`` is not of 16 octets; if ``message`` is not
                octets; or if ``total_length`` is not the length of the message.

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, so :meth:`~pcapkit.protocols.protocol.Protocol.from_fields`
            and a call of the class refuse a message breaking them, while a direct
            call of this method or of :meth:`~pcapkit.protocols.protocol.Protocol.pack`,
            which reads nothing back, makes it.

        """
        marker = self._make_octets(marker, size=16, name='marker')
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        body = self._make_classful_message(type_, message)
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
