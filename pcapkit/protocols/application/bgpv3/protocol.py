# -*- coding: utf-8 -*-
"""BGPv3 - Border Gateway Protocol 3
=======================================

.. module:: pcapkit.protocols.application.bgpv3.protocol

:mod:`pcapkit.protocols.application.bgpv3.protocol` contains
:class:`~pcapkit.protocols.application.bgpv3.protocol.BGPv3`, which implements the
extractor for the Border Gateway Protocol 3 (BGP-3) [*]_ message of :rfc:`1267`, a
member of the :class:`~pcapkit.protocols.application.bgp.protocol.BGP` family, at TCP
port 179 (:rfc:`1267#section-2`). The message header is:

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
import ipaddress
from typing import TYPE_CHECKING

from pcapkit.const.bgpv2.message_type import MessageType as Enum_MessageType
from pcapkit.const.bgpv3.open_message_error import OpenMessageError as Enum_OpenMessageError
from pcapkit.protocols.application.bgp.const import BGP_MARKER, BGPV3_MINIMUM
from pcapkit.protocols.application.bgp.mimic import MIMIC_RULES
from pcapkit.protocols.application.bgp.protocol import BGP
from pcapkit.protocols.application.bgpv3.data import BGPv3 as Data_BGPv3
from pcapkit.protocols.application.bgpv3.data import Open as Data_Open
from pcapkit.protocols.application.bgpv3.schema import BGPv3 as Schema_BGPv3

if TYPE_CHECKING:
    from typing import Any, Literal, Mapping, Optional

    from pcapkit.protocols.application.bgp.data import Message as Data_Message
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['BGPv3']


class BGPv3(BGP[Data_BGPv3, Schema_BGPv3],
            schema=Schema_BGPv3, data=Data_BGPv3):
    """This class implements Border Gateway Protocol 3.

    A message is read as
    :class:`~pcapkit.protocols.application.bgpv2.protocol.BGPv2` reads one, and
    refused and warned of by the same rules (:rfc:`1267#section-4`,
    :rfc:`1267#section-6`), but for its OPEN: one of a Version other than 3 is
    refused, and one carrying a BGP Identifier (:rfc:`1267#section-4.2`) that is
    no host address warns on a parse and is refused on a construction
    (:rfc:`1267#section-6.2`). A message the capture cut inside a frame, an OPEN
    too, is read as BGPv2 reads one (:issue:`3842`). Under
    :envvar:`PCAPKIT_MIMIC`, its header and the check of its BGP Identifier
    follow the engine it names, as :ref:`mimic-mode-bgp` tabulates.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Border Gateway Protocol 3"]':
        """Name of current protocol."""
        return 'Border Gateway Protocol 3'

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
    def id(cls) -> 'tuple[Literal["BGP-3"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's name, ``BGP-3``, as
            :rfc:`1267` names it.

        """
        return ('BGP-3',)

    def read(self, length: 'Optional[int]' = None, *, chained: 'bool' = False,  # pylint: disable=arguments-differ
             **kwargs: 'Any') -> 'Data_BGPv3':  # pylint: disable=unused-argument
        """Read Border Gateway Protocol 3.

        Structure of BGP-3 message header [:rfc:`1267`]:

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
            chained: Whether the message follows another in its segment.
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
        cut = self._check_classful_header(schema, length, BGPV3_MINIMUM, 3, chained=chained)

        type_ = schema.type
        if cut is not None:
            message = schema.message  # type: Data_Message | bytes
        elif type_ == Enum_MessageType.OPEN:
            message = self._read_open(schema.message)
        else:
            message = self._read_classful_message(type_, schema.message, Enum_OpenMessageError)
        bgp = Data_BGPv3(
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
             **kwargs: 'Any') -> 'Schema_BGPv3':  # pylint: disable=unused-argument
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
            ProtocolError: As
                :meth:`BGPv2.make <pcapkit.protocols.application.bgpv2.protocol.BGPv2.make>`
                raises.
            UnexpectedKeyword: If ``message``, or a mapping nested in it, holds a
                key its builder never reads (:issue:`3572`).

        Note:
            The rules the class docstring lists are not checked here but by
            :meth:`read`, as
            :meth:`BGPv2.make <pcapkit.protocols.application.bgpv2.protocol.BGPv2.make>`
            has it.

        """
        marker = self._make_octets(marker, size=16, name='marker')
        type_ = self._make_index(type, Enum_MessageType, bits=8, name='type')
        body = self._make_classful_message(type_, message, self._make_open)
        return Schema_BGPv3(
            marker=marker,
            length=self._make_classful_length(total_length, body),
            type=type_,
            message=body,
            payload=payload,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        # NOTE: As ``total_length``: ``length`` is ProtocolBase's parse length (#1172).
        'length': 'total_length',
    }

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _read_open(self, data: 'bytes') -> 'Data_Open':
        """Read an OPEN message (:rfc:`1267#section-4.2`).

        Structure of BGP-3 OPEN message:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+
           |    Version    |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |     My Autonomous System      |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |           Hold Time           |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                         BGP Identifier                        |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  Auth. Code   |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                                                               |
           |                       Authentication Data                     |
           |                                                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            data: The octets past the header.

        Returns:
            Parsed message.

        Raises:
            ProtocolError: If the message ends inside the fields before the
                Authentication Data.

        Warns:
            ProtocolWarning: On a parse or a rebuild, for a BGP Identifier that
                is no host address, as
                :meth:`~pcapkit.protocols.application.bgp.protocol.BGP._check_classful_address`
                has it, under :envvar:`PCAPKIT_MIMIC` as :ref:`mimic-mode-bgp`
                has it, and as
                :meth:`~pcapkit.protocols.application.bgp.protocol.BGP._check_classful_open`
                warns.

        """
        # NOTE: BGP._check_classful_header has refused an OPEN of another Version.
        version = self._read_uint(data, size=1, what='[Type 1] Version')
        code = self._read_uint(data, 9, size=1, what='[Type 1] Authentication Code')
        identifier = int.from_bytes(data[5:9], 'big')
        # NOTE: Wireshark and Scapy read a BGP-3 Identifier where BGP-4 lays its own out, and check none.
        self._check_classful_address(ipaddress.IPv4Address(identifier), '[Type 1] BGP Identifier', network=False,
                                     site=MIMIC_RULES.rule)
        self._check_classful_open(code, data[10:])
        return Data_Open(
            version=version,
            my_as=int.from_bytes(data[1:3], 'big'),
            hold_time=int.from_bytes(data[3:5], 'big'),
            bgp_identifier=identifier,
            authentication_code=code,
            authentication_data=data[10:],
        )

    def _make_open(self, data: 'Data_Open | Mapping[str, Any]') -> 'bytes':
        """Make an OPEN message.

        Args:
            data: Message fields, i.e. ``version``, 3 by default, ``my_as``,
                ``hold_time``, ``bgp_identifier``, ``authentication_code`` and
                ``authentication_data``.

        Returns:
            The octets past the header.

        Raises:
            ProtocolError: If a field does not fit.

        """
        version = self._make_uint(data.get('version', 3), bits=8, name='[Type 1] version')
        my_as = self._make_uint(data.get('my_as', 0), bits=16, name='[Type 1] My Autonomous System')
        hold_time = self._make_uint(data.get('hold_time', 0), bits=16, name='[Type 1] Hold Time')
        identifier = self._make_uint(data.get('bgp_identifier', 0), bits=32, name='[Type 1] BGP Identifier')
        code = self._make_uint(data.get('authentication_code', 0), bits=8, name='[Type 1] Authentication Code')
        auth = self._make_classful_octets(data.get('authentication_data', b''), '[Type 1] Authentication Data')
        return (bytes((version,)) + my_as.to_bytes(2, 'big') + hold_time.to_bytes(2, 'big')
                + identifier.to_bytes(4, 'big') + bytes((code,)) + auth)
