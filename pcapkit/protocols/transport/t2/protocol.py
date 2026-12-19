# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""T2 - Transportation Transport Protocol
============================================

.. module:: pcapkit.protocols.transport.t2.protocol

:mod:`pcapkit.protocols.transport.t2.protocol` contains
:class:`~pcapkit.protocols.transport.t2.protocol.T2` only, which implements the
extractor for the Transportation Transport (T2) Protocol of NTCIP 2201
v01.15 [*]_, whose PDU is:

======= ========= ===================== ===================================
Octets      Bits        Name                    Description
======= ========= ===================== ===================================
  0           0   ``t2.aid``                  Application Identifier (AID)
  1           8   ``t2.srcport``              Source Port (AID ``0x41``)
  3          24   ``t2.dstport``              Destination Port (AID ``0x41``)
======= ========= ===================== ===================================

.. [*] https://www.ntcip.org/file/2018/11/NTCIP2201v0115f.pdf

"""
import collections
from typing import TYPE_CHECKING

from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.transport.t2.const import T2_AID_PORTS, T2_IMPLICIT_PORT
from pcapkit.protocols.transport.t2.data import T2 as Data_T2
from pcapkit.protocols.transport.t2.schema import T2 as Schema_T2
from pcapkit.protocols.transport.t2.schema import t2_aid_opens_pdu
from pcapkit.protocols.transport.transport import Transport
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, ClassVar, DefaultDict, Optional, Type

    from typing_extensions import Literal

    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['T2']


class T2(Transport[Data_T2, Schema_T2],
         schema=Schema_T2, data=Data_T2):
    """This class implements the Transportation Transport Protocol.

    A PDU's Application Identifier (AID) gives how its upper layer PDU is carried
    (NTCIP 2201 v01.15 section 2.2.4): an SNMP message, which opens with its AID
    ``0x30``, or an STMP message, which opens with its AID ``0x81`` to ``0xFD``, is
    the whole PDU; an SNMP trap follows the AID ``0x31``; and any upper layer PDU
    follows the AID ``0x41`` and the Source and Destination Ports. The next layer
    is looked up in :attr:`__proto__` by the Destination Port, or by the port the
    AID implies, as :data:`~pcapkit.protocols.transport.t2.const.T2_IMPLICIT_PORT`
    has it. A frame of any other AID is discarded, so that AID is warned of, the
    octets after it kept as the payload, and refused on construction.

    The :attr:`self.__proto__ <pcapkit.protocols.transport.t2.protocol.T2.__proto__>`
    registry binds ports 161 and 162 to
    :class:`pcapkit.protocols.application.snmp.protocol.SNMP`, which picks
    :class:`~pcapkit.protocols.application.snmpv1.protocol.SNMPv1`,
    :class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c` or
    :class:`~pcapkit.protocols.application.snmpv3.protocol.SNMPv3` by the
    message's version.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.transport.transport.Transport._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by
    #: the port :meth:`_next_layer_port` picks.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            # The ports of an SNMP message and an SNMP trap (NTCIP 2201 s2.2.4).
            161: ModuleDescriptor('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
            162: ModuleDescriptor('pcapkit.protocols.application.snmp.protocol', 'SNMP'),
        },
    )  # type: DefaultDict[int, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: Width in bits of the ports a key of :attr:`__proto__` is read from (NTCIP
    #: 2201 v01.15 section 2.2.5), against which a registrar checks one
    #: (:issue:`3777`).
    __proto_bits__: 'ClassVar[int]' = 16

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Transportation Transport Protocol"]':
        """Name of current protocol."""
        return 'Transportation Transport Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol.

        Zero octets where the Application Identifier opens the upper layer PDU,
        five under ``0x41``, and the AID's one otherwise.

        """
        return self._header_length(self._info.aid)

    @property
    def src(self) -> 'Optional[int]':
        """Source port, the one the Application Identifier implies but under
        ``0x41``, and :data:`None` under an AID NTCIP 2201 does not define."""
        return self._info.get('srcport', T2_IMPLICIT_PORT.get(self._info.aid))

    @property
    def dst(self) -> 'Optional[int]':
        """Destination port, as :attr:`src` is the source port."""
        return self._info.get('dstport', T2_IMPLICIT_PORT.get(self._info.aid))

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_T2':  # pylint: disable=unused-argument
        """Read Transportation Transport Protocol.

        Structure of T2 PDU under Application Identifier ``0x41`` (NTCIP 2201
        v01.15 section 2.2.5):

        .. code-block:: text

            0      7 8            23 24           39
           +--------+---------------+---------------+
           |  AID   |  Source Port  |  Dest. Port   |
           +--------+---------------+---------------+
           |
           |          upper layer PDU ...
           +---------------- ...

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a construction, if the Application Identifier is
                none NTCIP 2201 defines.

        Warns:
            ProtocolWarning: On a parse or a rebuild, if the Application
                Identifier is none NTCIP 2201 defines.

        """
        if length is None:
            length = len(self)
        schema = self.__header__

        aid = schema.test
        t2 = Data_T2(aid=aid)
        if aid == T2_AID_PORTS:
            t2.__update__([
                ('srcport', schema.srcport),
                ('dstport', schema.dstport),
            ])
            port = t2.dstport
        elif aid in T2_IMPLICIT_PORT:
            port = T2_IMPLICIT_PORT[aid]
        else:
            # NOTE: A frame of any other AID is discarded (NTCIP 2201 s2.2.4), its octets kept
            # as the payload; on its own, an AID past the data is a zero the cut left (#2880).
            if not cut_on_its_own(schema, 'aid'):
                nonconforming(f'{self.alias}: Application Identifier {aid:#04x} is none NTCIP 2201 defines')
            port = -1
        return self._decode_next_layer(t2, (port, port), length - self._header_length(aid))

    def make(self, *,
             aid: 'int' = T2_AID_PORTS,
             srcport: 'Optional[int]' = None,
             dstport: 'Optional[int]' = None,
             payload: 'bytes | Schema | ProtocolBase' = b'',
             **kwargs: 'Any') -> 'Schema_T2':
        """Make (construct) packet data.

        Args:
            aid: Application Identifier.
            srcport: Source Port, carried under ``aid`` ``0x41`` alone, and ``0``
                there when omitted.
            dstport: Destination Port, as ``srcport``.
            payload: Payload data, the upper layer PDU, which opens with ``aid``
                where that is the AID of an SNMP or STMP message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``aid`` is not an octet, or is one NTCIP 2201 does
                not define, a port is given under another ``aid`` than ``0x41`` or
                does not fit 16 bits, or ``payload`` does not open with the AID of
                an SNMP or STMP message it is given under.

        """
        aid = self._make_uint(aid, bits=8, name='Application Identifier')
        if aid == T2_AID_PORTS:
            srcport = self._make_uint(0 if srcport is None else srcport, bits=16, name='source port')
            dstport = self._make_uint(0 if dstport is None else dstport, bits=16, name='destination port')
        elif srcport is not None or dstport is not None:
            raise ProtocolError(f'{self.alias}: ports are carried under Application Identifier 0x41 alone, '
                                f'not {aid:#04x}')

        opens = t2_aid_opens_pdu(aid)
        if opens and bytes(payload)[:1] != bytes((aid,)):
            raise ProtocolError(f'{self.alias}: the upper layer PDU under Application Identifier {aid:#04x} '
                                'must open with it')
        return Schema_T2(
            test=aid,
            aid=None if opens else aid,
            srcport=srcport,
            dstport=dstport,
            payload=payload,
        )

    @classmethod
    def index_member(cls) -> 'Enum_Protocol':
        """Registry member of the protocol.

        Returns:
            The PPP protocol number carrying a T2 PDU, as none of the link-layer,
            EtherType, transport or port registries names T2.

        """
        return Enum_Protocol.NTCITS_IPI  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[1]':
        """Return an estimated length for the object."""
        return 1

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_T2') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'aid': data.aid,
            'srcport': data.get('srcport'),
            'dstport': data.get('dstport'),
            'payload': cls._make_payload(data),
        }

    @staticmethod
    def _header_length(aid: 'int') -> 'int':
        """Return the octets the header takes under an Application Identifier.

        Args:
            aid: Application Identifier.

        Returns:
            None where ``aid`` opens the upper layer PDU, five under ``0x41``, and
            the AID's one octet otherwise.

        """
        if aid == T2_AID_PORTS:
            return 5
        return 0 if t2_aid_opens_pdu(aid) else 1

    @classmethod
    def _next_layer_port(cls, ports: 'tuple[int, int]') -> 'int':
        """The port a next layer is looked up by.

        Arguments:
            ports: source & destination ports

        Returns:
            The destination port, by which NTCIP 2201 v01.15 section 2.2.4 passes
            the upper layer PDU on, for a PDU's next layer and :meth:`analyze`
            alike.

        """
        return ports[1]
