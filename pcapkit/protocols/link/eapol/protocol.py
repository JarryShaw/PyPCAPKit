# -*- coding: utf-8 -*-
# mypy: disable-error-code=dict-item
"""EAPOL - EAP over LANs
===========================

.. module:: pcapkit.protocols.link.eapol.protocol

:mod:`pcapkit.protocols.link.eapol.protocol` contains
:class:`~pcapkit.protocols.link.eapol.protocol.EAPOL` only,
which implements the extractor for EAP over LANs
(EAPOL) [*]_ of :ieee:`802.1X-2020` clause 11, whose structure is described
as below:

.. table::

   ====== ===== ===================== =========================================
   Octets Bits  Name                  Description
   ====== ===== ===================== =========================================
   0          0 ``eapol.version``     Protocol Version
   ------ ----- --------------------- -----------------------------------------
   1          8 ``eapol.type``        Packet Type
   ------ ----- --------------------- -----------------------------------------
   2         16 ``eapol.length``      Packet Body Length
   ====== ===== ===================== =========================================

.. [*] https://en.wikipedia.org/wiki/IEEE_802.1X

"""
import collections
from typing import TYPE_CHECKING

from pcapkit.const.eapol.packet_type import PacketType as Enum_PacketType
from pcapkit.const.reg.ethertype import EtherType as Enum_EtherType
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.protocols.link.eapol.data import EAPOL as Data_EAPOL
from pcapkit.protocols.link.eapol.schema import EAPOL as Schema_EAPOL
from pcapkit.protocols.link.link import Link
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import RegistryWarning, warn

if TYPE_CHECKING:
    from typing import Any, ClassVar, DefaultDict, Optional, Type

    from typing_extensions import Literal

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['EAPOL']


class EAPOL(Link[Data_EAPOL, Schema_EAPOL],
            schema=Schema_EAPOL, data=Data_EAPOL):
    """This class implements EAP over LANs.

    The PDU is dispatched from :attr:`Link.__proto__
    <pcapkit.protocols.link.link.Link.__proto__>` at EtherType ``0x888E``. Its
    Packet Body is the next layer, dispatched by the Packet Type through the
    protocols registered in the :attr:`self.__proto__
    <pcapkit.protocols.link.eapol.protocol.EAPOL.__proto__>` attribute:

    .. list-table::
       :header-rows: 1

       * - Index
         - Protocol
       * - :attr:`~pcapkit.const.eapol.packet_type.PacketType.EAPOL_EAP`
         - :class:`pcapkit.protocols.link.eap.protocol.EAP`

    The body of any other Packet Type is kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`. The Protocol Version is
    read as given, since every version of the standard lays the header out
    alike. The octets past the Packet Body are kept as
    :attr:`~pcapkit.protocols.link.eapol.schema.EAPOL.trailer`.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Protocol index mapping for decoding next layer, see
    #: :meth:`self._decode_next_layer
    #: <pcapkit.protocols.protocol.Protocol._decode_next_layer>` &
    #: :meth:`self._import_next_layer
    #: <pcapkit.protocols.protocol.Protocol._import_next_layer>`. Keyed by Packet
    #: Type rather than by EtherType, so this class keeps a registry of its own
    #: instead of sharing :attr:`Link.__proto__
    #: <pcapkit.protocols.link.link.Link.__proto__>`; an entry is registered with
    #: :func:`~pcapkit.foundation.registry.protocols.link.register_eapol`.
    __proto__ = collections.defaultdict(
        lambda: ModuleDescriptor('pcapkit.protocols.misc.raw.protocol', 'Raw'),
        {
            Enum_PacketType.EAPOL_EAP: ModuleDescriptor('pcapkit.protocols.link.eap.protocol', 'EAP'),
        },
    )  # type: DefaultDict[int | Enum_PacketType, ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]]

    #: The enum the protocol map is keyed by, and that a bare int is no key,
    #: as :attr:`Link.__proto_key__ <pcapkit.protocols.link.link.Link.__proto_key__>`
    #: describes.
    __proto_key__: 'ClassVar[tuple[Type[EnumRegistry], bool]]' = (Enum_PacketType, False)

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["EAP over LANs"]':
        """Name of current protocol."""
        return 'EAP over LANs'

    @property
    def length(self) -> 'Literal[4]':
        """Header length of current protocol."""
        return 4

    @property
    def protocol(self) -> 'Enum_PacketType':
        """Packet Type of next layer protocol."""
        return self._info.type

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_EAPOL':  # pylint: disable=unused-argument
        """Read EAP over LANs.

        Structure of EAPOL PDU [:ieee:`802.1X-2020`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |   Protocol    |    Packet     |      Packet Body Length       |
           |    Version    |     Type      |                               |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |                       Packet Body ...
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        """
        schema = self.__header__

        eapol = Data_EAPOL(
            version=schema.version,
            type=schema.type,
            length=schema.length,
        )

        # NOTE: Octets captured past the Packet Body, Ethernet's padding among them, belong
        # to this layer, as L2TPv2 keeps its own (#1455).
        if schema.trailer:
            eapol.__update__([
                ('trailer', schema.trailer),
            ])
        return self._decode_next_layer(eapol, schema.type, schema.length)

    def make(self, *,
             version: 'int' = 3,
             type: 'Enum_PacketType | int' = Enum_PacketType.EAPOL_EAP,  # pylint: disable=redefined-builtin
             body_length: 'Optional[int]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_EAPOL':  # pylint: disable=unused-argument
        """Make (construct) packet data.

        Args:
            version: Protocol Version.
            type: Packet Type.
            body_length: Packet Body Length; the length of the payload when
                :data:`None`, which it has to be when given, but in a rebuild of
                a cut PDU.
            payload: Packet Body.
            trailer: Octets after the Packet Body, outside the Packet Body
                Length; written as is.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``type`` is a name, or a value its field cannot
                carry; if ``version`` does not fit in an octet; or if
                ``body_length`` is not the length of the payload.

        """
        version = self._make_uint(version, bits=8, name='version')
        type_ = self._make_index(type, Enum_PacketType, bits=8, name='packet type')

        size = len(payload if isinstance(payload, (bytes, bytearray)) else bytes(payload))
        if body_length is None:
            body_length = size
        body_length = self._make_uint(body_length, bits=16, name='body length')
        # NOTE: Another length would read back with octets moved between the body and the
        # trailer, unless a rebuild of a cut PDU carries it, cut back by ``pack``.
        if body_length != size and cut_at(self) is None:
            raise ProtocolError(f'{self.alias}: body length {body_length} is not the {size} octet(s) '
                                'of the payload')

        return Schema_EAPOL(
            version=version,
            type=type_,
            length=body_length,
            payload=payload,
            trailer=trailer,
        )

    @classmethod
    def register(cls, code: 'Enum_PacketType',  # type: ignore[override]
                 protocol: 'ModuleDescriptor[ProtocolBase] | Type[ProtocolBase]') -> 'None':
        r"""Register a new protocol class for an EAPOL Packet Type.

        Notes:
            The fully qualified class name of the new protocol class
            should be ``{protocol.module}.{protocol.name}``.

        Arguments:
            code: EAPOL Packet Type
            protocol: module descriptor or a
                :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass

        Important:
            This overrides :meth:`Link.register
            <pcapkit.protocols.link.link.Link.register>` because
            :attr:`self.__proto__ <EAPOL.__proto__>` is keyed by Packet Type
            rather than by EtherType (:issue:`2511`).

        Raises:
            pcapkit.utilities.exceptions.RegistryError: If ``protocol`` is not a
                class, or not a :class:`~pcapkit.protocols.protocol.ProtocolBase` subclass.

        Warns:
            pcapkit.utilities.warnings.RegistryWarning: If this Packet Type is
                already registered and the incumbent differs from the
                replacement; the message names both. See :meth:`Protocol.register
                <pcapkit.protocols.protocol.Protocol.register>` for the guard,
                and for the shipped descriptor a restore puts back (:issue:`1504`).

        """
        incumbent = cls.__proto__.get(code)
        entry = cls._next_layer_entry(code, protocol)
        if entry is None:
            return
        if incumbent is not None and incumbent is not entry:
            warn(f'EAPOL packet type {code} already registered, overwriting '
                 f'{incumbent!r} with {entry!r}', RegistryWarning)
        cls.__proto__[code] = entry

    @classmethod
    def index_member(cls) -> 'Enum_EtherType':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ EtherType.

        .. _IANA: https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml

        """
        return Enum_EtherType.IEEE_Std_802_1X_Port_based_network_access_control  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[4]':
        """Return an estimated length for the object."""
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_EAPOL') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        .. versionchanged:: 1.13.0

           A ``length`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4083`).

        """
        return {
            'version': data.version,
            'type': data.type,
            # NOTE: As ``body_length``: ``length`` is ProtocolBase's parse length (#1172).
            'body_length': data.get('length'),
            'payload': cls._make_payload(data),
            'trailer': data.get('trailer', b''),
        }
