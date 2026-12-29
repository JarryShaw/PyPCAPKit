# -*- coding: utf-8 -*-
"""CDP - Cisco Discovery Protocol
====================================

.. module:: pcapkit.protocols.application.cdp.protocol

:mod:`pcapkit.protocols.application.cdp.protocol` contains
:class:`~pcapkit.protocols.application.cdp.protocol.CDP` only, which implements
the extractor for the Cisco Discovery Protocol (CDP) of the CDP Packet Format
section of Cisco's *LAN Products Frame Formats* [*]_, whose packet is:

======= ========= ===================== =========================================
Octets      Bits        Name                    Description
======= ========= ===================== =========================================
  0           0   ``cdp.version``             Version
  1           8   ``cdp.ttl``                 Time-to-Live, in seconds
  2          16   ``cdp.checksum``            Checksum
  4          32   ``cdp.tlvs``                Type/Length/Value Fields
======= ========= ===================== =========================================

.. [*] https://web.archive.org/web/20000914194913/http://www.cisco.com/univercd/cc/td/doc/product/lan/trsrb/frames.pdf

"""
import ipaddress
from typing import TYPE_CHECKING

from pcapkit.const.cdp.tlv_type import TLVType as Enum_TLVType
from pcapkit.const.ppp.protocol import Protocol as Enum_Protocol
from pcapkit.corekit.checksum.internet import ChecksumStatus
from pcapkit.corekit.checksum.spec import (MESSAGE, Checksum, Cover, compute_declared,
                                           verify_declared)
from pcapkit.corekit.schema.short_read import cut_at, cut_on_its_own, field_cut, record_frame_cut
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.cdp.data import CDP as Data_CDP
from pcapkit.protocols.application.cdp.data import TLV as Data_TLV
from pcapkit.protocols.application.cdp.data import Address as Data_Address
from pcapkit.protocols.application.cdp.data import Prefix as Data_Prefix
from pcapkit.protocols.application.cdp.mimic import MIMIC_PADDING, MIMIC_VERSION
from pcapkit.protocols.application.cdp.schema import CDP as Schema_CDP
from pcapkit.utilities.conformance import engine_verdict, nonconforming, report
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Optional

    from pcapkit.corekit.checksum.spec import Context

__all__ = ['CDP']


def _cover(layer: 'CDP', octets: 'bytes', schema: 'Schema_CDP', context: 'Context') -> 'Cover':  # pylint: disable=unused-argument
    """Give the octets the checksum covers.

    Args:
        layer: Layer being parsed or constructed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        The octets of the layer, an odd count of which :rfc:`1071` pads with a
        zero; under the ``wireshark`` and ``scapy`` mimics, with the last octet
        padded as the engine pads it, by ``MIMIC_PADDING`` (:ref:`mimic-mode-cdp`).

    """
    carrier = MIMIC_PADDING.ppp if layer._ppp else MIMIC_PADDING.other  # pylint: disable=protected-access
    high = engine_verdict(carrier) if len(octets) % 2 else None
    if high is None:
        return Cover(octets)
    last = octets[-1]
    return Cover(octets[:-1] + (bytes((0xFF, last - 1)) if last >= high else bytes((0x00, last))))


def _read_cover(layer: 'CDP', octets: 'bytes', schema: 'Schema_CDP', context: 'Context') -> 'Cover | ChecksumStatus':
    """Give the octets the checksum of a packet being parsed covers.

    Args:
        layer: Layer being parsed.
        octets: Octets of the layer.
        schema: Schema holding the checksum.
        context: What the enclosing layer handed the layer.

    Returns:
        :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED`
        where the header records a cut, as :meth:`CDP.read` records one through
        :func:`~pcapkit.corekit.schema.short_read.record_frame_cut` and a rebuild
        of it replays, as :class:`~pcapkit.protocols.link.gre.protocol.GRE` and
        :class:`~pcapkit.protocols.internet.igmp.protocol.IGMP` read theirs
        (:issue:`4100`); otherwise what :func:`_cover` gives.

    """
    if field_cut(schema):
        return ChecksumStatus.TRUNCATED
    return _cover(layer, octets, schema, context)


class CDP(Application[Data_CDP, Schema_CDP],
          schema=Schema_CDP, data=Data_CDP):
    """This class implements the Cisco Discovery Protocol.

    A CDP packet is its version, time-to-live and checksum, then a run of
    type/length/value fields. The checksum is the Internet checksum of the
    packet (:rfc:`1071`); the ``wireshark`` and ``scapy`` mimics pad an odd
    count of octets as those engines do (:ref:`mimic-mode-cdp`). Where the capture cut the
    packet, its checksum is reported
    :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.TRUNCATED` rather
    than wrong, as :func:`~pcapkit.corekit.checksum.internet.verify_message`
    covers the octets cut off, and a rebuild of it reads the same, from the cut
    its header records. A version other than
    ``1`` is warned of and refused on construction, and accepted under the
    ``wireshark`` mimic, and under the DPKT and Scapy mimics but on PPP, where
    neither engine reads CDP. CDP is read under PPP protocol ``0x0207``, and under
    SNAP as PID ``0x2000`` of Cisco's OUI ``00-00-0C``; as EtherType ``0x2000``
    under the DPKT mimic, and in GRE's Protocol Type under the ``wireshark``
    mimic too.

    .. versionadded:: 1.13.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Checksum the packet declares, verified and computed as :rfc:`1071` has it,
    #: and reported truncated where the capture cut the packet, rebuilt or not.
    __checksum__ = Checksum(field='checksum', algorithm=MESSAGE, read=_read_cover, make=_cover)

    #: Whether :meth:`read` found the packet carried by PPP, where neither DPKT
    #: nor Scapy reads CDP; a construction knows no carrier, as neither engine's
    #: CDP class does (:ref:`mimic-mode-cdp`).
    _ppp = False

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Cisco Discovery Protocol"]':
        """Name of current protocol."""
        return 'Cisco Discovery Protocol'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the whole packet."""
        return 4 + len(self.__header__.tlvs)

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_CDP':  # pylint: disable=unused-argument
        """Read Cisco Discovery Protocol.

        Structure of CDP packet:

        .. code-block:: text

           0               8               16                              31
           +---------------+---------------+-------------------------------+
           |    Version    |      TTL      |           Checksum            |
           +---------------+---------------+-------------------------------+
           |             Type              |            Length             |
           +-------------------------------+-------------------------------+
           |                          Value ...
           +----------------------------------- ...

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: On a construction, if the version is not ``1`` and
                the engine mimicked builds none such, or a type/length/value
                field is malformed.

        Warns:
            ProtocolWarning: On a parse or a rebuild, as :exc:`ProtocolError` is
                raised on a construction.

        """
        if length is None:
            length = len(self)
        schema = self.__header__
        # NOTE: The code a layer was dispatched on is its ``alias``: PPP's a protocol member,
        # SNAP's a PID, and an EtherType site's the EtherType (#4035).
        self._ppp = isinstance(kwargs.get('alias'), Enum_Protocol)

        if schema.version != 1 and not cut_on_its_own(schema, 'version'):
            report(f'{self.alias}: version {schema.version} is not 1',
                   verdict=engine_verdict(MIMIC_VERSION.ppp if self._ppp else MIMIC_VERSION.other))

        record_frame_cut(schema)
        # NOTE: Not an Extent: the TLVs, and so the trailer past them, are read outside the schema (#4323).
        tlvs, trailer = self._read_tlvs(schema)
        cdp = Data_CDP(
            version=schema.version,
            ttl=schema.ttl,
            checksum=schema.checksum,
            tlvs=tlvs,
            trailer=trailer,
        )
        verify_declared(self, cdp)
        return cdp

    def make(self, *,
             version: 'int' = 1,
             ttl: 'int' = 180,
             checksum: 'Optional[bytes]' = None,
             tlvs: 'Iterable[Data_TLV | tuple[Enum_TLVType | int, Any]]' = (),
             trailer: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_CDP':
        """Make (construct) packet data.

        Args:
            version: Version.
            ttl: Time-to-Live, in seconds.
            checksum: Checksum, two octets, kept as given, zeros too; computed
                where omitted, under ``PCAPKIT_CHECKSUM_COMPUTE``, as :rfc:`1071`
                has it or the engine mimicked pads it, whatever will carry the
                packet (:ref:`mimic-mode-cdp`).
            tlvs: Type/length/value fields, each a :class:`Data_TLV` or a pair
                of its type and value: the octets of a value, the
                Capabilities bits, or the Address or IP Prefix entries.
            trailer: Octets after the last type/length/value field.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If a field does not fit its width, or a value is none
                its type takes.

        """
        fields = []
        for item in tlvs:
            kind, value = (item.type, item.value) if isinstance(item, Data_TLV) else item
            kind = self._make_index(kind, Enum_TLVType, bits=16, name='TLV type')
            octets = self._make_value(kind, value)
            fields.append(int(kind).to_bytes(2, 'big')
                          + self._make_uint(4 + len(octets), bits=16, name='TLV length').to_bytes(2, 'big')
                          + octets)

        schema = Schema_CDP(
            version=self._make_uint(version, bits=8, name='version'),
            ttl=self._make_uint(ttl, bits=8, name='TTL'),
            checksum=b'\x00\x00' if checksum is None else self._make_octets(checksum, size=2, name='checksum'),
            tlvs=b''.join(fields) + bytes(trailer),
        )
        compute_declared(self, schema, checksum)
        return schema

    @classmethod
    def index_member(cls) -> 'Enum_Protocol':
        """Registry member of the protocol.

        Returns:
            The PPP protocol number carrying a CDP packet, as none of the
            link-layer, EtherType, transport or port registries names CDP.

        """
        return Enum_Protocol.Cisco_Discovery_Protocol  # type: ignore[return-value]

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
    def _make_data(cls, data: 'Data_CDP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'version': data.version,
            'ttl': data.ttl,
            'checksum': data.checksum,
            'tlvs': data.tlvs,
            'trailer': data.trailer,
        }

    def _read_tlvs(self, schema: 'Schema_CDP') -> 'tuple[tuple[Data_TLV, ...], bytes]':
        """Read the type/length/value fields.

        Args:
            schema: The header just parsed.

        Returns:
            The fields, read from the octets captured, and the octets after
            the last whole one, warned of unless the capture cut the packet
            inside it, as :func:`~pcapkit.corekit.schema.short_read.field_cut`
            tells (:issue:`4102`).

        """
        octets = schema.tlvs
        record = cut_at(schema)
        if record is not None:
            # NOTE: A length declared past the cut, as an 802.3 Length is, leaves zeros there, so only
            # the octets captured are read, and the cut, not a TLV Length, ends them (#4102).
            octets = octets[:record.count]
        tlvs = []
        offset = 0
        while offset < len(octets):
            if len(octets) - offset < 4:
                if not field_cut(schema, 'tlvs', offset + 4):
                    nonconforming(f'{self.alias}: {len(octets) - offset} octets after the last TLV')
                break
            size = int.from_bytes(octets[offset + 2:offset + 4], 'big')
            if size < 4 or offset + size > len(octets):
                if size < 4 or not field_cut(schema, 'tlvs', offset + size):
                    nonconforming(f'{self.alias}: TLV length {size} runs outside the packet')
                break
            kind = Enum_TLVType.get(int.from_bytes(octets[offset:offset + 2], 'big'))
            tlvs.append(Data_TLV(type=kind, length=size,
                                 value=self._read_value(kind, octets[offset + 4:offset + size])))
            offset += size
        return tuple(tlvs), octets[offset:]

    def _read_value(self, kind: 'Enum_TLVType', value: 'bytes') -> 'bytes | int | tuple[Any, ...]':
        """Read the value of a type/length/value field.

        Args:
            kind: Type of the field.
            value: Octets of the value.

        Returns:
            The Capabilities bits, the Address or IP Prefix entries, or the
            octets of the value, which a malformed one of those three stays,
            warned of.

        """
        if kind == Enum_TLVType.Capabilities:
            if len(value) == 4:
                return int.from_bytes(value, 'big')
            nonconforming(f'{self.alias}: Capabilities of {len(value)} octets, not 4')
        elif kind == Enum_TLVType.Address:
            entries = self._read_addresses(value)
            if entries is not None:
                return entries
            nonconforming(f'{self.alias}: Address entries do not fill the field')
        elif kind == Enum_TLVType.IP_Prefix:
            if not len(value) % 5 and all(mask <= ipaddress.IPv4Address.max_prefixlen for mask in value[4::5]):
                return tuple(Data_Prefix(network=ipaddress.IPv4Address(value[index:index + 4]),
                                         mask=value[index + 4]) for index in range(0, len(value), 5))
            nonconforming(f'{self.alias}: IP Prefix is not a run of 4-octet networks and masks to 32')
        return value

    def _make_value(self, kind: 'Enum_TLVType', value: 'Any') -> 'bytes':
        """Write the value of a type/length/value field.

        Args:
            kind: Type of the field.
            value: The octets of the value, the Capabilities bits, or the
                Address or IP Prefix entries.

        Returns:
            Octets of the value.

        Raises:
            ProtocolError: If ``value`` is none ``kind`` takes.

        """
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if kind == Enum_TLVType.Capabilities:
            return self._make_uint(value, bits=32, name='Capabilities').to_bytes(4, 'big')
        if kind == Enum_TLVType.Address:
            octets = len(value).to_bytes(4, 'big')
            for entry in value:
                protocol, address = bytes(entry.protocol), bytes(entry.address)
                octets += (self._make_uint(entry.protocol_type, bits=8, name='Address protocol type')
                           .to_bytes(1, 'big')
                           + self._make_uint(len(protocol), bits=8, name='Address protocol length')
                           .to_bytes(1, 'big') + protocol
                           + self._make_uint(len(address), bits=16, name='Address length')
                           .to_bytes(2, 'big') + address)
            return octets
        if kind == Enum_TLVType.IP_Prefix:
            return b''.join(ipaddress.IPv4Address(entry.network).packed
                            + self._make_uint(entry.mask, bits=8, name='IP Prefix mask').to_bytes(1, 'big')
                            for entry in value)
        raise ProtocolError(f'{self.alias}: {kind.name} takes the octets of its value, not {value!r}')

    @staticmethod
    def _read_addresses(value: 'bytes') -> 'Optional[tuple[Data_Address, ...]]':
        """Read the entries of an Address field.

        Args:
            value: Octets of the field.

        Returns:
            The entries, or :data:`None` where they do not fill the field exactly
            as its count gives them.

        """
        if len(value) < 4:
            return None
        entries = []
        offset = 4
        for _ in range(int.from_bytes(value[:4], 'big')):
            if offset + 2 > len(value):
                return None
            end = offset + 2 + value[offset + 1]
            if end + 2 > len(value):
                return None
            stop = end + 2 + int.from_bytes(value[end:end + 2], 'big')
            if stop > len(value):
                return None
            entries.append(Data_Address(protocol_type=value[offset], protocol=value[offset + 2:end],
                                        address=value[end + 2:stop]))
            offset = stop
        return tuple(entries) if offset == len(value) else None
