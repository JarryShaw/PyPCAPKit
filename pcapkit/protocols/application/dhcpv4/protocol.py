# -*- coding: utf-8 -*-
"""DHCPv4 - Dynamic Host Configuration Protocol
==================================================

.. module:: pcapkit.protocols.application.dhcpv4.protocol

:mod:`pcapkit.protocols.application.dhcpv4.protocol` holds
:class:`~pcapkit.protocols.application.dhcpv4.protocol.DHCPv4`, the extractor for
Dynamic Host Configuration Protocol (DHCP) messages [:rfc:`2131`], laid out as
:mod:`~pcapkit.protocols.application.dhcp.protocol` gives. Its last field,
``options``, opens with the magic cookie, and the ``sname`` and ``file`` fields
hold options too where the Option Overload option says so
(:rfc:`2131#section-4.1`).

.. versionadded:: 1.10.0

"""
import collections
import collections.abc
from typing import TYPE_CHECKING

from pcapkit.const.arp.hardware import Hardware as Enum_Hardware
from pcapkit.const.dhcp.opcode import Opcode as Enum_Opcode
from pcapkit.const.dhcp.option import Option as Enum_Option
from pcapkit.protocols.application.dhcp.const import FILE_LENGTH, MAGIC_COOKIE, SNAME_LENGTH
from pcapkit.protocols.application.dhcp.data import MessageType as Data_MessageType
from pcapkit.protocols.application.dhcp.data import OverloadedField as Data_OverloadedField
from pcapkit.protocols.application.dhcp.protocol import DHCP
from pcapkit.protocols.application.dhcp.schema import DHCP as Schema_DHCP
from pcapkit.protocols.application.dhcpv4.data import DHCPv4 as Data_DHCPv4
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any, Iterable, Mapping, Optional

    from typing_extensions import Literal

    from pcapkit.const.dhcp.message_type import MessageType as Enum_MessageType
    from pcapkit.protocols.application.dhcp.data import Option as Data_Option
    from pcapkit.protocols.application.dhcp.data import SplitOption as Data_SplitOption
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['DHCPv4']


# NOTE: ``schema`` is restated: with no such module in this package,
# ProtocolBase.__init_subclass__ would bind Raw's, as C_Tag notes.
class DHCPv4(DHCP[Data_DHCPv4, Schema_DHCP], schema=Schema_DHCP, data=Data_DHCPv4):
    """This class implements the Dynamic Host Configuration Protocol.

    A message is a DHCP one where its options carry the DHCP Message Type option
    (:rfc:`2131#section-3`), so this class refuses one without it, on both paths;
    :class:`~pcapkit.protocols.application.bootp.protocol.BOOTP` reads it. Its
    options decode as :class:`~pcapkit.protocols.application.dhcp.protocol.DHCP`
    gives, in the ``options`` field, then in the ``file`` and ``sname`` fields
    the Option Overload option there overloads, in that order, which is also
    the order an option carried more than once has its instances concatenated
    in (:rfc:`3396#section-7`).

    .. versionadded:: 1.10.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Dynamic Host Configuration Protocol"]':
        """Name of current protocol."""
        return 'Dynamic Host Configuration Protocol'

    @property
    def alias(self) -> 'Literal["DHCPv4"]':
        """Acronym of current protocol, as :rfc:`8415#section-4.2` names it.

        .. versionchanged:: 1.12.0

           Was ``'DHCP'``, the family's name (:issue:`3719`).

        """
        return 'DHCPv4'

    @property
    def message_type(self) -> 'Optional[Enum_MessageType]':
        """DHCP message type, or :obj:`None` where its option keeps its octets."""
        areas = [self._info.options]  # type: list[Iterable[Data_Option | Data_SplitOption]]
        areas.extend(field.options for field in (self._info.file, self._info.sname)
                     if isinstance(field, Data_OverloadedField))
        areas.append(self._info.split_options)
        for area in areas:
            for option in area:
                if option.code == Enum_Option.DHCP_Msg_Type and isinstance(option.data, Data_MessageType):
                    return option.data.type
        return None

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["DHCP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name:
            :rfc:`2131` names it plain ``DHCP``, as :rfc:`792` names ICMPv4's.

        """
        return ('DHCP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DHCPv4':  # pylint: disable=unused-argument
        """Read Dynamic Host Configuration Protocol.

        Structure of a DHCP message [:rfc:`2131#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +---------------+---------------+---------------+---------------+
           |     op (1)    |   htype (1)   |   hlen (1)    |   hops (1)    |
           +---------------+---------------+---------------+---------------+
           |                            xid (4)                            |
           +-------------------------------+-------------------------------+
           |           secs (2)            |           flags (2)           |
           +-------------------------------+-------------------------------+
           |                          ciaddr  (4)                          |
           +---------------------------------------------------------------+
           |                          yiaddr  (4)                          |
           +---------------------------------------------------------------+
           |                          siaddr  (4)                          |
           +---------------------------------------------------------------+
           |                          giaddr  (4)                          |
           +---------------------------------------------------------------+
           |                          chaddr  (16)                         |
           +---------------------------------------------------------------+
           |                          sname   (64)                         |
           +---------------------------------------------------------------+
           |                          file    (128)                        |
           +---------------------------------------------------------------+
           |                          options (variable)                   |
           +---------------------------------------------------------------+

        An option that runs past its field, as a capture cut leaves one, keeps
        its octets as the field's padding, and the options field records the cut
        as its header schema would. An option carried more than once is cut
        short where one of its instances runs past its field, so it keeps its
        octets, as one carried once does.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If no magic cookie opens the options field, or the
                options carry no DHCP Message Type option whole before any option
                runs past its field; or, on a construction, if a Domain Search
                name has a compression pointer to no prior offset or is over
                255 octets, as :meth:`DHCP._check_dhcp_name
                <pcapkit.protocols.application.dhcp.protocol.DHCP._check_dhcp_name>`
                refuses it.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, a Domain Search name
                has a compression pointer to no prior offset
                (:rfc:`1035#section-4.1.4`) or is over 255 octets
                (:rfc:`1035#section-2.3.4`), once per name for each, as
                :meth:`DHCP._check_dhcp_name
                <pcapkit.protocols.application.dhcp.protocol.DHCP._check_dhcp_name>`
                reports it.

        """
        schema = self.__header__
        header = self._read_dhcp_header()
        area = schema.options
        if area[:len(MAGIC_COOKIE)] != MAGIC_COOKIE:
            raise ProtocolError(f'{self.alias}: invalid format: no magic cookie opens the options field')
        if self._classify(bytes(44) + schema.sname + schema.file + area) is not DHCPv4:
            raise ProtocolError(f'{self.alias}: invalid format: no DHCP Message Type option')
        entries, padding, overrun = self._read_dhcp_area(area)
        cut = [padding[0]] if overrun else []

        overloaded = {}  # type: dict[int, Any]
        for start, _ in self._overloaded_fields(entries):
            field = schema.file if start == 108 else schema.sname
            inner, end, overrun = self._split_options(field)
            overloaded[start] = (inner, field[end:])
            if overrun:
                cut.append(field[end])
        areas = (entries, *(inner for inner, _ in overloaded.values()))
        counts = self._count_options(*areas) + collections.Counter(cut)

        fields = {}  # type: dict[str, Any]
        for name, start, field in (('file', 108, schema.file), ('sname', 44, schema.sname)):
            if start in overloaded:
                inner, rest = overloaded[start]
                fields[name] = Data_OverloadedField(options=self._read_dhcp_options(inner, counts), padding=rest)
            else:
                fields[name] = field.rstrip(b'\x00')

        dhcp = Data_DHCPv4(
            **header,
            sname=fields['sname'],
            file=fields['file'],
            magic_cookie=MAGIC_COOKIE,
            options=self._read_dhcp_options(entries, counts),
            padding=padding,
            split_options=self._read_dhcp_split(areas, counts, cut),
        )
        rest = (len(self._data) if length is None else length) - self._length
        return self._decode_next_layer(dhcp, -1, max(rest, 0))

    def make(self, *,
             op: 'Enum_Opcode | int' = Enum_Opcode.BOOTREQUEST,
             htype: 'Enum_Hardware | int' = Enum_Hardware.Ethernet,
             hlen: 'Optional[int]' = None,
             hops: 'int' = 0,
             xid: 'int' = 0,
             secs: 'int' = 0,
             flags: 'Mapping[str, Any] | int' = 0,
             ciaddr: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104
             yiaddr: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104
             siaddr: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104
             giaddr: 'IPv4Address | str | bytes | int' = '0.0.0.0',  # nosec: B104
             chaddr: 'str | bytes' = b'',
             chaddr_padding: 'Optional[bytes]' = None,
             sname: 'bytes | Mapping[str, Any]' = b'',
             file: 'bytes | Mapping[str, Any]' = b'',
             options: 'Iterable[Mapping[str, Any]]' = (),
             padding: 'bytes' = b'',
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_DHCP':
        """Make (construct) packet data.

        Args:
            op: Message op code.
            htype: Hardware address type.
            hlen: Hardware address length; that of ``chaddr`` if :obj:`None`.
            hops: Hops.
            xid: Transaction ID.
            secs: Seconds elapsed since the client began.
            flags: Flags, as their data model or a mapping of its keys, or the
                two octets as an integer.
            ciaddr: Client IP address.
            yiaddr: Your (client) IP address.
            siaddr: Next server IP address.
            giaddr: Relay agent IP address.
            chaddr: Client hardware address: a MAC address for an Ethernet or
                IEEE 802 type, or its octets.
            chaddr_padding: Octets of ``chaddr`` after the address; zeros filling
                the field if :obj:`None`.
            sname: Server host name, which NULs fill out, or the options it
                holds, as :class:`~pcapkit.protocols.application.dhcp.data.OverloadedField`
                holds them.
            file: Boot file name, which NULs fill out, or the options it holds,
                likewise.
            options: Options, each a mapping as
                :class:`~pcapkit.protocols.application.dhcp.data.Option` holds it,
                written after the magic cookie.
            padding: Octets after the End option, or with none, the option the
                field ends inside.
            payload: Octets after the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If a field does not fit its width; if an option is
                malformed, or given as fields where the options, ``file`` and
                ``sname`` hold its code more than once (:rfc:`3396#section-7`);
                if ``sname`` or ``file`` holds options where the Option Overload
                option does not say so, or text where it does; or if the
                options carry no DHCP Message Type option.
            UnexpectedKeyword: If an option holds a key its builder does not
                take (:issue:`3572`, :issue:`3600`), or ``sname`` or ``file`` is
                a mapping holding a key besides ``options`` and ``padding``
                (:issue:`3600`).

        """
        header = self._make_dhcp_header(op=op, htype=htype, hlen=hlen, hops=hops, xid=xid, secs=secs, flags=flags,
                                        ciaddr=ciaddr, yiaddr=yiaddr, siaddr=siaddr, giaddr=giaddr,
                                        chaddr=chaddr, chaddr_padding=chaddr_padding)
        areas = {}  # type: dict[str, tuple[tuple[Any, ...], Any]]
        for name, value in zip(('sname', 'file'), (sname, file)):
            if isinstance(value, collections.abc.Mapping):
                with self._read_fields(value, self._make_dhcp_options, name=f'[{name}]',
                                       model=Data_OverloadedField) as fields:
                    areas[name] = tuple(fields.get('options', ())), fields.get('padding', b'')
        held = {name: area[0] for name, area in areas.items()}
        options = tuple(options)
        aggregate = options + tuple(item for items in held.values() for item in items)
        area = MAGIC_COOKIE + self._make_dhcp_options(options, padding, aggregate=aggregate)
        entries, _, _ = self._split_options(area[len(MAGIC_COOKIE):])
        expected = {start for start, _ in self._overloaded_fields(entries)}

        made = {}  # type: dict[str, bytes]
        for name, start, value, size, text in (('sname', 44, sname, SNAME_LENGTH, 'server host name'),
                                                ('file', 108, file, FILE_LENGTH, 'boot file name')):
            if isinstance(value, collections.abc.Mapping) != (start in expected):
                raise ProtocolError(f'{self.alias}: invalid {name}: it holds options exactly where '
                                    'the Option Overload option says so')
            if isinstance(value, collections.abc.Mapping):
                made[name] = self._make_dhcp_options(held[name], areas[name][1], size=size, aggregate=aggregate)
            else:
                made[name] = self._make_dhcp_field(value, size=size, name=text)

        if self._classify(bytes(44) + made['sname'] + made['file'] + area) is not DHCPv4:
            raise ProtocolError(f'{self.alias}: no DHCP Message Type option; build BOOTP for a message without one')
        return Schema_DHCP(
            **header,
            sname=made['sname'],
            file=made['file'],
            options=area,
            payload=payload,
        )

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_DHCPv4') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        .. versionchanged:: 1.13.0

           An ``hlen`` absent from ``data`` is left for :meth:`make` to compute
           (:issue:`4084`).

        """
        return {
            'op': data.op,
            'htype': data.htype,
            'hlen': data.get('hlen'),
            'hops': data.hops,
            'xid': data.xid,
            'secs': data.secs,
            'flags': data.flags,
            'ciaddr': data.ciaddr,
            'yiaddr': data.yiaddr,
            'siaddr': data.siaddr,
            'giaddr': data.giaddr,
            'chaddr': data.chaddr,
            'chaddr_padding': data.chaddr_padding,
            'sname': data.sname,
            'file': data.file,
            'options': data.options,
            'padding': data.padding,
            'payload': cls._make_payload(data),
        }
