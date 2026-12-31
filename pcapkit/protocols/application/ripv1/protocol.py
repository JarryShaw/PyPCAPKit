# -*- coding: utf-8 -*-
"""RIPv1 - Routing Information Protocol
==========================================

.. module:: pcapkit.protocols.application.ripv1.protocol

:mod:`pcapkit.protocols.application.ripv1.protocol` holds
:class:`~pcapkit.protocols.application.ripv1.protocol.RIPv1`, the extractor for
the Routing Information Protocol (RIP) [:rfc:`1058`], RIPv1 as :rfc:`1923` names
it. Its message (:rfc:`1058#section-3.1`) is laid out as below:

.. table::

   ====== ====== ======================== =========================================
   Octets Bits   Name                     Description
   ====== ====== ======================== =========================================
   0           0 ``rip.command``          Command
   ------ ------ ------------------------ -----------------------------------------
   1           8 ``rip.version``          Version, ``1``, or one over ``2``
                                          (:rfc:`1058#section-3.4`)
   ------ ------ ------------------------ -----------------------------------------
   2          16 ``rip.reserved``         Must be zero
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.trigger``          Triggered Response and Acknowledgement
                                          header (:rfc:`1582` Section 3)
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.update_request``   Update Request header (:rfc:`2091`)
   ------ ------ ------------------------ -----------------------------------------
   4          32 ``rip.update``           Update Response and Acknowledge header
                                          (:rfc:`2091`)
   ------ ------ ------------------------ -----------------------------------------
   4, 8   32, 64 ``rip.entries``          Entries, 20 octets each
   ====== ====== ======================== =========================================

At most one of the three headers is present, as the Command gives. A version over
2 is read as version 1, the must-be-zero fields of :rfc:`1058` ignored and kept as
captured, as :rfc:`1058#section-3.4` has it read. Each entry
(:rfc:`1058#section-3.1`) is laid out as below; one of a family other than IP
(``2``) and Unspecified (``0``) is kept as its Address Family Identifier and the 18
octets after it, as :class:`~pcapkit.protocols.application.ripv1.data.OtherEntry`.

.. table::

   ====== ===== ================================ =======================================
   Octets Bits  Name                             Description
   ====== ===== ================================ =======================================
   0          0 ``rip.entries[i].afi``           Address Family Identifier
   ------ ----- -------------------------------- ---------------------------------------
   2         16 ``rip.entries[i].reserved_1``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   4         32 ``rip.entries[i].address``       IPv4 address
   ------ ----- -------------------------------- ---------------------------------------
   8         64 ``rip.entries[i].reserved_2``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   12        96 ``rip.entries[i].reserved_3``    Must be zero
   ------ ----- -------------------------------- ---------------------------------------
   16       128 ``rip.entries[i].metric``        Metric
   ====== ===== ================================ =======================================

.. versionadded:: 1.13.0

"""
from ipaddress import IPv4Address
from typing import TYPE_CHECKING

from pcapkit.const.rip.address_family import AddressFamily as Enum_AddressFamily
from pcapkit.const.rip.command import Command as Enum_Command
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.application.rip.const import (RIP_ENTRY_COMMANDS, RIP_ENTRY_LENGTH,
                                                     RIP_HEADER_LENGTH, RIP_HEADER_ONLY_COMMANDS,
                                                     RIP_INFINITY, RIP_IP_FAMILIES,
                                                     RIP_LATER_VERSIONS, RIP_RESPONSE_COMMANDS)
from pcapkit.protocols.application.rip.mimic import MIMIC_RULES
from pcapkit.protocols.application.rip.protocol import RIP
from pcapkit.protocols.application.ripv1.data import Entry as Data_Entry
from pcapkit.protocols.application.ripv1.data import OtherEntry as Data_OtherEntry
from pcapkit.protocols.application.ripv1.data import RIPv1 as Data_RIPv1
from pcapkit.protocols.application.ripv1.schema import Entry as Schema_Entry
from pcapkit.protocols.application.ripv1.schema import RIPv1 as Schema_RIPv1
from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Mapping, Optional

    from pcapkit.protocols.application.rip.data import Trigger as Data_Trigger
    from pcapkit.protocols.application.rip.data import Update as Data_Update
    from pcapkit.protocols.application.rip.data import UpdateRequest as Data_UpdateRequest
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['RIPv1']


class RIPv1(RIP[Data_RIPv1, Schema_RIPv1],
            schema=Schema_RIPv1, data=Data_RIPv1):
    """This class implements the Routing Information Protocol of :rfc:`1058`.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where its Version is ``0``, which :rfc:`1058#section-3.4` has ignored, or
      ``2``, RIPv2's;
    * where, inside a frame, its octets on the wire end inside its headers, or,
      for a command carrying entries, inside an entry;
    * where an update header's Version is not ``1``, as :rfc:`2091` Section 5.1
      has the message discarded.

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule:

    * in a message of version 1, a must-be-zero field of the header or of an entry
      of the IP or the Unspecified family that is not zero, as
      :rfc:`1058#section-3.4` has the message ignored;
    * a response's entry of the IP family whose metric is outside ``1..16``
      (:rfc:`1058#section-3.1`);
    * more than 25 entries (:rfc:`1058#section-3.1`);
    * an Update Request whose must-be-zero octets are not zero, or an update
      header whose Flush is neither ``0`` nor ``1`` (:rfc:`2091` Section 5.1);
    * octets past a Triggered Request, a Triggered Acknowledgement, an Update
      Request or an Update Acknowledge, which end with their headers
      (:rfc:`1582` Section 3, :rfc:`2091` Section 5), kept as the payload.

    A message of a version over 2 is read as one of version 1, as
    :rfc:`1058#section-3.4` has it read, but the must-be-zero fields of :rfc:`1058`
    are ignored: neither checked nor warned of, they are kept as captured, and built
    as given. Those of an :rfc:`2091` header are checked as in version 1.
    The body of a command none of :rfc:`1058`, :rfc:`1582` and :rfc:`2091` gives a
    format, traceon and traceoff among them, is kept as the payload. With
    :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or ``'scapy'``, the
    rules are read and built silently, and at ``'wireshark'`` an entry of a family
    Wireshark flags, or a message it marks malformed, warns; see its
    :ref:`Mimic Mode table <mimic-mode-ripv1>` and the family's
    :ref:`Mimic Mode table <mimic-mode-rip>`.

    """

    #: Octets of the message, its payload left out, as :meth:`read` reads them.
    _length: 'int'

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Routing Information Protocol"]':
        """Name of current protocol."""
        return 'Routing Information Protocol'

    @property
    def alias(self) -> 'Literal["RIPv1"]':
        """Acronym of current protocol, as :rfc:`1923` names it."""
        return 'RIPv1'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return self._length

    @property
    def command(self) -> 'Enum_Command':
        """Command."""
        return self._info.command

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["RIP"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name.

        """
        return ('RIP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_RIPv1':  # pylint: disable=unused-argument
        """Read Routing Information Protocol.

        Structure of RIPv1 message [:rfc:`1058`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |  command (1)  |  version (1)  |      must be zero (2)         |
           +---------------+---------------+-------------------------------+
           | address family identifier (2) |      must be zero (2)         |
           +-------------------------------+-------------------------------+
           |                         IP address (4)                        |
           +---------------------------------------------------------------+
           |                        must be zero (4)                       |
           +---------------------------------------------------------------+
           |                        must be zero (4)                       |
           +---------------------------------------------------------------+
           |                          metric (4)                           |
           +---------------------------------------------------------------+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version is 0 or 2; if, inside a frame, the octets
                on the wire end inside the headers or an entry; or if an update
                header's Version is not 1.

        """
        schema = self.__header__
        version = schema.version
        if not cut_on_its_own(schema, 'version') and version != 1 and version not in RIP_LATER_VERSIONS:
            raise ProtocolError(f'RIPv1: invalid version: {version}')
        # NOTE: RFC 1058 section 3.4 checks its must-be-zero fields in version 1 alone, and
        # has a later version's ignored; an RFC 2091 header's are checked whatever the version.
        checked = version == 1

        command = schema.command
        start = RIP_HEADER_LENGTH + self._extension_length(schema)
        self._check_framing(start, command in RIP_ENTRY_COMMANDS, length)
        extension = self._read_extension(schema)

        held = self._held(schema, 'entries')
        entries = [self._read_entry(item, index, command, held is None or held >= RIP_ENTRY_LENGTH * (index + 1),
                                    checked) for index, item in enumerate(schema.entries)]

        rip = Data_RIPv1(
            command=command,
            version=schema.version,
            reserved=schema.reserved,
            entries=tuple(entries),
        )
        if extension:
            rip.__update__(extension)

        if checked and schema.reserved and self._held(schema, 'reserved') is None:
            report(f'RIPv1: must-be-zero field: {schema.reserved:#06x}',
                   verdict=engine_verdict(MIMIC_RULES.reserved))
        self._check_entries(command, len(entries))
        payload = len(self._get_payload())
        if payload and command in RIP_HEADER_ONLY_COMMANDS:
            report(f'RIPv1: {payload} octet(s) past a command {int(command)} message',
                   verdict=engine_verdict(MIMIC_RULES.payload))

        self._flag_engine(MIMIC_RULES.replay, length)

        self._length = start + RIP_ENTRY_LENGTH * len(entries)
        return self._decode_next_layer(rip, -1, payload)

    def make(self, *,
             command: 'Enum_Command | int' = Enum_Command.Request,
             version: 'int' = 1,
             reserved: 'int' = 0,
             trigger: 'Optional[Data_Trigger | Mapping[str, Any]]' = None,
             update_request: 'Optional[Data_UpdateRequest | Mapping[str, Any]]' = None,
             update: 'Optional[Data_Update | Mapping[str, Any]]' = None,
             entries: 'Iterable[Data_Entry | Data_OtherEntry | Mapping[str, Any]]' = (),
             payload: 'bytes | ProtocolBase | Schema' = b'',
             **kwargs: 'Any') -> 'Schema_RIPv1':
        """Make (construct) packet data.

        Args:
            command: Command.
            version: Version, ``1``, or one over ``2``, whose must-be-zero fields of
                :rfc:`1058` are built as given (:rfc:`1058#section-3.4`).
            reserved: The must-be-zero field after the Version.
            trigger: The header of a Triggered Response or Triggered
                Acknowledgement, its data model or a mapping of its fields; zeros
                where not given.
            update_request: The header of an Update Request, likewise; Version
                ``1`` and zeros where not given.
            update: The header of an Update Response or Update Acknowledge,
                likewise; Version ``1`` and zeros where not given.
            entries: Entries, each its data model or a mapping of the model's
                fields: the Address Family Identifier, ``afi``, and for the IP
                and the Unspecified families ``address``, ``metric`` and the
                must-be-zero fields, which default to ``0``, or ``value`` for
                another.
            payload: Octets past the message.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is 0, 2 or no octet; if a header or
                entries are given for a command that carries none; if an entry is no
                mapping, or holds fields its family does not have; if a field does
                not fit; or if ``command`` (8 bits) or an Address Family Identifier
                (16 bits) is a name, a :obj:`bool`, or a member or code its field
                cannot carry.

        """
        version = self._make_version(version)
        command_ = self._make_index(command, Enum_Command, bits=8, name='command')
        extension = self._make_extension(int(command_), trigger, update_request, update)
        items = [self._make_entry(entry, index) for index, entry in enumerate(self._make_items(entries))]
        if items and int(command_) not in RIP_ENTRY_COMMANDS:
            raise ProtocolError(f'RIPv1: command {int(command_)} carries no entries')
        return Schema_RIPv1(
            command=command_,
            version=version,
            reserved=self._make_uint(reserved, bits=16, name='reserved'),
            trigger=extension['trigger'],
            update_request=extension['update_request'],
            update=extension['update'],
            entries=items,
            payload=payload,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {}

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_RIPv1') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction: those
            :attr:`__rebuild_aliases__` derives, and ``version``.

        """
        # NOTE: The version reads the cut record, which no entry of the table can (#2880, #4407).
        return {**super()._make_data(data), 'version': cls._rebuilt_version(data, 1)}

    def _read_entry(self, entry: 'Schema_Entry', index: 'int', command: 'int',
                    whole: 'bool', checked: 'bool') -> 'Data_Entry | Data_OtherEntry':
        """Read an entry, and check it where the data holds all of it.

        Args:
            entry: The entry just parsed.
            index: Its index.
            command: Its message's command.
            whole: Whether the data holds all of it.
            checked: Whether its must-be-zero fields are checked, as in a message
                of version 1 alone (:rfc:`1058#section-3.4`).

        Returns:
            Its data model.

        Warns:
            ProtocolWarning: Where an entry of the IP or the Unspecified family has
                a must-be-zero field that is not zero, where ``checked``
                (:rfc:`1058#section-3.4`), or, in a response, an IP entry's metric
                is outside ``1..16`` (:rfc:`1058#section-3.1`).

        """
        if entry.afi not in RIP_IP_FAMILIES:
            return Data_OtherEntry(afi=entry.afi, value=entry.value)
        if whole and checked:
            for name in ('reserved_1', 'reserved_2', 'reserved_3'):
                if getattr(entry, name):
                    report(f'RIPv1: entry {index}: must-be-zero field {name}: {getattr(entry, name)}',
                           verdict=engine_verdict(MIMIC_RULES.entry_reserved))
        if whole and command in RIP_RESPONSE_COMMANDS and entry.afi == 2 and not 1 <= entry.metric <= RIP_INFINITY:
            report(f'RIPv1: entry {index}: invalid metric: {entry.metric}',
                   verdict=engine_verdict(MIMIC_RULES.metric))
        return Data_Entry(
            afi=entry.afi,
            reserved_1=entry.reserved_1,
            address=entry.address,
            reserved_2=entry.reserved_2,
            reserved_3=entry.reserved_3,
            metric=entry.metric,
        )

    def _make_entry(self, entry: 'Any', index: 'int') -> 'Schema_Entry':
        """Make an entry.

        Args:
            entry: Its data model, or a mapping of the model's fields.
            index: Its index, for the error message.

        Returns:
            Its schema.

        Raises:
            ProtocolError: If ``entry`` is no mapping, holds fields its family does
                not have, or a field does not fit.

        """
        name = f'entry {index}'
        if not hasattr(entry, 'get'):
            raise ProtocolError(f'RIPv1: invalid {name}: {entry!r}')
        afi = self._make_index(entry.get('afi', 2), Enum_AddressFamily, bits=16, name=f'{name} address family')
        if int(afi) not in RIP_IP_FAMILIES:
            given = self._make_mapping(entry, name, {'afi': afi, 'value': bytes(RIP_ENTRY_LENGTH - 2)})
            return Schema_Entry(afi=afi, value=self._make_octets(given['value'], size=RIP_ENTRY_LENGTH - 2,
                                                                 name=f'{name} value'))
        given = self._make_mapping(entry, name, {'afi': afi, 'reserved_1': 0, 'address': '0.0.0.0',  # nosec: B104
                                                 'reserved_2': 0, 'reserved_3': 0, 'metric': RIP_INFINITY})
        return Schema_Entry(
            afi=afi,
            reserved_1=self._make_uint(given['reserved_1'], bits=16, name=f'{name} reserved_1'),
            address=self._make_address(given['address'], IPv4Address, f'{name} address'),
            reserved_2=self._make_uint(given['reserved_2'], bits=32, name=f'{name} reserved_2'),
            reserved_3=self._make_uint(given['reserved_3'], bits=32, name=f'{name} reserved_3'),
            metric=self._make_uint(given['metric'], bits=32, name=f'{name} metric'),
        )
