# -*- coding: utf-8 -*-
"""NTPControl - NTP Control Message
======================================

.. module:: pcapkit.protocols.application.ntp_control.protocol

:mod:`pcapkit.protocols.application.ntp_control.protocol` holds
:class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`, the
extractor for the NTP control messages of Mode 6 (:rfc:`9327`), a member of the
family :class:`~pcapkit.protocols.application.ntp.protocol.NTP` gives. A control
message is laid out as below, and its data, padding and authenticator follow it.

.. table::

   ====== ===== ============================ ===========================
   Octets Bits  Name                         Description
   ====== ===== ============================ ===========================
   0          0 ``ntp.leap``                 Leap Indicator
   ------ ----- ---------------------------- ---------------------------
   0          2 ``ntp.version``              Version Number
   ------ ----- ---------------------------- ---------------------------
   0          5 ``ntp.mode``                 Mode, 6
   ------ ----- ---------------------------- ---------------------------
   1          8 ``ntp.response``             Response Bit
   ------ ----- ---------------------------- ---------------------------
   1          9 ``ntp.error``                Error Bit
   ------ ----- ---------------------------- ---------------------------
   1         10 ``ntp.more``                 More Bit
   ------ ----- ---------------------------- ---------------------------
   1         11 ``ntp.opcode``               Opcode
   ------ ----- ---------------------------- ---------------------------
   2         16 ``ntp.sequence``             Sequence Number
   ------ ----- ---------------------------- ---------------------------
   4         32 ``ntp.status``               Status
   ------ ----- ---------------------------- ---------------------------
   6         48 ``ntp.association_id``       Association ID
   ------ ----- ---------------------------- ---------------------------
   8         64 ``ntp.offset``               Offset
   ------ ----- ---------------------------- ---------------------------
   10        80 ``ntp.count``                Count
   ====== ===== ============================ ===========================

.. versionadded:: 1.11.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.ntp.control_opcode import ControlOpcode as Enum_ControlOpcode
from pcapkit.const.ntp.leap_indicator import LeapIndicator as Enum_LeapIndicator
from pcapkit.const.ntp.mode import Mode as Enum_Mode
from pcapkit.corekit.schema.padding import check_padding
from pcapkit.corekit.schema.short_read import cut_on_its_own
from pcapkit.protocols.application.ntp.const import (_NTP_MIMIC, NTP_CONTROL_ALIGN,
                                                     NTP_CONTROL_DATA_MAX,
                                                     NTP_CONTROL_HEADER_LENGTH, NTP_CONTROL_MODE,
                                                     NTP_CONTROL_RESERVED_OPCODES,
                                                     NTP_WIRESHARK_AUTH_OPCODES,
                                                     NTP_WIRESHARK_CONTROL_ALIGN)
from pcapkit.protocols.application.ntp.protocol import NTP
from pcapkit.protocols.application.ntp_control.data import NTPControl as Data_NTPControl
from pcapkit.protocols.application.ntp_control.schema import NTPControl as Schema_NTPControl
from pcapkit.utilities import config
from pcapkit.utilities.conformance import engine_verdict, nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Optional

    from typing_extensions import Literal

    from pcapkit.protocols.application.ntp_control.schema import Flags as Schema_Flags

__all__ = ['NTPControl']


class NTPControl(NTP[Data_NTPControl, Schema_NTPControl],
                 data=Data_NTPControl, schema=Schema_NTPControl):
    """This class implements the NTP control messages of the Network Time Protocol.

    A control message is one of Mode 6, of NTPv2, NTPv3 or NTPv4 as an NTP message
    is; each other Version Number names another layout, so it is refused, as is
    another Mode. Its Count octets of data follow the header, then zeros to a
    four-octet boundary, and an authenticator of a Key Identifier and a digest
    (:rfc:`9327#section-2`). Without an authenticator, the octets after the data
    are padding, up to that boundary.

    A message that breaks one of these format and value rules warns on a parse and
    is refused on a construction, as :ref:`rfc-conformance` has it
    (:issue:`3234`); :data:`~pcapkit.utilities.config.MIMIC` swaps each for the
    engine it names, as the Mimic Mode table of the NTP page says: a Leap Indicator
    that is not zero, a reserved Opcode, 0 or 13 to 30, a Count of more than 468
    octets, or padding that is not zeros. At ``wireshark`` the padding before an
    authenticator reaches an eight-octet boundary from the first octet in a
    request, or in a response of data to an Opcode of 8 to 12, as
    ``dissect_ntp_ctrl`` reads it.

    .. versionadded:: 1.11.0

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Octets of the message :meth:`read` read, its header and what follows it.
    _length = NTP_CONTROL_HEADER_LENGTH  # type: int

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["NTP Control Message"]':
        """Name of current protocol."""
        return 'NTP Control Message'

    @property
    def alias(self) -> 'Literal["NTP Control Message"]':
        """Acronym of current protocol, as :rfc:`9327#section-2` names it.

        .. versionchanged:: 1.12.0

           Was ``'NTP Control'`` (:issue:`3719`).

        """
        return 'NTP Control Message'

    @property
    def length(self) -> 'int':
        """Length of the message, its header and the octets after it."""
        return self._length

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["NTPControl"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's own name.

        """
        return ('NTPControl',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_NTPControl':  # pylint: disable=unused-argument
        """Read an NTP control message.

        Structure of an NTP control message header [:rfc:`9327#section-2`]:

        .. code-block:: text

            0                   1                   2                   3
            0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |LI | VN  |Mode |R|E|M| OpCode  |       Sequence Number         |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            Status             |       Association ID          |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
           |            Offset             |            Count              |
           +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the Version Number is not 2, 3 or 4, the Mode is not
                6, or the message runs short of its Count or of a Key Identifier;
                or, on a construction, if it breaks a format or value rule the
                class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule and field, unless
                :data:`~pcapkit.utilities.config.MIMIC` names an engine reading
                it silently.

        """
        schema = self.__header__

        version, mode = schema.flags['vn'], schema.flags['mode']
        self._read_version(version)
        if mode != NTP_CONTROL_MODE:
            raise ProtocolError(f'{self.alias}: invalid mode: {mode}, not the 6 of a control message')
        leap = Enum_LeapIndicator.get(schema.flags['li'])
        if leap != Enum_LeapIndicator.No_Warning:
            nonconforming(f'{self.alias}: invalid leap indicator: {int(leap)}, not 0 in a control message',
                          mimic=engine_verdict(_NTP_MIMIC, 'control'))
        control = schema.control
        if control['opcode'] in NTP_CONTROL_RESERVED_OPCODES and not cut_on_its_own(schema, 'control'):
            nonconforming(f'{self.alias}: invalid opcode: {control["opcode"]}, which is reserved',
                          mimic=engine_verdict(_NTP_MIMIC, 'control'))

        count = schema.count
        trailer = schema.trailer
        if count > len(trailer) and not cut_on_its_own(schema, 'count'):
            raise ProtocolError(f'{self.alias}: invalid count: {count} runs past the '
                                f'{len(trailer)} octets after the header')
        if count > NTP_CONTROL_DATA_MAX:
            nonconforming(f'{self.alias}: invalid count: {count}, more than {NTP_CONTROL_DATA_MAX} octets',
                          mimic=engine_verdict(_NTP_MIMIC, 'control'))
        rest = trailer[count:]
        padding = rest[:self._pad_length(count, response=bool(control['response']), opcode=control['opcode'])]
        check_padding(padding, name=self.alias, verdict=engine_verdict(_NTP_MIMIC, 'control'))

        ntp = Data_NTPControl(
            leap=leap,
            version=version,
            mode=Enum_Mode.get(mode),
            response=bool(control['response']),
            error=bool(control['error']),
            more=bool(control['more']),
            opcode=Enum_ControlOpcode.get(control['opcode']),
            sequence=schema.sequence,
            status=schema.status,
            association_id=schema.association_id,
            offset=schema.offset,
            count=count,
            data=trailer[:count],
            padding=padding,
        )
        ntp.__update__(self._read_mac(rest[len(padding):]))
        self._length = NTP_CONTROL_HEADER_LENGTH + len(trailer)
        return ntp

    def make(self, *,
             leap: 'Enum_LeapIndicator | int' = Enum_LeapIndicator.No_Warning,
             version: 'int' = 4,
             mode: 'Enum_Mode | int' = Enum_Mode.NTP_Control_Message,
             response: 'bool' = False,
             error: 'bool' = False,
             more: 'bool' = False,
             opcode: 'Enum_ControlOpcode | int' = Enum_ControlOpcode.Read_Status,
             sequence: 'int' = 0,
             status: 'int' = 0,
             association_id: 'int' = 0,
             offset: 'int' = 0,
             count: 'Optional[int]' = None,
             data: 'Optional[bytes]' = None,
             padding: 'Optional[bytes]' = None,
             key_id: 'Optional[int]' = None,
             digest: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_NTPControl':
        """Make (construct) packet data.

        Args:
            leap: Leap Indicator.
            version: Version Number, 2, 3 or 4.
            mode: Mode, 6.
            response: Response bit.
            error: Error bit.
            more: More bit.
            opcode: Opcode, read status by default.
            sequence: Sequence Number.
            status: Status.
            association_id: Association ID.
            offset: Offset.
            count: Count, the octets of ``data`` by default.
            data: Data.
            padding: Padding, after the data to a four-octet boundary, or, where
                :data:`~pcapkit.utilities.config.MIMIC` is ``wireshark``, an
                eight-octet one from the first octet in a message it reads an
                authenticator of; zeros, where an authenticator follows, by
                default.
            key_id: Key Identifier of the authenticator, which is carried only
                with one.
            digest: Message Digest, empty by default.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not dissected, a value does not fit
                its field, or the padding is longer than the octets to the
                boundary or, before an authenticator, shorter, which would not
                read back as made. On a construction, :meth:`read` then refuses
                those breaking a format or value rule.

        """
        version_ = self._make_version(version)
        flags = {
            'li': int(self._make_index(leap, Enum_LeapIndicator, bits=2, name='leap indicator', alias=self.alias)),
            'vn': version_,
            'mode': self._make_mode(mode),
        }  # type: Schema_Flags
        data_ = self._make_bytes(data, name='data')
        count_ = len(data_) if count is None else self._make_uint(count, bits=16, name='count', alias=self.alias)
        mac = self._make_mac(key_id, digest)
        opcode_ = int(self._make_index(opcode, Enum_ControlOpcode, bits=5, name='opcode', alias=self.alias))
        pad = self._pad_length(count_, response=bool(response), opcode=opcode_)
        padding_ = self._make_bytes(bytes(pad if mac else 0) if padding is None else padding, name='padding')
        if len(padding_) > pad or (mac and len(padding_) != pad):
            raise ProtocolError(f'{self.alias}: invalid padding: {len(padding_)} octets, where {pad} '
                                'reach the boundary')

        return Schema_NTPControl(
            flags=flags,
            control={
                'response': self._make_uint(bool(response), bits=1, name='response bit', alias=self.alias),
                'error': self._make_uint(bool(error), bits=1, name='error bit', alias=self.alias),
                'more': self._make_uint(bool(more), bits=1, name='more bit', alias=self.alias),
                'opcode': opcode_,
            },
            sequence=self._make_uint(sequence, bits=16, name='sequence', alias=self.alias),
            status=self._make_uint(status, bits=16, name='status', alias=self.alias),
            association_id=self._make_uint(association_id, bits=16, name='association ID', alias=self.alias),
            offset=self._make_uint(offset, bits=16, name='offset', alias=self.alias),
            count=count_,
            trailer=data_ + padding_ + mac,
        )

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, a control message header's."""
        return NTP_CONTROL_HEADER_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_NTPControl') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'leap': data.leap,
            'version': data.version,
            'mode': data.mode,
            'response': data.response,
            'error': data.error,
            'more': data.more,
            'opcode': data.opcode,
            'sequence': data.sequence,
            'status': data.status,
            'association_id': data.association_id,
            'offset': data.offset,
            'count': data.count,
            'data': data.data,
            'padding': data.padding,
            'key_id': data.get('key_id'),
            'digest': data.get('digest'),
        }

    @staticmethod
    def _pad_length(count: 'int', *, response: 'bool', opcode: 'int') -> 'int':
        """The octets of padding before an authenticator.

        Args:
            count: Count of the message.
            response: Its Response bit.
            opcode: Its Opcode.

        Returns:
            The octets from the data's end to a four-octet boundary
            (:rfc:`9327#section-2`); where
            :data:`~pcapkit.utilities.config.MIMIC` is ``wireshark``, to an
            eight-octet boundary from the first octet, as ``dissect_ntp_ctrl``
            pads where it reads an authenticator: in a request, or in a response
            of data to an Opcode of
            :data:`~pcapkit.protocols.application.ntp.const.NTP_WIRESHARK_AUTH_OPCODES`.

        """
        if config.MIMIC == 'wireshark' and (not response or (count and opcode in NTP_WIRESHARK_AUTH_OPCODES)):
            return -(NTP_CONTROL_HEADER_LENGTH + count) % NTP_WIRESHARK_CONTROL_ALIGN
        return -count % NTP_CONTROL_ALIGN
