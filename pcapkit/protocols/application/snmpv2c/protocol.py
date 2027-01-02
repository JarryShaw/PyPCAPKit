# -*- coding: utf-8 -*-
"""SNMPv2c - Community-based SNMPv2
======================================

.. module:: pcapkit.protocols.application.snmpv2c.protocol

:mod:`pcapkit.protocols.application.snmpv2c.protocol` holds
:class:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c`, the extractor for
the Community-based SNMPv2 of :rfc:`1901`, which carries the PDUs of :rfc:`3416`
over the transport mappings of :rfc:`3417`. A message is a BER-encoded ``Message``
(:rfc:`1901#section-3`), read as below:

.. list-table::
   :header-rows: 1

   * - Name
     - Description
   * - ``snmp.version``
     - version, ``1``
   * - ``snmp.community``
     - community
   * - ``snmp.pdu``
     - the PDU its ``data`` carries: a
       :class:`~pcapkit.protocols.application.snmp.data.PDU` or, for a
       GetBulkRequest-PDU, a :class:`~pcapkit.protocols.application.snmp.data.BulkPDU`
   * - ``snmp.raw``
     - the message as captured, where its BER encoding is not the one
       :meth:`~pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c.make` writes

It is decoded with the ASN.1 modules :mod:`pcapkit.protocols.application.snmp.asn1`
holds, compiled from those RFCs by |pycrate|_'s ``pycrate_asn1c``, with the BER codec
SNMPv1 uses. The ``data`` that :rfc:`1901#section-3` types ``ANY`` is decoded as
``PDUs``, the one form its note gives it, "PDUs as defined in [4]".

.. versionadded:: 1.12.0

"""
import copy
import threading
from typing import TYPE_CHECKING

from pcapkit.protocols.application.snmp.protocol import SNMP, _unbounded, load_pycrate
from pcapkit.protocols.application.snmpv2c.const import SNMPV2C_VERSION
from pcapkit.protocols.application.snmpv2c.data import SNMPv2c as Data_SNMPv2c
from pcapkit.protocols.application.snmpv2c.mimic import MIMIC_RULES
from pcapkit.protocols.application.snmpv2c.schema import SNMPv2c as Schema_SNMPv2c
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Optional

    from pcapkit.const.snmpv2.error_status import ErrorStatus as Enum_ErrorStatus
    from pcapkit.const.snmpv2.pdu_type import PDUType as Enum_PDUType

__all__ = ['SNMPv2c']

#: The private copy of the vendored ``Message`` that :meth:`SNMPv2c.read` and
#: :meth:`SNMPv2c.make` share; see :func:`_message`. :data:`None` until it is built.
_MESSAGE = None  # type: Any

#: Guards :data:`_MESSAGE`, which is stateful, as SNMPv1's ``_MESSAGE_LOCK`` does.
_MESSAGE_LOCK = threading.Lock()


def _message(module: 'Any') -> 'Any':
    """The private ``Message`` copy, built on first use; call it holding :data:`_MESSAGE_LOCK`.

    Its ``data`` is ``PDUs``, and no bound of its own is checked, so that a value
    past its range is read for :meth:`SNMPv2c.read` to report.

    Args:
        module: :mod:`pcapkit.protocols.application.snmp.asn1._snmp`.

    Returns:
        The copy.

    """
    global _MESSAGE  # pylint: disable=global-statement

    if _MESSAGE is None:
        message = copy.deepcopy(module.COMMUNITY_BASED_SNMPv2.Message)
        pdus = copy.deepcopy(module.SNMPv2_PDU.PDUs)
        pdus._name = 'data'  # pylint: disable=protected-access
        message._cont['data'] = pdus  # pylint: disable=protected-access
        _MESSAGE = _unbounded(message)
    return _MESSAGE


class SNMPv2c(SNMP[Data_SNMPv2c, Schema_SNMPv2c],
              schema=Schema_SNMPv2c, data=Data_SNMPv2c):
    """This class implements the Community-based SNMPv2 of :rfc:`1901`.

    A message is refused, and behind UDP kept as
    :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, where it is not one:

    * where |pycrate|_ is not installed;
    * where it is not a well-formed ``Message``: cut short, or carrying a PDU type
      :rfc:`3416#section-3` does not define, as SNMPv1's Trap-PDU, whose tag it
      marks obsolete;
    * where octets follow it, as a datagram holds one message
      (:rfc:`3417#section-3.1`);
    * where a ``SEQUENCE`` holds more components than :rfc:`3416` gives it, which
      |pycrate|_ reads past;
    * where its ``version`` is not ``1`` (:rfc:`1901#section-3`).

    It is read past, with a :exc:`~pcapkit.utilities.warnings.ProtocolWarning`, and a
    construction is refused, where it breaks a format or value rule
    (:issue:`3234`):

    * an indefinite length, or a constructed encoding of a simple type, where
      :rfc:`3417#section-8` uses only the definite and the primitive forms;
    * a request-id outside ``-2147483648..2147483647``, the range of
      :rfc:`3416#section-3` with its verified erratum 2757, and an error-index,
      non-repeaters or max-repetitions outside ``0..2147483647``, ``max-bindings``;
    * an Integer32 outside the first range, a Counter32, TimeTicks or Unsigned32
      outside ``0..4294967295``, a Counter64 outside ``0..18446744073709551615``,
      a string-value past 65535 octets, or an IpAddress of other than four octets,
      kept as :class:`bytes` (:rfc:`3416#section-3`);
    * an OBJECT IDENTIFIER of more than 128 sub-identifiers, or one past
      ``4294967295`` (:rfc:`3416#section-4.1`).

    With :data:`~pcapkit.utilities.config.MIMIC` at ``'scapy'``, the range, size
    and sub-identifier rules are read and built silently, and the encoding and
    IpAddress rules refused; at ``'wireshark'``, a PDU's request-id or error-index
    and a Counter32, TimeTicks, Counter64 or Unsigned32 that Wireshark decodes, a
    string-value, an IpAddress and an OBJECT IDENTIFIER are read and built
    silently, but a variable binding's name with a sub-identifier past
    ``4294967295``; see the :ref:`Mimic Mode table <mimic-mode-snmpv2c>`.

    A message whose BER encoding is not the one :meth:`make` writes, by a long-form
    length, a non-minimal INTEGER or a form the rules above refuse, keeps its octets
    as ``raw``, which :meth:`make` writes back, so that it rebuilds byte for byte.

    """

    #: :data:`~pcapkit.protocols.application.snmpv2c.mimic.MIMIC_RULES`, as
    #: :attr:`SNMP._mimic <pcapkit.protocols.application.snmp.protocol.SNMP._mimic>`
    #: describes.
    _mimic = MIMIC_RULES

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Community-based Simple Network Management Protocol version 2"]':
        """Name of current protocol."""
        return 'Community-based Simple Network Management Protocol version 2'

    @property
    def length(self) -> 'int':
        """Header length of current protocol, the octets of its message."""
        return len(self.__header__.data)

    @property
    def type(self) -> 'Enum_PDUType':
        """PDU type."""
        return self._info.pdu.type

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["SNMPv2c"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, narrowed to this member's canonical name, as
            :rfc:`3584#section-1.2` names it.

        """
        return ('SNMPv2c',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_SNMPv2c':  # pylint: disable=unused-argument
        """Read Community-based SNMPv2.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the message is not one, as the class lists; or, on a
                construction, if it breaks a format or value rule.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule, once
                per offending field and once per encoding rule, unless
                :data:`~pcapkit.utilities.config.MIMIC` accepts it.
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        """
        if length is None:
            length = len(self)
        data = self.__header__.data

        _, codec, charpy, module = load_pycrate('decoding')
        with _MESSAGE_LOCK:
            spec = _message(module)
            try:
                char = charpy(data)
                spec.from_ber(char)
                trailing = char.len_byte()
                value = spec.get_val()
                canonical = spec.to_ber()
                tlv = codec.decode_all(charpy(data))[0]
                # NOTE: Converted under the lock, as ``get_val()`` hands back the decoder's
                # own containers; the PDU's type is its tag, as pycrate names its alternative.
                pdu = self._read_pdu(value['data'], tlv[4][2][2])
            except Exception as error:
                # NOTE: ``Exception``, as pycrate raises from its own hierarchies (``ASN1Err``,
                # ``CharpyErr``) or ``IndexError`` where the octets end first.
                raise ProtocolError(f'SNMPv2c: malformed message: {error}') from error
        if trailing:
            raise ProtocolError(f'SNMPv2c: {trailing} octet(s) after the message')
        parts = self._read_components(tlv, 3, 'Message')
        leaves = parts[:2] + self._read_pdu_layout(parts[2])
        if value['version'] != SNMPV2C_VERSION:
            raise ProtocolError(f'SNMPv2c: invalid version: {value["version"]}')

        self._check_encoding((tlv,), leaves)
        # NOTE: Each simple type's content octets, for the mimic sites that turn on them;
        # empty where constructed, a form pycrate refuses for an INTEGER.
        contents = [b'' if leaf[1] else data[leaf[4][0] // 8:leaf[4][1] // 8] for leaf in leaves]
        self._check_pdu(pdu, contents[2:])
        snmp = Data_SNMPv2c(
            version=value['version'],
            community=value['community'],
            pdu=pdu,
        )
        if canonical != data:
            snmp.__update__([('raw', data)])
        return snmp

    def make(self, *,
             version: 'int' = SNMPV2C_VERSION,
             community: 'bytes | str' = b'',
             type: 'Optional[Enum_PDUType | int]' = None,  # pylint: disable=redefined-builtin
             request_id: 'Optional[int]' = None,
             error_status: 'Optional[Enum_ErrorStatus | int]' = None,
             error_index: 'Optional[int]' = None,
             non_repeaters: 'Optional[int]' = None,
             max_repetitions: 'Optional[int]' = None,
             variable_bindings: 'Iterable[Any]' = (),
             raw: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_SNMPv2c':
        """Make (construct) packet data.

        ``type`` names the PDU, and takes the keywords of its data model, every
        other refused: those of
        :class:`~pcapkit.protocols.application.snmp.data.PDU`, or of
        :class:`~pcapkit.protocols.application.snmp.data.BulkPDU` for a
        GetBulkRequest-PDU. The octets are then read back, so that a construction
        holds to the rules the class lists.

        Args:
            version: version, which must be ``1``.
            community: community, a :obj:`str` encoded as UTF-8.
            type: PDU type.
            request_id: request-id; :obj:`None` for 0.
            error_status: error-status; :obj:`None` for 0.
            error_index: error-index; :obj:`None` for 0.
            non_repeaters: non-repeaters; :obj:`None` for 0.
            max_repetitions: max-repetitions; :obj:`None` for 0.
            variable_bindings: variable-bindings, each a
                :class:`~pcapkit.protocols.application.snmp.data.VarBind`, a mapping
                of its keys, or a ``(name, value)`` pair whose value is a
                :class:`~pcapkit.protocols.application.snmp.data.Value`, a mapping of
                its keys, or a ``(syntax, value)`` pair.
            raw: The message's octets, written verbatim in place of the encoding of
                every other argument, as :meth:`read` keeps them.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``version`` is not ``1``; if ``type`` is missing or
                names no PDU of :rfc:`3416`; if a keyword is not its PDU's; if a
                value does not fit its field, or an enumeration field is given a
                name or a :obj:`bool`; or if |pycrate|_ is not installed. On a
                construction, :meth:`read` then refuses those breaking a format or
                value rule.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time the
                ``asn1`` extra is needed.

        .. versionchanged:: 1.13.0

           A ``pdu`` absent from the data model given to :meth:`from_data` leaves its
           keywords to their defaults here, so unless that data model gives ``type``
           or ``raw`` the message is refused with
           :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather than
           :exc:`KeyError`. A keyword of this method added to that data model takes
           effect, so a PDU field the PDU type lacks, such as ``max_repetitions``
           beside a GetRequest, is refused with
           :exc:`~pcapkit.utilities.exceptions.ProtocolError`, and one also named by
           ``pdu``, such as ``type``, raises
           :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`; a key of ``pdu`` no
           PDU defines is dropped with no
           :exc:`~pcapkit.utilities.warnings.UnknownFieldWarning` (:issue:`4407`).

        """
        version_ = self._make_version(version)
        if raw is not None:
            return Schema_SNMPv2c(data=bytes(raw))

        community_ = self._make_string(community, 'community')
        if type is None:
            raise ProtocolError('SNMPv2c: no PDU type; pass type')
        _, _, _, module = load_pycrate('encoding')
        with _MESSAGE_LOCK:
            spec = _message(module)
            choice = self._make_pdu(spec._cont['data'], type, {  # pylint: disable=protected-access
                'request_id': request_id, 'error_status': error_status, 'error_index': error_index,
                'non_repeaters': non_repeaters, 'max_repetitions': max_repetitions,
            }, variable_bindings)
            try:
                spec.set_val({'version': version_, 'community': community_, 'data': choice})
                encoded = spec.to_ber()
            except Exception as error:
                # NOTE: As in ``read``, pycrate's encoder raises from its own hierarchies.
                raise ProtocolError(f'SNMPv2c: cannot encode message: {error}') from error
        return Schema_SNMPv2c(data=encoded)

    ##########################################################################
    # Data models.
    ##########################################################################

    #: How :meth:`_make_data` gives the data model to :meth:`make` (:issue:`4407`).
    __rebuild_aliases__ = {
        'pdu': {
            'type': 'type',
            'request_id': 'request_id',
            'error_status': 'error_status',
            'error_index': 'error_index',
            'non_repeaters': 'non_repeaters',
            'max_repetitions': 'max_repetitions',
            'variable_bindings': 'variable_bindings',
        },
    }
