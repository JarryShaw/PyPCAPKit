# -*- coding: utf-8 -*-
# pylint: disable=line-too-long
"""AP - 3GPP Application Protocols
=====================================

.. module:: pcapkit.protocols.application.ap.protocol

:mod:`pcapkit.protocols.application.ap.protocol` holds
:class:`~pcapkit.protocols.application.ap.protocol.AP`, the abstract base of the
3GPP radio access network application protocols [*]_ and of O-RAN's E2AP, and what
they share: :func:`load_pycrate`, which loads their ASN.1 decoder, the structural
conversion of its value tree, and the enumerations :class:`PDUKind` and
:class:`Criticality`.

Each member runs over SCTP and is named by the DATA or I-DATA chunk's *payload
protocol identifier* rather than by a port, so it is registered on
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
under the PPIDs IANA assigns it
(:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`):

.. list-table::
   :header-rows: 1

   * - PPID
     - Class
     - Specification
   * - 18
     - :class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`
     - 3GPP TS 36.413
   * - 19
     - :class:`~pcapkit.protocols.application.rua.protocol.RUA`
     - 3GPP TS 25.468
   * - 20
     - :class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP`
     - 3GPP TS 25.469
   * - 25
     - :class:`~pcapkit.protocols.application.nbap.protocol.NBAP`
     - 3GPP TS 25.433
   * - 27
     - :class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`
     - 3GPP TS 36.423
   * - 31
     - :class:`~pcapkit.protocols.application.sabp.protocol.SABP`
     - 3GPP TS 25.419
   * - 42
     - :class:`~pcapkit.protocols.application.rna.protocol.RNA`
     - 3GPP TS 25.471
   * - 43
     - :class:`~pcapkit.protocols.application.m2ap.protocol.M2AP`
     - 3GPP TS 36.443
   * - 44
     - :class:`~pcapkit.protocols.application.m3ap.protocol.M3AP`
     - 3GPP TS 36.444
   * - 58
     - :class:`~pcapkit.protocols.application.xwap.protocol.XwAP`
     - 3GPP TS 36.463
   * - 60
     - :class:`~pcapkit.protocols.application.ngap.protocol.NGAP`
     - 3GPP TS 38.413
   * - 61
     - :class:`~pcapkit.protocols.application.xnap.protocol.XnAP`
     - 3GPP TS 38.423
   * - 62
     - :class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`
     - 3GPP TS 38.473
   * - 64
     - :class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`
     - 3GPP TS 38.463
   * - 70, 71, 72
     - :class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`
     - O-RAN.WG3.E2AP

A DATA or I-DATA chunk that names one carries exactly one PDU of it, encoded in
**aligned PER** (ALIGNED PACKED ENCODING RULES, :abbr:`APER`). The whole payload
is the encoding, with no header or framing of its own, so none of its structure
is visible until an ASN.1 decoder has run over it.

Decoding therefore needs the optional |pycrate|_ dependency
(``pip install pypcapkit[asn1]``). Without it a payload degrades as an
unregistered PPID's would, because
:meth:`~pcapkit.protocols.protocol.Protocol._import_next_layer`, which
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP` inherits, is wrapped in
:func:`~pcapkit.corekit.decorators.beholder` and falls back to
:class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

Decoder Dependency
------------------

|pycrate|_ is used rather than a PER codec of our own. It **ships every member
already compiled**, at ``pycrate_asn1dir/<member>.py``, so the ASN.1 sources do
not have to be vendored here and tracked across releases; and it is **pure
Python**, with no compiled extension to build on any platform. Decoding costs
0.15 ms per NGAP PDU, the same order as :mod:`pcapkit`'s own per-packet cost, so
the generic strategy below is not paying for the convenience.

Generic Conversion
------------------

The decoded value tree is mapped into :class:`~pcapkit.corekit.infoclass.Info`
objects **structurally**, by ASN.1 shape rather than by procedure:

==========================================================  ========================================================
ASN.1 / |pycrate|_ shape                                    :mod:`pcapkit` model
==========================================================  ========================================================
``SEQUENCE`` / ``SET`` (a dict)                             :class:`~pcapkit.protocols.application.ap.data.Sequence`
``SEQUENCE OF`` (a list)                                    :obj:`list`
``CHOICE`` / open type                                      :class:`~pcapkit.protocols.application.ap.data.Choice`
``BIT STRING``                                              :class:`~pcapkit.protocols.application.ap.data.BitString`
``INTEGER``, ``OCTET STRING``, ``ENUMERATED``, ``BOOLEAN``  kept as :obj:`int`, :obj:`bytes`, :obj:`str`, :obj:`bool`
==========================================================  ========================================================

That is a deliberate trade: every elementary procedure and protocol IE
decodes, and a new release of a specification needs no code change here, at the
cost of per-IE typing, so an IE's value is reported in the specification's own
shape. The PDU kind, procedure code, criticality, message type name and IE list
are first-class fields on :class:`~pcapkit.protocols.application.ap.data.AP`
regardless.

Known Limitations
-----------------

* **A member over DTLS over SCTP is not decoded as that member.**
  :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
  dispatches PPIDs 66 to 69, NGAP, XnAP, F1AP and E1AP over DTLS, to
  :class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, which decodes the
  handshake and keeps the ``application_data`` record carrying the PDU as
  ciphertext.
* **The specification version is that of the installed decoder, not this
  package's.** Each member's procedure code and protocol IE enumerations under
  :mod:`pcapkit.const` were generated from the ``<member>_Constants`` of
  |pycrate|_ 0.8.1, so a newer specification in |pycrate|_ decodes values they
  do not name. Such a value resolves to a non-registering member called
  ``Unassigned`` rather than failing or adding a member to the enumeration --
  see :meth:`pcapkit.corekit.enum.EnumRegistry._unregistered_member`.
* **A PDU over a fragmented SCTP association is not reassembled here.** A DATA
  or I-DATA chunk is decoded on its own, so a PDU split across chunks by SCTP
  fragmentation fails to decode, and a later I-DATA fragment, which carries no
  PPID, is kept raw. ``Extractor(fin, reassembly=['sctp'])`` reassembles the
  message (:class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`), and
  :func:`~pcapkit.foundation.analysis.sctp.sctp_message` decodes it.
* **Private IEs** (``PrivateMessage``) **carry no schema.** Their contents are
  vendor defined, so the generic conversion reports whatever ASN.1 shape the
  encoding declares and cannot name the fields.

.. [*] https://en.wikipedia.org/wiki/NG_Application_Protocol

.. versionadded:: 1.12.0

"""
import importlib
import threading
from typing import TYPE_CHECKING, Generic, cast

from aenum import IntEnum

from pcapkit.corekit.enum import EnumLookup
from pcapkit.corekit.infoclass import Info
from pcapkit.protocols.application.ap.data import AP as Data_AP
from pcapkit.protocols.application.ap.data import IE as Data_IE
from pcapkit.protocols.application.ap.data import BitString as Data_BitString
from pcapkit.protocols.application.ap.data import Choice as Data_Choice
from pcapkit.protocols.application.ap.data import Sequence as Data_Sequence
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.protocol import _PT, _ST
from pcapkit.utilities.compat import StrEnum
from pcapkit.utilities.exceptions import ProtocolError
from pcapkit.utilities.warnings import warn_missing_extra

if TYPE_CHECKING:
    from typing import Any, ClassVar, NoReturn, Optional, Type

    from pcapkit.corekit.enum import EnumRegistry
    from pcapkit.protocols.application.ap.schema import AP as Schema_AP

__all__ = ['AP', 'PDUKind', 'Criticality']

#: Each member's cached ``<member>-PDU`` object, by the name of its module under
#: ``pycrate_asn1dir``; see :func:`load_pycrate`. A missing name means the import
#: has not been attempted yet, and :data:`None` that it was attempted and
#: |pycrate|_ is not installed, so that a capture full of PDUs does not pay for a
#: failing import on every frame.
_PYCRATE = {}  # type: dict[str, Any]

#: Guards the first import in :func:`load_pycrate`.
_PYCRATE_LOCK = threading.Lock()

#: Guards the ``<member>-PDU`` objects :func:`load_pycrate` returns. Each is
#: *stateful*: ``from_aper`` stores the decoded value on it and ``get_val``
#: hands back the decoder's own containers rather than copies, so two decodes
#: running concurrently through it would each see the other's tree. The lock is
#: held across the conversion, not merely across the decode, for that second
#: reason.
_PDU_LOCK = threading.Lock()


def load_pycrate(module: 'str') -> 'Optional[Any]':
    """Load the optional |pycrate|_ PDU object of a member.

    Args:
        module: Name of the member's module under ``pycrate_asn1dir``, e.g.
            ``'NGAP'``.

    Returns:
        ``pycrate_asn1dir.<module>.<module>_PDU_Descriptions.<module>_PDU``, the
        ``CHOICE`` that is the entry point of the compiled specification, or
        :data:`None` when |pycrate|_ is not installed.

    Notes:
        The import is attempted at most once per member and the outcome is
        cached. It is not free even when it succeeds -- ``pycrate_asn1dir.NBAP``
        is an 11.5 MB module -- which is the other reason it happens here rather
        than at module import: neither ``import pcapkit`` nor the documentation
        build should pay for it.

    """
    if module not in _PYCRATE:
        with _PYCRATE_LOCK:
            if module not in _PYCRATE:
                try:
                    compiled = importlib.import_module(f'pycrate_asn1dir.{module}')
                except ImportError:
                    _PYCRATE[module] = None
                else:
                    descriptions = getattr(compiled, f'{module}_PDU_Descriptions')
                    _PYCRATE[module] = getattr(descriptions, f'{module}_PDU')
    return _PYCRATE[module]


##############################################################################
# Enumerations.
#
# PDUKind and Criticality are closed ASN.1 ENUMERATED and CHOICE types every
# member's CommonDataTypes and PDU-Descriptions modules declare alike, so they
# are hand-written here, like the closed mh.py helper enums (#877).
#
# Each member's ProcedureCode and ProtocolIE grow with its specification, which
# is published only as a PDF, so they are generated from pycrate's compiled
# specification (pycrate_asn1dir.<member>'s <member>_Constants, #880) into
# pcapkit.const.<member> by the crawlers of pcapkit.vendor.<member>.
##############################################################################


class PDUKind(EnumLookup, StrEnum):
    """Which alternative of a member's PDU ``CHOICE`` a PDU is.

    The values are spelled as the ASN.1 identifiers, so that a name decoded by
    |pycrate|_ resolves by value.

    Built on :class:`~pcapkit.corekit.enum.EnumLookup`, the lookup contract
    shared by every non-registry enumeration (:issue:`877`). The class defines
    neither ``get`` nor ``_missing_`` of its own.

    """

    #: A procedure's request, or a class 2 procedure's only message.
    INITIATING_MESSAGE = 'initiatingMessage'
    #: A class 1 procedure's successful response.
    SUCCESSFUL_OUTCOME = 'successfulOutcome'
    #: A class 1 procedure's unsuccessful response.
    UNSUCCESSFUL_OUTCOME = 'unsuccessfulOutcome'


class Criticality(EnumLookup, IntEnum):
    """[Criticality] What a receiver must do with an IE it does not understand.

    Members are named for the ASN.1 identifiers rather than upper-cased, so
    that :meth:`~pcapkit.corekit.enum.EnumLookup.get` resolves a name decoded
    by |pycrate|_ through the standard member map. The values are the
    ``ENUMERATED`` indices, which is what goes on the wire.

    Carries no ``get`` of its own: the inherited
    :meth:`~pcapkit.corekit.enum.EnumLookup.get` is used as is, so an unknown
    *name* is :exc:`KeyError`-shaped, exactly as ``E['nosuch']`` is on a stdlib
    :class:`~enum.Enum` (:issue:`923`), and an unknown *value* raises
    :exc:`ValueError`.

    A ``default`` is honoured only when it names a registered value:
    ``get('nosuch', Criticality.reject)`` answers ``reject``, and
    ``get('nosuch', 99)`` raises. A member-valued ``default`` resolves through
    ``_value2member_map_`` and never through the constructor, so on this closed
    ASN.1 ``ENUMERATED`` with no extension marker no path can mint a fourth
    value; see :meth:`_missing_`, which refuses one outright.

    """

    #: Reject the whole message.
    reject = 0
    #: Ignore the IE and carry on.
    ignore = 1
    #: Ignore the IE, carry on, and report it.
    notify = 2

    @classmethod
    def _missing_(cls, value: 'int') -> 'NoReturn':
        """Lookup function used when value is not found.

        Args:
            value: Value to get enum item.

        Raises:
            ValueError: Always. :class:`~pcapkit.protocols.application.ap.protocol.Criticality` is an ``ENUMERATED``
                with no extension marker, so a fourth value cannot be encoded and a
                lookup for one is a bug rather than a newer specification.

        """
        raise ValueError('%r is not a valid %s' % (value, cls.__name__))


##############################################################################
# Value tree conversion.
##############################################################################


def _convert(value: 'Any') -> 'Any':
    """Convert a |pycrate|_ decoded value into :mod:`pcapkit` data models.

    Args:
        value: A node of the tree returned by a PDU object's ``get_val()``.

    Returns:
        The same tree, with mappings as
        :class:`~pcapkit.protocols.application.ap.data.Sequence`, ``CHOICE``
        pairs as :class:`~pcapkit.protocols.application.ap.data.Choice`, and
        ``BIT STRING`` pairs as
        :class:`~pcapkit.protocols.application.ap.data.BitString`.

    Notes:
        The 2-tuple shapes are told apart by their first element, which is
        unambiguous: |pycrate|_ spells a ``CHOICE`` as ``(name, value)`` with a
        :obj:`str` name and a ``BIT STRING`` as ``(bits, length)`` with two
        :obj:`int`. Any other tuple is passed through with its members
        converted, so an ASN.1 construct not listed above degrades to its own
        shape rather than being mangled into one of these.

    """
    if isinstance(value, dict):
        return Data_Sequence({key: _convert(val) for key, val in value.items()})
    if isinstance(value, list):
        return [_convert(item) for item in value]
    if isinstance(value, tuple):
        if len(value) == 2:
            if isinstance(value[0], str):
                return Data_Choice(name=value[0], value=_convert(value[1]))
            if isinstance(value[0], int) and isinstance(value[1], int):
                return Data_BitString(value=value[0], length=value[1])
        return tuple(_convert(item) for item in value)
    return value


def _revert(value: 'Any') -> 'Any':
    """Convert :mod:`pcapkit` data models back into a |pycrate|_ value.

    Args:
        value: A node of a tree produced by :func:`_convert`, or the equivalent
            plain Python value.

    Returns:
        The same tree in the shape a PDU object's ``set_val()`` expects.

    Notes:
        :class:`~pcapkit.protocols.application.ap.data.Choice` and
        :class:`~pcapkit.protocols.application.ap.data.BitString` are tested
        before :class:`~pcapkit.corekit.infoclass.Info`, since they are
        subclasses of it and would otherwise be reverted to mappings.

    """
    if isinstance(value, Data_Choice):
        return (value.name, _revert(value.value))
    if isinstance(value, Data_BitString):
        return (value.value, value.length)
    if isinstance(value, Info):
        return {key: _revert(value[key]) for key in value}
    if isinstance(value, list):
        return [_revert(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_revert(item) for item in value)
    return value


##############################################################################
# Protocol.
##############################################################################


class AP(Application[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Abstract base class for the 3GPP application protocol family.

    - S1 Application Protocol (:class:`~pcapkit.protocols.application.s1ap.protocol.S1AP`) [3GPP TS 36.413]
    - RANAP User Adaption (:class:`~pcapkit.protocols.application.rua.protocol.RUA`) [3GPP TS 25.468]
    - Home Node B Application Part (:class:`~pcapkit.protocols.application.hnbap.protocol.HNBAP`) [3GPP TS 25.469]
    - Node B Application Part (:class:`~pcapkit.protocols.application.nbap.protocol.NBAP`) [3GPP TS 25.433]
    - X2 Application Protocol (:class:`~pcapkit.protocols.application.x2ap.protocol.X2AP`) [3GPP TS 36.423]
    - Service Area Broadcast Protocol (:class:`~pcapkit.protocols.application.sabp.protocol.SABP`) [3GPP TS 25.419]
    - RNSAP User Adaption (:class:`~pcapkit.protocols.application.rna.protocol.RNA`) [3GPP TS 25.471]
    - M2 Application Protocol (:class:`~pcapkit.protocols.application.m2ap.protocol.M2AP`) [3GPP TS 36.443]
    - M3 Application Protocol (:class:`~pcapkit.protocols.application.m3ap.protocol.M3AP`) [3GPP TS 36.444]
    - Xw Application Protocol (:class:`~pcapkit.protocols.application.xwap.protocol.XwAP`) [3GPP TS 36.463]
    - NG Application Protocol (:class:`~pcapkit.protocols.application.ngap.protocol.NGAP`) [3GPP TS 38.413]
    - Xn Application Protocol (:class:`~pcapkit.protocols.application.xnap.protocol.XnAP`) [3GPP TS 38.423]
    - F1 Application Protocol (:class:`~pcapkit.protocols.application.f1ap.protocol.F1AP`) [3GPP TS 38.473]
    - E1 Application Protocol (:class:`~pcapkit.protocols.application.e1ap.protocol.E1AP`) [3GPP TS 38.463]
    - E2 Application Protocol (:class:`~pcapkit.protocols.application.e2ap.protocol.E2AP`) [O-RAN.WG3.E2AP]

    Every member's PDU is a ``CHOICE`` of ``SEQUENCE`` alternatives that open with
    a procedure code and a criticality and close with the message as an open
    type, so :meth:`read` and :meth:`make` serve them all, through the class
    attributes below. :class:`~pcapkit.protocols.application.nbap.protocol.NBAP`
    and :class:`~pcapkit.protocols.application.f1ap.protocol.F1AP` extend that
    PDU, and each extends these methods for it.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Name of the member's module under ``pycrate_asn1dir``, which also names
    #: its ``<member>-PDU``.
    __asn1__: 'ClassVar[str]'
    #: Enumeration of the member's procedure codes.
    __procedure__: 'ClassVar[Type[EnumRegistry]]'
    #: Enumeration of the member's protocol IE IDs.
    __ie__: 'ClassVar[Type[EnumRegistry]]'
    #: Enumeration of the alternatives of the member's PDU.
    __kind__: 'ClassVar[Type[StrEnum]]' = PDUKind

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def length(self) -> 'int':
        """Header length of current protocol.

        A member prefixes its payload with nothing and carries no next layer, so
        the whole PDU *is* the header and this is its length. That is not
        :meth:`self.__length_hint__ <AP.__length_hint__>`, which reports the
        prefix common to every PDU rather than this PDU's size.

        """
        return len(cast('Schema_AP', self.__header__).data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[str, ...]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol, each member's name; each member narrows
            it to its own.

        """
        return ('S1AP', 'RUA', 'HNBAP', 'NBAP', 'X2AP', 'SABP', 'RNA', 'M2AP', 'M3AP',
                'XwAP', 'NGAP', 'XnAP', 'F1AP', 'E1AP', 'E2AP')

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> '_PT':  # pylint: disable=unused-argument
        """Read a 3GPP application protocol PDU.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, if the payload is
                not a well formed aligned PER PDU of the member, or if octets
                follow the PDU. A whole octet left over is not part of it: an
                SCTP DATA chunk holds one whole message (RFC 9260 §1.3, §3.3.1),
                and APER pads to the octet (X.691 (02/2021) §11.1.4-5).

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        if length is None:
            length = len(self)
        schema = cast('Schema_AP', self.__header__)
        name = self.__asn1__

        pdu = self._load_pdu('decoding')
        with _PDU_LOCK:
            try:
                # NOTE: No `reset_val()`: it costs ~105 ms against the decode's
                # ~0.15 ms, and `from_aper()` overwrites the stored value anyway.
                from pycrate_core.charpy import Charpy  # pylint: disable=import-outside-toplevel

                # NOTE: Decoded from a `Charpy`, so the unconsumed suffix that a
                # bare `from_aper(bytes)` ignores can be measured.
                char = Charpy(schema.data)
                pdu.from_aper(char)
                trailing = char.len_byte()
                if trailing:
                    raise ProtocolError(f'{name}: {trailing} octet(s) after the {name}-PDU')
                kind, body = pdu.get_val()

                # NOTE: Converted under the lock: `get_val()` returns the decoder's own
                # containers, which the next decode through this shared object rewrites.
                data = self._read_pdu(kind, body)
            except ProtocolError:
                # NOTE: Already specific, such as the trailing-octet check, so
                # not relabelled "malformed PDU" below.
                raise
            except Exception as exc:
                # NOTE: `Exception` on purpose: pycrate raises `ASN1Err`, `CharpyErr`,
                # `KeyError` or `IndexError` (when truncated), none a pcapkit exception.
                raise ProtocolError(f'{name}: malformed {name}-PDU: {exc}') from exc
        return data

    def make(self, *,
             kind: 'StrEnum | str' = PDUKind.INITIATING_MESSAGE,
             procedure: 'Optional[EnumRegistry | int]' = None,
             criticality: 'Criticality | int' = Criticality.reject,
             message: 'Optional[str]' = None,
             value: 'Any' = None,
             data: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> '_ST':
        """Make (construct) packet data.

        Args:
            kind: Which alternative of the PDU to construct.
            procedure: Procedure code.
            criticality: Criticality of the procedure.
            message: Name of the message type, e.g. ``NGSetupRequest``.
            value: Message body, either as
                :class:`~pcapkit.protocols.application.ap.data.Sequence` from
                a previous :meth:`read` or as the plain Python value
                |pycrate|_ expects.
            data: Pre-encoded PDU. When given, it is used verbatim and every
                other argument is ignored, which is also the only path that
                does not need |pycrate|_.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``data`` is not given and either ``procedure`` or
                ``message`` is missing, if ``procedure`` (``0..255``) or
                ``criticality`` (two bits) is a name, a :obj:`bool`, or a
                member or code its field cannot carry, if |pycrate|_ is not
                installed, or if the arguments do not describe a message the
                specification can encode.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        if data is not None:
            return self.__schema__(data=bytes(data))

        if procedure is None or message is None:
            raise ProtocolError(f"{self.__asn1__}: 'procedure' and 'message' are required "
                                "when 'data' is not given")
        # NOTE: ProcedureCode is INTEGER (0..255); Criticality, an ENUMERATED of
        # three, takes two bits in aligned PER.
        procedure_ = self._make_index(procedure, self.__procedure__, bits=8, name='procedure code')
        criticality_ = self._make_index(criticality, Criticality, bits=2, name='criticality')
        return self._make_pdu(kind, {
            'procedureCode': int(cast('int', procedure_)),
            'criticality': getattr(criticality_, 'name', criticality_),
            'value': (message, _revert(value)),
        })

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object.

        Every PDU opens with the same four octets under aligned PER -- the
        ``CHOICE`` index, the procedure code, the criticality, and the first
        octet of the open type's length determinant -- so four is the fixed
        prefix a member has in place of a header. It is not a minimum PDU
        length: the smallest complete ``NGAP-PDU`` measured here, a message
        whose ``protocolIEs`` list is empty, is seven octets.

        """
        return 4

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_AP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        return {
            'kind': data.kind,
            'procedure': data.procedure,
            'criticality': data.criticality,
            'message': data.message,
            'value': data.value,
            'data': None,
        }

    @classmethod
    def _load_pdu(cls, action: 'str') -> 'Any':
        """Load the member's |pycrate|_ PDU object, or refuse without it.

        Args:
            action: What needs it, ``'decoding'`` or ``'encoding'``, for the
                warning and the error.

        Returns:
            What :func:`load_pycrate` loads for :attr:`__asn1__`.

        Raises:
            ProtocolError: If |pycrate|_ is not installed.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        pdu = load_pycrate(cls.__asn1__)
        if pdu is None:
            warn_missing_extra('asn1', f'{action} {cls.__asn1__} needs the optional "pycrate" dependency, '
                                       'which is not installed')
            raise ProtocolError(f'{cls.__asn1__}: {action} needs the optional "pycrate" dependency, '
                                'which is not installed; pip install pypcapkit[asn1]')
        return pdu

    def _read_pdu(self, kind: 'str', body: 'dict[str, Any]') -> '_PT':
        """Build the data model of a decoded PDU.

        Called under :data:`_PDU_LOCK`, as ``body`` is the decoder's own.

        Args:
            kind: Name of the PDU's alternative.
            body: Value of the alternative.

        Returns:
            Parsed packet data.

        """
        message, message_body = body['value']
        value = _convert(message_body)
        return self.__data__(
            kind=self.__kind__(kind),
            procedure=self.__procedure__.get(body['procedureCode']),
            criticality=Criticality.get(body['criticality']),
            message=message,
            ies=self._read_ies(value),
            value=value,
        )

    def _make_pdu(self, kind: 'StrEnum | str', body: 'Any') -> '_ST':
        """Encode a PDU.

        Args:
            kind: Which alternative of the PDU to construct.
            body: Value of the alternative, as |pycrate|_ expects it.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If |pycrate|_ is not installed, or if ``kind`` and
                ``body`` do not describe a PDU the specification can encode.

        Warns:
            MissingExtraWarning: If |pycrate|_ is not installed, the first time
                the ``asn1`` extra is needed (:func:`~pcapkit.utilities.warnings.warn_missing_extra`).

        """
        pdu = self._load_pdu('encoding')
        with _PDU_LOCK:
            try:
                pdu.set_val((self.__kind__(kind).value, body))
                encoded = pdu.to_aper()
            except Exception as exc:
                # NOTE: same reasoning as the read path -- pycrate's encoder
                # raises from its own hierarchies, none of them pcapkit's.
                raise ProtocolError(f'{self.__asn1__}: cannot encode {self.__asn1__}-PDU: {exc}') from exc
        return self.__schema__(data=encoded)

    def _read_ies(self, value: 'Any') -> 'tuple[Data_IE, ...]':
        """Flatten the ``protocolIEs`` field of a converted message body.

        Args:
            value: Converted message body.

        Returns:
            Protocol IEs of the message, in the order they were encoded.

        """
        fields = value.get('protocolIEs') if isinstance(value, Data_Sequence) else None
        return tuple(self._read_ie(field) for field in fields or ())

    def _read_ie(self, field: 'Data_Sequence') -> 'Data_IE':
        """Build the data model of one converted ``ProtocolIE-Field``.

        Args:
            field: Converted field, with its ``id``, ``criticality`` and ``value``.

        Returns:
            The protocol IE.

        """
        choice = field['value']
        return Data_IE(
            id=self.__ie__.get(field['id']),
            criticality=Criticality.get(field['criticality']),
            type=choice.name,
            value=choice.value,
        )
