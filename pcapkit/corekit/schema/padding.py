# -*- coding: utf-8 -*-
"""Padding Arithmetic
========================

.. module:: pcapkit.corekit.schema.padding

:mod:`pcapkit.corekit.schema.padding` counts the octets of padding that take a
length to a boundary, for the padding fields, the schemas' ``length`` callbacks, the
protocols' makers and the capture engines alike, and makes and checks the padding a
protocol aligns its options with (:issue:`3945`). It is one of the
:mod:`pcapkit.corekit.schema` helpers shared across the schema layer, not part of
the header schema framework in :mod:`pcapkit.protocols.schema`; see
:ref:`utilities-or-corekit`.

.. versionadded:: 1.6.0

"""

from typing import TYPE_CHECKING

from pcapkit.utilities.conformance import report
from pcapkit.utilities.exceptions import FieldValueError, IntError, ProtocolError
from pcapkit.utilities.warnings import ProtocolWarning, warn

if TYPE_CHECKING:
    from typing import Callable, Optional, TypeVar, Union

    from pcapkit.utilities.conformance import ReportVerdict, Verdict

    _T = TypeVar('_T')

__all__ = ['pad_length', 'make_pad_options', 'pad_option_length', 'check_padding']


def pad_length(length: 'int', align: 'int') -> 'int':
    """Octets of padding that take ``length`` octets to an ``align``-octet boundary.

    Args:
        length: Octets to be padded.
        align: Boundary, in octets.

    Returns:
        ``-length % align``: from ``0``, where ``length`` is already a multiple
        of ``align``, to ``align - 1``.

    Raises:
        IntError: If ``align`` is not an :obj:`int`, or is a :obj:`bool`.
        FieldValueError: If ``align`` is not positive.

    A schema's ``length`` callbacks are handed the packet data, not a
    protocol, so this is a plain function and not a protocol method.
    :class:`~pcapkit.corekit.fields.strings.PaddingField` sizes itself by it
    when given ``align``.

    .. versionadded:: 1.6.0

    """
    if isinstance(align, bool) or not isinstance(align, int):
        raise IntError(f'align must be an int, not {align!r}')
    if align < 1:
        raise FieldValueError(f'align must be positive, not {align!r}')
    return -length % align


def make_pad_options(offset: 'int', align: 'int', pad1: 'Callable[[], _T]',
                     padn: 'Callable[[int], _T]') -> 'tuple[list[_T], int]':
    """The padding options that take ``offset`` octets to an ``align``-octet boundary.

    One octet is padded with a ``Pad1``, the one option a single octet holds, and
    more with one ``PadN``, as :rfc:`8200#section-4.2` asks of a ``PadN`` rather
    than several ``Pad1`` options.

    Args:
        offset: Octets so far, from where the boundary is counted.
        align: Boundary, in octets.
        pad1: Makes the ``Pad1`` option.
        padn: Makes a ``PadN`` option occupying the octets it is given.

    Returns:
        The padding options, none where ``offset`` is aligned, and the octets
        they occupy.

    Raises:
        IntError: As :func:`pad_length` raises.
        FieldValueError: As :func:`pad_length` raises.

    .. versionadded:: 1.13.0

    """
    pad_len = pad_length(offset, align)
    if not pad_len:
        return [], 0
    return [pad1() if pad_len == 1 else padn(pad_len)], pad_len


def pad_option_length(code: '_T', length: 'Optional[int]', data: 'bytes', *, pad1: '_T', name: 'str',
                      field: 'str') -> 'int':
    """The octets of the ``Pad1`` or ``PadN`` option to make, for its protocol's maker.

    A ``Pad1`` is one octet, and a ``PadN`` of ``N`` octets carries ``N - 2`` in its
    one-octet length field (:rfc:`8200#section-4.2`), so a ``PadN`` is ``2`` to
    ``257`` octets, and a ``Pad1`` asked for one of those is made a ``PadN``.

    Args:
        code: The option type asked for.
        length: Octets of the whole option, as its data model's ``length`` counts
            them; :data:`None` for a ``Pad1``'s, or for a ``PadN`` holding ``data``.
        data: The ``PadN`` option data.
        pad1: The protocol's ``Pad1`` option type.
        name: The protocol's alias, which leads the reports.
        field: What the protocol calls the option's length field.

    Returns:
        ``1`` where the option is made a ``Pad1``; otherwise the ``PadN``'s octets.

    Raises:
        ProtocolError: If ``length`` is neither a ``Pad1``'s ``1`` nor ``2`` to
            ``257``.

    Warns:
        ProtocolWarning: If a ``Pad1``'s ``length`` is one a ``PadN`` takes.

    .. versionadded:: 1.13.0

    """
    if length is None:
        length = 1 if code == pad1 else len(data) + 2
    if code == pad1 and length == 1 and not isinstance(length, bool):
        return 1
    # Refused before a Pad1 warns of being made a PadN, which no such length forms.
    if isinstance(length, bool) or not isinstance(length, int) or not 2 <= length <= 257:
        raise ProtocolError(f'{name}: invalid {field}: {length!r}')
    if code == pad1:
        warn(f'{name}: [OptNo {code}] invalid length: must be 1 for a Pad1 option, '
             f'not {length!r}; making a PadN', ProtocolWarning)
    return length


def check_padding(padding: 'bytes', *, name: 'str', verdict: 'Optional[ReportVerdict | Verdict]' = None,
                  message: 'Union[str, Callable[..., str]]' = '{name}: invalid padding: {padding!r}, not zeros',
                  ) -> 'None':
    """Report padding that is not zeros.

    Its specification calls the padding zero, as :rfc:`791`,
    :rfc:`9293#section-3.1` and :rfc:`8200#section-4.2` do, so other octets warn
    on a parse and a rebuild, which keep them, and are refused on a fresh
    construction, through :func:`~pcapkit.utilities.conformance.report`; ruled by
    the owner on :issue:`3945`.

    Args:
        padding: The padding read.
        name: The protocol's alias, which leads the report.
        verdict: What the engine mimicked does with the padding, as
            :func:`~pcapkit.utilities.conformance.engine_verdict` gives it.
        message: The report, a template of ``name`` and ``padding``, or a
            callable taking them as keywords, so a protocol keeps its own wording.

    Raises:
        ProtocolError: As :func:`~pcapkit.utilities.conformance.report` raises.

    Warns:
        ProtocolWarning: ``message``, as
            :func:`~pcapkit.utilities.conformance.report` warns.

    .. versionadded:: 1.13.0

    """
    if any(padding):
        fields = {'name': name, 'padding': padding}
        report(message(**fields) if callable(message) else message.format(**fields), verdict=verdict)
