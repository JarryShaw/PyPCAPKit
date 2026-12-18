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
from pcapkit.utilities.exceptions import FieldValueError, IntError

if TYPE_CHECKING:
    from typing import Callable, Optional, TypeVar, Union

    from pcapkit.utilities.conformance import Verdict

    _T = TypeVar('_T')

__all__ = ['pad_length', 'make_pad_options', 'check_padding']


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


def check_padding(padding: 'bytes', *, name: 'str', verdict: 'Optional[Verdict]' = None,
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
