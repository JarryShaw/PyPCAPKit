# -*- coding: utf-8 -*-
"""Option Length Rules
=========================

.. module:: pcapkit.corekit.schema.option_length

:mod:`pcapkit.corekit.schema.option_length` checks the Length of an option, or of
any item whose type fixes the Lengths it takes, against the rule its specification
gives and the one the engine :envvar:`PCAPKIT_MIMIC` names checks it by, and
reports a Length either breaks through :func:`~pcapkit.utilities.conformance.report`
(:issue:`3945`). A protocol keeps its rules in tables of its ``const`` module, the
specification's by the option's type and the engines' as
:class:`~pcapkit.utilities.conformance.Rule` records of a
:class:`~pcapkit.utilities.conformance.Rules` table (:issue:`4229`), each rule a
tuple of the fields of a :class:`Length`, since a ``const`` module does not import
this one (:ref:`utilities-or-corekit`), and the helper is the one reader of both. It
is one of the :mod:`pcapkit.corekit.schema` helpers.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING, NamedTuple

from pcapkit.utilities.conformance import engine_verdict, report
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Callable, Container, Hashable, Optional, Union

    from pcapkit.utilities.conformance import Rules, Verdict

    #: A rule, as :class:`Length` or a tuple of its fields.
    LengthRule = Union['Length', tuple]

__all__ = ['Length', 'check_length']


class Length(NamedTuple):
    """The Lengths an option takes, as its specification or an engine checks them."""

    #: The Length, as a minimum unless :attr:`exact`; a :class:`range` of the
    #: Lengths; or each of the Lengths.
    value: 'int | range | tuple[int, ...]'
    #: Whether an :class:`int` :attr:`value` is the one Length, rather than the least.
    exact: 'bool' = True
    #: Of the Lengths an engine's rule flags, those the option's specification
    #: gives, which are built and warned of (:issue:`3354`); :data:`None` for
    #: every one, where the specification constrains none.
    allowed: 'Optional[Container[int]]' = ()
    #: The Lengths an engine refuses rather than flags, where its reading runs
    #: past the octets it has (:issue:`3296`); flagged where :attr:`value` holds
    #: them, as an engine's own check passes them (:issue:`3966`).
    refused: 'Container[int]' = ()

    def wants(self, length: 'int') -> 'Optional[str]':
        """What the rule wants of ``length``, where ``length`` breaks it.

        Args:
            length: The Length read.

        Returns:
            ``'not 6'``, ``'below 6'``, ``'not 2 plus a multiple of 17'``,
            ``'not 3 to 8'`` or ``'not 6, 8 or 10'``, as :attr:`value` gives;
            ``'too short to read'`` where :attr:`value` holds a Length of
            :attr:`refused`; :data:`None` where ``length`` meets the rule.

        """
        value = self.value
        if isinstance(value, int):
            met = length == value or (not self.exact and length > value)
        else:
            met = length in value
        if met:
            return 'too short to read' if length in self.refused else None
        if isinstance(value, int):
            return f'{"not" if self.exact else "below"} {value}'
        if isinstance(value, range):
            if value.step == 1:
                return f'not {value.start} to {value.stop - 1}'
            return f'not {value.start} plus a multiple of {value.step}'
        *head, last = value
        if len(head) > 1 and last - head[0] == len(head):
            return f'not {head[0]} to {last}'
        return f'not {", ".join(map(str, head))} or {last}' if head else f'not {last}'


def check_length(length: 'int', rule: 'Optional[LengthRule]', table: 'Optional[Rules]', site: 'Hashable', *,
                 name: 'str', refused: 'bool' = True, structural: 'bool' = False,
                 message: 'Union[str, Callable[..., str]]' = '{name} length {length} is {wants}') -> 'None':
    """Report an option Length its specification or the engine mimicked does not allow.

    Where ``table`` gives the engine :data:`~pcapkit.utilities.config.MIMIC` names
    an entry at ``site``, as :func:`~pcapkit.utilities.conformance.engine_verdict`
    reads it, the entry decides: ``'accept'`` reads every
    Length silently, and a rule flags a Length it breaks, which is refused where
    the rule's :attr:`~Length.refused` holds it, warned of and built where its
    :attr:`~Length.allowed` does, and otherwise as unset (:issue:`3316`). Elsewhere
    ``rule``, the specification's, decides: a Length it breaks is refused as
    :func:`~pcapkit.utilities.conformance.nonconforming` does, on every path where
    it is ``structural``, and warned of and built, as
    :func:`~pcapkit.utilities.conformance.anomalous` does, where not ``refused``.

    Args:
        length: The Length read.
        rule: The specification's rule for the option, a :class:`Length` or a
            tuple of its fields; :data:`None` for none.
        table: The engines' rules, a :class:`~pcapkit.utilities.conformance.Rules`
            table whose verdict at a site is a rule, a :class:`Length` or a tuple
            of its fields, or ``'accept'``; :data:`None` for none.
        site: The option's site in ``table``.
        name: What the report calls the option, led by the protocol's alias, as
            ``'PPP: <CCPOption.Deflate: 26> option'``.
        refused: Whether the specification refuses a Length it does not allow;
            :data:`False` where it reads the option on, as a PPP Configure-Reject
            echoes the options it rejects (:rfc:`1661#section-5.4`).
        structural: Whether a Length the specification refuses leaves nothing
            more to decode, a structural failure (:ref:`rfc-conformance`), so it
            is refused on a parse and a rebuild too, for the caller to keep the
            option raw.
        message: The report, a template of ``name``, ``length`` and ``wants``,
            what :meth:`Length.wants` words, or a callable taking them as
            keywords, so a protocol keeps its own wording.

    Raises:
        ProtocolError: Where a ``structural`` Length breaks ``rule``, and as
            :func:`~pcapkit.utilities.conformance.report` raises.

    Warns:
        ProtocolWarning: ``message``, as
            :func:`~pcapkit.utilities.conformance.report` warns.

    """
    entry = None if table is None else engine_verdict(table, site)
    if entry == 'accept':
        return
    verdict = None  # type: Optional[Verdict]
    if entry is None:
        wants = None if rule is None else Length(*rule).wants(length)
    else:
        entry = Length(*entry)
        wants = entry.wants(length)
        verdict = 'refuse' if length in entry.refused else 'flag'
        refused = refused and entry.allowed is not None and length not in entry.allowed
    if wants is None:
        return
    fields = {'name': name, 'length': length, 'wants': wants}
    text = message(**fields) if callable(message) else message.format(**fields)
    if structural and refused and verdict is None:
        raise ProtocolError(text)
    report(text, refused=refused, verdict=verdict)
