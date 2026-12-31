# -*- coding: utf-8 -*-
"""A mypy plugin: a field class takes the keywords its metaclass reads (#4431).

``FieldMeta.__call__`` in :mod:`pcapkit.corekit.fields.field` takes ``on_cut``,
``sized_by`` and ``rule``, and pops ``refused``, before a field's own ``__init__``
runs, but mypy checks a call against that ``__init__`` alone. :file:`mypy.ini`
loads this plugin, which adds each of them the ``__init__`` does not declare to
the signature mypy checks a field class's call against: typed as
``FieldMeta.__call__`` annotates them, and ``refused`` as ``FieldBase`` keeps it.

"""

from __future__ import annotations

from typing import TYPE_CHECKING

from mypy.nodes import ARG_NAMED_OPT, ARG_STAR2, FuncDef, TypeInfo, Var
from mypy.plugin import Plugin
from mypy.types import AnyType, CallableType, TypeOfAny

if TYPE_CHECKING:
    from typing import Callable, Optional

    from mypy.plugin import FunctionSigContext
    from mypy.types import FunctionLike, Type

#: The class every field derives from.
BASE = 'pcapkit.corekit.fields.field.FieldBase'
#: Its attribute keeping ``refused``.
REFUSED = '_refused'
#: Its metaclass, whose ``__call__`` declares :data:`KEYWORDS` and pops :data:`POPPED`.
META = 'pcapkit.corekit.fields.field.FieldMeta'
KEYWORDS = ('on_cut', 'sized_by', 'rule')
POPPED = 'refused'


class FieldKeywords(Plugin):
    """Add the keywords ``FieldMeta.__call__`` reads to each field class's signature."""

    def get_function_signature_hook(self, fullname: str) -> 'Optional[Callable[[FunctionSigContext], FunctionLike]]':
        """Hook a call of a field class, which mypy names by the class's full name."""
        sym = self.lookup_fully_qualified(fullname)
        if sym is not None and isinstance(sym.node, TypeInfo) and sym.node.has_base(BASE):
            return self.add_keywords
        return None

    def keyword_types(self) -> 'dict[str, Type]':
        """Each keyword's type, as its declaration gives it, or :data:`~typing.Any` where none is found."""
        types: 'dict[str, Type]' = {name: AnyType(TypeOfAny.special_form) for name in (*KEYWORDS, POPPED)}
        meta, base = self.lookup_fully_qualified(META), self.lookup_fully_qualified(BASE)
        call = meta.node.names.get('__call__') if meta is not None and isinstance(meta.node, TypeInfo) else None
        if call is not None and isinstance(call.node, FuncDef) and isinstance(call.node.type, CallableType):
            types.update((name, typ) for name, typ in zip(call.node.type.arg_names, call.node.type.arg_types)
                         if name in KEYWORDS)
        kept = base.node.names.get(REFUSED) if base is not None and isinstance(base.node, TypeInfo) else None
        if kept is not None and isinstance(kept.node, Var) and kept.node.type is not None:
            types[POPPED] = kept.node.type
        return types

    def add_keywords(self, ctx: 'FunctionSigContext') -> 'FunctionLike':
        """Append the keywords the signature does not take; one with ``**kwargs`` takes them all."""
        sig = ctx.default_signature
        if ARG_STAR2 in sig.arg_kinds:
            return sig
        new = {name: typ for name, typ in self.keyword_types().items() if name not in sig.arg_names}
        return sig.copy_modified(arg_types=[*sig.arg_types, *new.values()],
                                 arg_kinds=[*sig.arg_kinds, *[ARG_NAMED_OPT] * len(new)],
                                 arg_names=[*sig.arg_names, *new])


def plugin(version: str) -> 'type[Plugin]':  # pylint: disable=unused-argument
    """Return the plugin class, for any mypy version."""
    return FieldKeywords
