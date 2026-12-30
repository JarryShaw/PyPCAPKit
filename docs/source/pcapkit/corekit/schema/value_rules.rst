Value Rules
===========

.. module:: pcapkit.corekit.schema.value_rules

:mod:`pcapkit.corekit.schema.value_rules` holds the value rules a field declares as
``rule=``, beside its cut policy, and the check a protocol's reader runs over them
(:issue:`4323`). :func:`must_be_zero` declares the bits of a field a sender zeroes:
the whole field, a mask of its value, the subfields of a
:class:`~pcapkit.corekit.fields.strings.BitField`, or any of them only where the
schema holds certain values. :func:`check_rules` reports each one set through
:func:`~pcapkit.utilities.conformance.report`, from the verdict its caller passes in,
so CoreKit holds no engine's facts.

.. code-block:: python

   offset: 'OffsetFlag' = BitField(length=1, rule=must_be_zero('reserved'), namespace={...})
   maybe: 'Optional[int]' = ConditionalField(UInt16Field(rule=must_be_zero()), ...)

   check_rules(schema, alias=self.alias, verdict=engine_verdict(MIMIC_RULES.reserved))

:func:`check_rules` checks the fields of the schema's own declaration, so a rule is
refused on a field it would not reach: under a
:class:`~pcapkit.corekit.fields.misc.SwitchField` or a
:class:`~pcapkit.corekit.fields.misc.ForwardMatchField`, and on a field either
yields or a :class:`~pcapkit.corekit.fields.collections.ListField` holds. Nor does
it check a schema nested in a field, as a
:class:`~pcapkit.corekit.fields.misc.SchemaField` or a list item: the reader calls
:func:`check_rules` on the nested schema itself, as with ``tag=`` for an option.

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.corekit.schema.value_rules.must_be_zero

.. autoclass:: pcapkit.corekit.schema.value_rules.MustBeZero
   :members: keys, mask, where, bind, found

.. autofunction:: pcapkit.corekit.schema.value_rules.check_rules
