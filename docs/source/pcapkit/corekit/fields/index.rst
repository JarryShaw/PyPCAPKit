Protocol Fields
===============

.. module:: pcapkit.corekit.fields

:mod:`pcapkit.corekit.fields` holds the fields that describe a protocol
header's structure.

.. toctree::
   :maxdepth: 2

   field
   numbers
   strings
   ipaddress
   collections
   misc
   extent

Every field class subclasses :class:`~pcapkit.corekit.fields.field.FieldBase`,
parsing or formatting a field value:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       accTitle: The Field Class Hierarchy
       accDescr {
           Flowchart: FieldMeta is the metaclass of FieldBase, whose subclass Field is
           the base of NumberField, _TextField, _IPField and user customisation.
           FieldBase is also the base of the container fields, ListField and its
           subclass OptionField, and of the miscellaneous fields NoValueField,
           ConditionalField, PayloadField, SwitchField, SchemaField, with its subclass
           RefusableSchemaField, and ForwardMatchField.
       }

       A{{FieldMeta}} -.->|metaclass| B(FieldBase)
       B --> C(Field)
       C --> NumberField & _TextField & _IPField
       C --> D([user<br/>customisation ...])

       subgraph collections [Container Fields]
           direction TB
           ListField --> OptionField
       end
       B --> collections

       subgraph misc [Miscellaneous Fields]
           direction TB
           NoValueField ~~~ ConditionalField ~~~ PayloadField
           SwitchField ~~~ SchemaField ~~~ ForwardMatchField
           SchemaField --> RefusableSchemaField
       end
       B --> misc
       _TextField ~~~ collections ~~~ misc

       click A "field.html#pcapkit.corekit.fields.field.FieldMeta"
       click B "field.html#pcapkit.corekit.fields.field.FieldBase"
       click C "field.html#pcapkit.corekit.fields.field.Field"

       click NumberField "numbers.html#pcapkit.corekit.fields.numbers.NumberField"

       click _TextField "strings.html#pcapkit.corekit.fields.strings._TextField"

       click _IPField "ipaddress.html#pcapkit.corekit.fields.ipaddress._IPField"

       click ListField "collections.html#pcapkit.corekit.fields.collections.ListField"
       click OptionField "collections.html#pcapkit.corekit.fields.collections.OptionField"

       click NoValueField "misc.html#pcapkit.corekit.fields.misc.NoValueField"
       click ConditionalField "misc.html#pcapkit.corekit.fields.misc.ConditionalField"
       click PayloadField "misc.html#pcapkit.corekit.fields.misc.PayloadField"
       click SwitchField "misc.html#pcapkit.corekit.fields.misc.SwitchField"
       click SchemaField "misc.html#pcapkit.corekit.fields.misc.SchemaField"
       click RefusableSchemaField "misc.html#pcapkit.corekit.fields.misc.RefusableSchemaField"
       click ForwardMatchField "misc.html#pcapkit.corekit.fields.misc.ForwardMatchField"

:class:`~pcapkit.corekit.fields.field.Field` is the base of the numerical, text and IP
address fields:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 40
   ---
   flowchart TD
       accTitle: Numerical, Text and IP Address Fields
       accDescr {
           Flowchart: Field is the base of NumberField, _TextField and _IPField.
           NumberField is the base of the numerical fields Int64Field, Int32Field,
           Int16Field, Int8Field, UInt64Field, UInt32Field, UInt16Field, UInt8Field,
           BitmapField and EnumField, whose subclass is PortEnumField, _TextField of the
           text fields BytesField, whose subclass is PaddingField, StringField and
           BitField, and _IPField of the IP address fields _IPAddressField, the base of
           IPv4AddressField and IPv6AddressField, and _IPInterfaceField, the base of
           IPv4InterfaceField and IPv6InterfaceField.
       }

       C(Field) --> NumberField & _TextField & _IPField
       NumberField --> numbers
       _TextField --> strings
       _IPField --> ipaddress

       subgraph numbers [Numerical Fields]
           direction TB
           Int64Field ~~~ Int32Field ~~~ Int16Field ~~~ Int8Field ~~~ EnumField
           UInt64Field ~~~ UInt32Field ~~~ UInt16Field ~~~ UInt8Field ~~~ BitmapField
           EnumField --> PortEnumField
           BitmapField ~~~ PortEnumField
       end

       subgraph strings [Text Fields]
           direction TB
           BytesField --> PaddingField
           StringField ~~~ BitField
       end

       subgraph ipaddress [IP Address Fields]
           direction TB
           _IPAddressField --> IPv4AddressField & IPv6AddressField
           _IPInterfaceField --> IPv4InterfaceField & IPv6InterfaceField
           IPv4AddressField & IPv6AddressField ~~~ _IPInterfaceField
       end

       numbers ~~~ _TextField
       strings ~~~ _IPField

       click C "field.html#pcapkit.corekit.fields.field.Field"

       click NumberField "numbers.html#pcapkit.corekit.fields.numbers.NumberField"
       click Int64Field "numbers.html#pcapkit.corekit.fields.numbers.Int64Field"
       click UInt64Field "numbers.html#pcapkit.corekit.fields.numbers.UInt64Field"
       click Int32Field "numbers.html#pcapkit.corekit.fields.numbers.Int32Field"
       click UInt32Field "numbers.html#pcapkit.corekit.fields.numbers.UInt32Field"
       click Int16Field "numbers.html#pcapkit.corekit.fields.numbers.Int16Field"
       click UInt16Field "numbers.html#pcapkit.corekit.fields.numbers.UInt16Field"
       click Int8Field "numbers.html#pcapkit.corekit.fields.numbers.Int8Field"
       click UInt8Field "numbers.html#pcapkit.corekit.fields.numbers.UInt8Field"
       click EnumField "numbers.html#pcapkit.corekit.fields.numbers.EnumField"
       click PortEnumField "numbers.html#pcapkit.corekit.fields.numbers.PortEnumField"
       click BitmapField "numbers.html#pcapkit.corekit.fields.numbers.BitmapField"

       click _TextField "strings.html#pcapkit.corekit.fields.strings._TextField"
       click BytesField "strings.html#pcapkit.corekit.fields.strings.BytesField"
       click StringField "strings.html#pcapkit.corekit.fields.strings.StringField"
       click BitField "strings.html#pcapkit.corekit.fields.strings.BitField"
       click PaddingField "strings.html#pcapkit.corekit.fields.strings.PaddingField"

       click _IPField "ipaddress.html#pcapkit.corekit.fields.ipaddress._IPField"
       click _IPAddressField "ipaddress.html#pcapkit.corekit.fields.ipaddress._IPAddressField"
       click _IPInterfaceField "ipaddress.html#pcapkit.corekit.fields.ipaddress._IPInterfaceField"
       click IPv4AddressField "ipaddress.html#pcapkit.corekit.fields.ipaddress.IPv4AddressField"
       click IPv6AddressField "ipaddress.html#pcapkit.corekit.fields.ipaddress.IPv6AddressField"
       click IPv4InterfaceField "ipaddress.html#pcapkit.corekit.fields.ipaddress.IPv4InterfaceField"
       click IPv6InterfaceField "ipaddress.html#pcapkit.corekit.fields.ipaddress.IPv6InterfaceField"
