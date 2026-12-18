Versioned Protocol Families
===========================

.. module:: pcapkit.protocols.family

:mod:`pcapkit.protocols.family` contains
:class:`~pcapkit.protocols.family.VersionedBase` only, the base of a protocol
family whose base picks its member (:ref:`protocol-family-dispatch`). A family
base derives from it and from its layer's base, and declares its members on the
class, rather than writing the dispatch out (:issue:`3945`).

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.family.VersionedBase
   :no-members:
   :show-inheritance:

   .. autoattribute:: __members__
      :no-value:
   .. autoattribute:: __versions__
      :no-value:
   .. autoattribute:: __version_head__
      :no-value:
   .. autoattribute:: __from_data__
      :no-value:
   .. autoattribute:: __version_field__
      :no-value:

   .. rubric:: Methods

   .. automethod:: from_data

   .. rubric:: Data Models

   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _family_base
   .. automethod:: _listing_members
   .. automethod:: _listing_versions
   .. automethod:: _peek
   .. automethod:: _member_of_octets
   .. automethod:: _version_of
   .. automethod:: _member_of_version
   .. automethod:: _construction_member
   .. automethod:: _check_version
   .. automethod:: _is_version
   .. automethod:: _is_member

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.family._listing
