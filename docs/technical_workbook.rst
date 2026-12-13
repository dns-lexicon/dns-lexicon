==================
Technical workbook
==================

Provider conventions
====================

All provider implementations must follow the conventions in this section.

Contract of a Lexicon record
----------------------------

A Lexicon record is the internal representation of a DNS record that a provider gets from a DNS provider API
or sends to it. These records are JSON objects. They **must** follow the contract below.

Required fields
~~~~~~~~~~~~~~~

-  **name** Clients should give an FQDN. Providers should accept both
   FQDNs and relative names.
-  **ttl** Use a reasonable default if the client does not give a TTL.
   The default of Lexicon is ``Provider.DEFAULT_TTL`` (3600 seconds).
   To read the TTL, use ``self._get_lexicon_ttl()``.
   If a service does not support this default, document this explicitly.
-  **record** Convert all provider/API records to the
   format below.

Example of a Lexicon record
~~~~~~~~~~~~~~~~~~~~~~~~~~~

::

   {
       'id': string, // optional, provider specified unique id. Clients to treat this as opaque.
       'type': string, // upper case, valid record type. eg. A, CNAME, TXT
       'name': string, // lowercase, FQDN. eg. test.record.example.com
       'ttl': integer, // positive integer, in seconds. eg. 3600
       'content': string, //double quoted/escaped values should be unescaped. eg. "\"TXT content\"" should become "TXT content"
       'options': {
           'mx': { // MX options
               'priority': integer
           }
       }
   }

DNS operations
--------------

A Lexicon provider does operations against a DNS provider API.
There are 5 possible operations. Each operation **must** follow the behavior below.

authenticate
~~~~~~~~~~~~

- **Normal Behavior** Do all the operations that are necessary to authenticate against the provider API.
  Then, get the identifier of the domain. Assign it to the ``self.domain_id`` property of the
  ``Provider`` instance.
- **Authentication failure** If the authentication fails, the method **must** raise a
  ``lexicon.exceptions.AuthenticationError`` exception and stop the flow.

create_record
~~~~~~~~~~~~~

-  **Normal Behavior** Create a new DNS record. Return the boolean
   ``True`` if the operation is successful.
-  **If Record Already Exists** Do nothing. **DO NOT** raise an exception.
-  **TTL** If the TTL is not specified, use the default TTL.
   ``self._get_lexicon_ttl()`` returns this value.
-  **Record Sets** If the service supports record sets, create a new record
   set or add the value to the existing record set, as necessary.

list_records
~~~~~~~~~~~~

-  **Normal Behavior** List all records. If the client gives filters, send them
   to the API if possible. If not possible, apply the filters locally. The return value
   should be a list of records.
-  **Record Sets** Split each record set into individual records. For example, if a
   record set contains 3 values, the provider returns 3 different
   records.
-  **Linked Records** If the service supports a type of linked
   record, do not resolve it. Use it as a CNAME.

update_record
~~~~~~~~~~~~~

-  **Normal Behavior** Update a record. To identify the record to update, the client gives
   the id, OR the name, type and content. Return the boolean
   ``True`` if the operation is successful.
-  **Record Sets** If the matched record is part of a record set, update only
   the matched record. Update the record set so that the other records
   do not change.
-  **TTL**

   -  If the TTL is not specified, do not change the TTL.
      ``self._get_lexicon_ttl(use_default=False)`` returns ``None`` in this case.
   -  If the provider API resets the TTL (or requires a TTL) when the request does not contain a TTL,
      send the default TTL. The `developer guide`_ gives more data.

-  **No Match** Throw exception?

delete_record
~~~~~~~~~~~~~

-  **Normal Behavior** Remove a record. To identify the record to delete, the client gives
   the id, OR the name, type and content. Return the boolean
   ``True`` if the operation is successful.
-  **Record sets** Remove only the record that matches all the filters.

   -  If the content is not specified, remove the record set.
   -  If the record set is empty after the removal, remove
      the record set.
   -  If not, remove only the value that matches. Do not change the other
      records.

-  **No Match** Do nothing. **DO NOT** raise an exception.

.. _developer guide: ./developer_guide.html

Code documentation
==================

This section describes the public API of the Lexicon code (classes, methods and functions).
Use this API to implement a new provider, or to use Lexicon as a library in another project.

Module `lexicon.client`
-----------------------

.. automodule:: lexicon.client
   :members:

Module `lexicon.interfaces`
---------------------------

.. automodule:: lexicon.interfaces
   :members:

Module `lexicon.config`
-----------------------

.. automodule:: lexicon.config
   :members:

Module `lexicon.exceptions`
---------------------------

.. automodule:: lexicon.exceptions
   :members:
