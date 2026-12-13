===============
Developer guide
===============

Thank you for your help! There are many DNS services, and many of them require paid accounts.
Thus, it is hard for the Lexicon team to develop all ``lexicon`` providers alone.
We want to make contributions to ``lexicon`` as easy as possible, so that you can automate
your favorite DNS service. Contributors must follow the guidelines below, so that we can
control the project.

Prepare a development environment
=================================

1. Fork the repository. Then clone your fork:

   .. code-block:: bash

       git clone git@github.com:your-username/dns-lexicon.git

2. Install UV if it is not installed:

   .. code-block:: bash

       # On Linux / WSL2
       curl -LsSf https://astral.sh/uv/install.sh | sh

   .. code-block:: powershell

       # On Windows (powershell)
       powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"

3. Configure the virtual environment with the dependencies of all providers:

   .. code-block:: bash

       cd dns-lexicon
       uv sync --extra full

4. Activate the virtual environment:

   .. code-block:: bash

       # On Linux / WSL2
       source .venv/bin/activate

   .. code-block:: powershell

       # On Windows (powershell)
       ./.venv/Scripts/activate

5. Make sure that all tests pass:

   .. code-block:: bash

       uvx --with tox-uv tox

To test one provider, use this command:

.. code-block:: bash

    pytest tests/providers/test_foo.py

.. note::

    By default, the tests replay the recordings in ``tests/fixtures/cassettes``.
    They do not send requests to the real DNS provider APIs.

Changelog
=========

Do not edit ``CHANGELOG.md`` directly. Instead, add a fragment file to the ``changelog.d``
directory. Use the name ``<MR number>.<type>.md``. The type is one of ``added``, ``modified``,
``fixed``, ``deprecated`` or ``removed``. For more data, see ``changelog.d/README.md``.
At release time, a script compiles the fragments into ``CHANGELOG.md``.

Add a new DNS provider
======================

When your development environment is ready, you can add a new provider.
Lexicon connects the providers automatically. For this, you must create this Python module
for all the code of your provider:

 - ``src/lexicon/_private/providers/foo.py``

Replace ``foo`` with the name of the DNS service, in lowercase,
without spaces or special characters (for example, ``cloudflare``).

Your provider module **must** contain a class with the name ``Provider``. This class must inherit
from the Provider_ interface (defined in the ``interfaces.py`` file). This class **must** implement
these abstract methods of the interface:

  - ``authenticate``
  - ``create_record``
  - ``list_records``
  - ``update_record``
  - ``delete_record``
  - ``get_ns_domains`` (static method)
  - ``configure_parser`` (static method)

If your provider sends HTTP requests to the provider API, you should also implement
this optional method:

  - ``_request``

Read the "Provider conventions" section of the `technical workbook`_. Make sure that
the ``authenticate`` and ``*_record(s)`` methods follow the correct behavior and API contracts.

The static method ``get_ns_domains`` returns the list of domains (not the FQDNs) of the nameservers
of the DNS provider. For example, Google Cloud DNS uses nameservers with FQDNs like
``ns-cloud-c1.googledomains.com``. Thus, ``get_ns_domains`` returns ``['googledomains.com']``.
Items can also be compiled regular expressions. Lexicon matches them against the nameserver domains.

Lexicon calls the static method ``configure_parser`` to add the provider-specific command-line arguments.
For example, if you define the two CLI arguments ``--auth-username`` and ``--auth-token``, your
provider gets their values with ``self._get_provider_option('auth_username')``
and ``self._get_provider_option('auth_token')``.

Use ``self._get_lexicon_ttl()`` to read the TTL that the user requested:

- If the user did not specify a TTL, this method returns the default TTL
  (``Provider.DEFAULT_TTL``, 3600 seconds). ``create_record`` needs this value.
- In ``update_record``, the correct call depends on the provider API:

  - If the API keeps the current TTL of a record when the request does not contain a TTL,
    use ``self._get_lexicon_ttl(use_default=False)``. When the user did not specify a TTL,
    this call returns ``None``. Thus, the record keeps its TTL, and Lexicon does not reset it to the default.
  - If the API resets the TTL (or requires a TTL) when the request does not contain a TTL,
    continue to use the default.

.. note::

    Important notes:

    - ``lexicon`` works with many versions of Python. Thus, the CI tests your code
      with Python 3.11 and 3.15 on Windows, Linux and macOS.
    - If your provider has specific dependencies, you must configure them in the ``pyproject.toml``
      file.

    In the ``[project.optional-dependencies]`` block:

    - create a new extra group for your provider, with the list of its optional dependencies.
    - add the same optional dependencies to the extra group ``full``.

    .. code-block:: toml

        [project.optional-dependencies]
        mycustomprovider = ["additionalpackage >= 1"]
        full = [
            "additionalpackage >= 1",
        ]

.. _Provider: https://github.com/dns-lexicon/dns-lexicon/blob/main/src/lexicon/interfaces.py
.. _cloudflare.py: https://github.com/dns-lexicon/dns-lexicon/blob/main/src/lexicon/_private/providers/cloudflare.py
.. _technical workbook: ./technical_workbook.html

Test your provider
==================

Static code analysis
--------------------

A linter (ruff) and a type checker (mypy) analyze the project code. Both
analyses must pass. To run them, use these commands:

.. code-block:: bash

    uvx --with tox-uv tox -e lint
    uvx --with tox-uv tox -e mypy

Test against the live API
-------------------------

First, check that your provider is available in the CLI:

.. code-block:: bash

    lexicon foo --help

If all is correct, you get a help page that is specific
to your provider. This page includes your custom optional arguments.

Then, run some manual commands against your provider. Check that
all operations work as you expect:

.. code-block:: bash

    lexicon foo list example.com TXT
    lexicon foo create example.com TXT --name demo --content "fake content"

When your provider works correctly, run the integration test suite against it.
This suite checks that your provider gives the same responses as all other ``lexicon`` providers.
``lexicon`` uses ``vcrpy`` to record the actual HTTP requests to the API of your DNS service.
The tests then use these recordings again.

To do this, create this file:

 - ``tests/providers/test_foo.py``

Then, put this template in the file:

.. code-block:: python

    """Integration tests for Foo"""
    from unittest import TestCase

    from integration_tests import IntegrationTestsV2

    # Extends IntegrationTestsV2 to use the extended tests suite.
    class TestFooProvider(IntegrationTestsV2):
        """Integration tests for Foo provider"""

        provider_name = 'foo'
        domain = 'example.com'

        def _filter_post_data_parameters(self):
            return ['login_token']

        def _filter_headers(self):
            return ['Authorization']

        def _filter_query_parameters(self):
            return ['secret_key']

        def _filter_response(self, response):
            """See `IntegrationTests._filter_response` for more information on how
            to filter the provider response."""
            return response

Replace all instances of ``foo`` or ``Foo`` with the name of your provider.
``domain`` should be a real domain that you registered with your provider. Some providers
have a sandbox or test environment that does not require you to prove that you own the domain.

The ``_filter_*`` methods remove your credentials from the
``vcrpy`` recordings. For examples, see the recordings of other
providers in the `tests/fixtures/cassettes/`_ subfolders.

Then, set the environment variables for the tests. The CLI can ask for user input, but
the test suite cannot. Thus, give all CLI arguments that contain secrets (like ``--auth-*``)
with environment variables that have the prefix ``LEXICON_FOO_``.

For example, if your provider has a ``--auth-token`` CLI argument, set its value
with the ``LEXICON_FOO_AUTH_TOKEN`` environment variable.

Also, give all required arguments that are not secrets in the code, with the
``_test_parameters_overrides()`` method. For an example, see `test_powerdns.py`_.

.. _tests/fixtures/cassettes/: https://github.com/dns-lexicon/dns-lexicon/tree/main/tests/fixtures/cassettes
.. _test_powerdns.py: https://github.com/dns-lexicon/dns-lexicon/blob/main/tests/providers/test_powerdns.py

Add new test recordings
-----------------------

Now, run the ``pytest`` suite again in a different mode: the live test mode.
In the default test mode, the tests replay the existing recordings. In the live mode, the tests send
requests to the real DNS provider API, and pytest generates the recordings for your provider automatically.

To run the ``pytest`` suite in the live test mode, set the environment
variable ``LEXICON_LIVE_TESTS`` to ``true``:

.. code-block:: bash

	LEXICON_LIVE_TESTS=true pytest tests/providers/test_foo.py

.. note::

    As in the previous section, give the necessary authentication parameters
    as environment variables to the shell that runs the integration tests.

If one or more integration tests fail on your provider, do these steps:

#. Remove the recordings that the tests created.
#. Correct your code.
#. Run the tests again.

.. code-block:: bash

    rm -rf tests/fixtures/cassettes/foo/IntegrationTests

When all your tests pass, make sure that the ``tests/fixtures/cassettes/foo/IntegrationTests``
folder contains no sensitive data. Then, ``git add`` the full folder.

.. code-block:: bash

    git add tests/fixtures/cassettes/foo/IntegrationTests

Finally, push your changes to your GitHub fork, and open a PR.

Skip some tests
---------------

Do not use the snippets below unless it is necessary. This guide shows them
only to make the documentation complete.

In your ``tests/providers/test_foo.py`` file, you can use ``@pytest.mark.skip`` to skip
a test that does not apply to your provider (and that can never pass):

.. code-block:: python

    @pytest.mark.skip(reason="can not set ttl when creating/updating records")
    def test_provider_when_calling_list_records_after_setting_ttl(self):
        return

You can also skip the extended test suite. To do this, make your provider test class inherit
from ``IntegrationTestsV1`` instead of ``IntegrationTestsV2``:

.. code-block:: python

    from integration_tests import IntegrationTestsV1

    class TestFooProvider(IntegrationTestsV1):
        """Integration tests for Foo provider"""

        ...

CODEOWNERS file
===============

Finally, add your name to the `CODEOWNERS file`_ in the root of the repository.
The maintainer uses this file to find whom to contact when the test suites change
and a provider needs new recordings.

.. _CODEOWNERS file: https://github.com/dns-lexicon/dns-lexicon/blob/main/CODEOWNERS
