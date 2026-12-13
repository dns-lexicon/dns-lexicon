==========
User guide
==========

Installation
============

Using pip
---------

.. warning::

    When you use pip, install Lexicon in a Python virtual environment.
    This prevents conflicts between the Python modules that your OS packages install
    and the modules that pip installs (see https://docs.python-guide.org/dev/virtualenvs/).

To use Lexicon as a CLI application, run this command:

.. code-block:: bash

    $ pip install dns-lexicon

Some providers (for example Route53 and OCI) need more dependencies. You can install
these `provider-specific dependencies`_ separately:

.. _provider-specific dependencies: https://github.com/dns-lexicon/dns-lexicon/blob/main/pyproject.toml

.. code-block:: bash

    $ pip install dns-lexicon[route53]

To install Lexicon with the dependencies of all providers, run this command:

.. code-block:: bash

    $ pip install dns-lexicon[full]

You can also install the latest version directly from the repository:

.. code-block:: bash

    $ pip install git+https://github.com/dns-lexicon/dns-lexicon.git

To do the same with the dependencies of the Route53 provider, run this command:

.. code-block:: bash

    $ pip install git+https://github.com/dns-lexicon/dns-lexicon.git#egg=dns-lexicon[route53]

Using Docker
------------

A Docker image of Lexicon is available in the GitHub Container Registry. The name of the image is ``ghcr.io/dns-lexicon/dns-lexicon``.

You can use the latest version, or you can pin a specific version. For example, use ``ghcr.io/dns-lexicon/dns-lexicon:3.20.1`` to get version ``3.20.1``.

To run Lexicon, give the Lexicon CLI flags directly to the Docker image:

.. code-block:: bash

    $ docker run --rm ghcr.io/dns-lexicon/dns-lexicon --help

Using your OS package manager
-----------------------------

Many Linux distributions supply Lexicon. To find a package, search for `lexicon` or `dns-lexicon` on https://pkgs.org.

Usage
=====

.. code-block:: bash

    $ lexicon -h
    usage: lexicon [-h] [--version] [--delegated DELEGATED] [--config-dir CONFIG_DIR] [--resolve-zone-name]
                  {aliyun,...,zonomi}
                  ...

    Create, Update, Delete, List DNS entries

    positional arguments:
      {aliyun,...,zonomi}
                            specify the DNS provider to use
        aliyun              aliyun provider
        ...
        zonomi              zonomi provider

    optional arguments:
      -h, --help            show this help message and exit
      --version             show the current version of lexicon
      --delegated DELEGATED
                            specify the delegated domain (may not needed if --resolve-zone-name is set)
      --config-dir CONFIG_DIR
                            specify the directory where to search lexicon.yml and lexicon_[provider].yml configuration files (default: current directory).
      --resolve-zone-name   trigger an active resolution of the zone name for the given domain using DNS queries

Examples of Lexicon CLI commands:

.. code-block:: bash

    # set the environment variables of the provider:
    export LEXICON_CLOUDFLARE_USERNAME="myusername@example.com"
    export LEXICON_CLOUDFLARE_TOKEN="cloudflare-api-token"

    # list all TXT records on cloudflare
    lexicon cloudflare list example.com TXT

    # create a new TXT record on cloudflare
    lexicon cloudflare create www.example.com TXT --name="_acme-challenge.www.example.com." --content="challenge token"

    # delete a TXT record on cloudflare
    lexicon cloudflare delete www.example.com TXT --name="_acme-challenge.www.example.com." --content="challenge token"
    lexicon cloudflare delete www.example.com TXT --identifier="cloudflare record id"

Configuration
=============

Authentication
--------------

Most supported DNS services supply an API token. But each service does authentication in a different way.
Lexicon tries to use the same CLI flags for authentication on all services:

- ``--auth-username`` - For DNS services that require it. Usually, this is the account ID or the email address.
- ``--auth-password`` - For DNS services that do not supply an API token. Usually, this is the account password.
- ``--auth-token`` - The most common authentication method. This is the API token that the DNS service supplies.

To see all the ``--auth-*`` flags of one service, read the help of that service:
``lexicon cloudflare -h``

Environment variables
---------------------

You can give the authentication data in environment variables instead of CLI flags.
Each pair of DNS service and authentication flag has one environment variable, with this name format:
``LEXICON_{DNS Provider Name}_{Auth Type}``

For example, when you run ``lexicon cloudflare ...``, you do not have to give the ``--auth-username`` and
``--auth-token`` flags. You can set the ``LEXICON_CLOUDFLARE_USERNAME`` and ``LEXICON_CLOUDFLARE_TOKEN``
environment variables instead.

You can also set the Lexicon general options with environment variables that have the ``LEXICON_`` prefix.
For example, use ``LEXICON_DELEGATED`` to set the ``--delegated`` option. The next section tells the purpose
of this option.

.. code-block:: bash

    LEXICON_DELEGATED=foo.example.com

Resolution of the zone name
---------------------------

For the domain that you give, Lexicon must find the actual DNS zone name to query.

For second-level domains (like ``example.com``), this is easy. For higher-level domains, it is not easy.
For example, the ``example.com`` DNS zone can delegate the subdomain ``sub.example.com`` to
another DNS zone. In this case, for a request on ``sub.example.com``, Lexicon must find that the zone name is
``sub.example.com`` and not ``example.com``.

Lexicon gives two ways to solve this problem.

TLDextract & ``--delegated``
''''''''''''''''''''''''''''

By default, Lexicon uses the tldextract_ library to guess the actual zone name from the known top-level
domains (TLDs). This works well for second-level domains. For example, it guesses that the zone name of
``www.domain.net`` is ``domain.net``.

By default, Lexicon keeps the ``tldextract`` cache in ``~/.lexicon_tld_set``. ``~`` is the home directory of the
current user. To change this path, use the ``TLDEXTRACT_CACHE_PATH`` environment variable.

For example, to keep the ``tldextract`` cache in ``/my/path/to/tld_cache``, run Lexicon
like this from a Linux shell:

.. code-block:: bash

    TLDEXTRACT_CACHE_PATH=/my/path/to/tld_cache lexicon myprovider create www.example.net TXT ...

.. _tldextract: https://pypi.org/project/tldextract/

Some higher-level domains have their own DNS zone, for example ``sub.domain.net``. For these domains, Lexicon
guesses incorrectly that the zone name is ``domain.net``. To give the correct zone name to Lexicon, use the
``--delegated`` flag with the actual zone name.

For example:

.. code-block:: bash

    # Create the TXT record "bar" on FQDN "foo.sub.domain.net" in the DNS zone of domain "sub.domain.net"
    lexicon --delegated=sub.domain.net cloudflare create sub.domain.net TXT --name=foo --content=bar

Use of ``--resolve-zone-name``
''''''''''''''''''''''''''''''

Lexicon 3.17.0 added a more recent method. Lexicon uses ``dnspython`` to ask the DNS servers for the actual
zone name of a domain. With this method, Lexicon does not use ``tldextract``.

With the example of the previous section, Lexicon then finds directly that the zone name is
``sub.domain.net`` and not ``domain.net``.

This option is off by default. To turn it on, give the ``--resolve-zone-name`` flag to Lexicon.

For example:

.. code-block:: bash

    # Create the TXT record "bar" on FQDN "foo.sub.domain.net" in the DNS zone of domain "sub.domain.net"
    lexicon --resolve-zone-name cloudflare create sub.domain.net TXT --name=foo --content=bar

In most cases, you do not need the ``--delegated`` flag. But you can use it to replace the
zone name that Lexicon found.

Integration
===========

You can use Lexicon with other tools and processes to manage DNS records.

Let's Encrypt instructions
--------------------------

Lexicon has an example `dehydrated hook file`_ that you can use for all supported providers.
To use it, set the PROVIDER environment variable.

.. code-block:: bash

    PROVIDER=cloudflare dehydrated --cron --hook dehydrated.default.sh --challenge dns-01

You can also use Lexicon with Certbot_ and the included `Certbot hook file`_. This file needs configuration.

.. _dehydrated hook file: examples/dehydrated.default.sh
.. _Certbot: https://certbot.eff.org/
.. _Certbot hook file: examples/certbot.default.sh

Docker
------

Lexicon includes an example Dockerfile. You can use it to generate certificates for your website automatically.
