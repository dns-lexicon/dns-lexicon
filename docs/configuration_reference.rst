=======================
Configuration reference
=======================

Providers options
=================

.. include:: providers_options.rst

Passing provider options to Lexicon
===================================

You can give a provider option to Lexicon in three ways. The examples below use a
provider option with the name ``auth_token``.

#. With a **CLI flag**: give the flag ``--auth-token`` to Lexicon when you run it. For example:

  .. code-block:: bash

        $ lexicon cloudflare create domain.net TXT --name foo --content bar --auth-token YOUR_TOKEN

#. With an **environment variable**: set the environment variable ``LEXICON_CLOUDFLARE_AUTH_TOKEN``. For example:

  .. code-block:: bash

        $ LEXICON_CLOUDFLARE_AUTH_TOKEN=YOUR_TOKEN lexicon cloudflare create domain.net TXT --name foo --content bar

#. With a **configuration file**: write a configuration file that contains the provider options. For example:

  .. code-block:: bash

        $ cat /path/to/config/lexicon.yml
        cloudflare:
          auth_token: YOUR_TOKEN
        $ lexicon --config-dir /path/to/config cloudflare create domain.net TXT --name foo --content bar

  .. note::

        Lexicon looks for two types of configuration files in the ``--config-dir`` directory.
        By default, this is the current working directory. The two types are:

        * a general configuration file with the name ``lexicon.yml``.
        * a provider-specific configuration file with the name ``lexicon_[PROVIDER_NAME].yml``.

        In a general configuration file, set the provider options under a key with the name of the provider:

        .. code-block:: yaml

            # /path/to/config/lexicon.yml
            cloudflare:
              auth_token: YOUR_TOKEN

        In a provider-specific configuration file, set the provider options at the root:

        .. code-block:: yaml

            # /path/to/config/lexicon_cloudflare.yml
            auth_token: YOUR_TOKEN

Passing general options to Lexicon
==================================

General options are options that are not specific to a provider, like ``delegated``. You can give them
in the same ways as the provider options: CLI flag, environment variable or configuration file.
In a configuration file, set general options at the root of the general configuration file.
You cannot set them in provider-specific configuration files.

.. code-block:: yaml

    # /path/to/config/lexicon.yml
    delegated: domain.net
    cloudflare:
      ...

The ``auto`` provider
=====================

The ``auto`` provider is a special provider. It finds the actual provider at run time, from the domain
that you give to Lexicon. To do this, it does these steps:

#. It resolves the nameservers of the DNS zone of this domain.
#. It finds the related DNS provider in an internal map. This map links each DNS provider to its known nameservers.

For example, if CloudFlare serves ``domain.net``, you can use this command to add a TXT record
in this domain:

.. code-block:: bash

    lexicon auto create domain.net TXT --name foo --content bar

You must still set the options of the actual provider, with CLI flags, environment
variables or configuration files. But on the CLI, when you give an option to ``auto``, add the prefix
``[ACTUAL_PROVIDER]-`` to the option name. For example, give the ``auth_token`` option of ``cloudflare``
with ``--cloudflare-auth-token``.
