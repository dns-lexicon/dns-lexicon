# pylint: disable=missing-docstring
import os

import dns.name
import dns.resolver
import pytest

import lexicon.client
from lexicon.config import ConfigResolver


def test_client_basic_init(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == options["domain"]
    assert client.config.resolve("lexicon:type") == options["type"]


def test_client_legacy_init(monkeypatch, mock_provider):
    monkeypatch.setenv("LEXICON_FAKEPROVIDER_AUTH_KEY", "MY_KEY")
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
    }
    with pytest.deprecated_call():
        client = lexicon.client.Client(options)

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == options["domain"]
    assert client.config.resolve("lexicon:type") == options["type"]
    assert client.config.resolve("lexicon:fakeprovider:auth_key") == "MY_KEY"


def test_client_init_when_domain_includes_subdomain_should_strip(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "example.com"
    assert client.config.resolve("lexicon:type") == options["type"]


def test_client_init_with_delegated_domain_name(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.sub.example.com",
        "delegated": "sub",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "sub.example.com"
    assert client.config.resolve("lexicon:type") == options["type"]


def test_client_init_with_delegated_domain_fqdn(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.sub.example.com",
        "delegated": "sub.example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "sub.example.com"
    assert client.config.resolve("lexicon:type") == options["type"]


def test_client_init_with_same_delegated_domain_fqdn(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "delegated": "example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "example.com"
    assert client.config.resolve("lexicon:type") == options["type"]


def test_client_init_when_missing_provider_should_fail():
    options = {"action": "list", "domain": "example.com", "type": "TXT"}
    with pytest.raises(AttributeError):
        lexicon.client.Client(ConfigResolver().with_dict(options))


def test_client_init_when_missing_action_should_fail():
    options = {"provider_name": "fakeprovider", "domain": "example.com", "type": "TXT"}
    with pytest.raises(AttributeError):
        lexicon.client.Client(ConfigResolver().with_dict(options)).execute()


def test_client_init_when_missing_domain_should_fail():
    options = {"provider_name": "fakeprovider", "action": "list", "type": "TXT"}
    with pytest.raises(AttributeError):
        lexicon.client.Client(ConfigResolver().with_dict(options))


def test_client_init_when_missing_type_should_fail(mock_provider):
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "example.com",
    }
    with pytest.raises(AttributeError):
        lexicon.client.Client(ConfigResolver().with_dict(options)).execute()


def test_client_parse_env_with_no_keys_should_do_nothing(monkeypatch, mock_provider):
    if os.environ.get("LEXICON_FAKEPROVIDER_TOKEN"):
        monkeypatch.delenv("LEXICON_FAKEPROVIDER_TOKEN")
    if os.environ.get("LEXICON_FAKEPROVIDER_USERNAME"):
        monkeypatch.delenv("LEXICON_FAKEPROVIDER_USERNAME")
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options).with_env())

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "example.com"
    assert client.config.resolve("lexicon:type") == options["type"]
    assert client.config.resolve("lexicon:fakeprovider:auth_token") is None
    assert client.config.resolve("lexicon:fakeprovider:auth_username") is None


def test_client_parse_env_with_auth_keys(monkeypatch, mock_provider):
    monkeypatch.setenv("LEXICON_FAKEPROVIDER_TOKEN", "test-token")
    monkeypatch.setenv("LEXICON_FAKEPROVIDER_USERNAME", "test-username@example.com")
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options).with_env())

    assert client.provider_name == options["provider_name"]
    assert client.config.resolve("lexicon:action") == options["action"]
    assert client.config.resolve("lexicon:domain") == "example.com"
    assert client.config.resolve("lexicon:type") == options["type"]
    assert client.config.resolve("lexicon:fakeprovider:auth_token") == "test-token"
    assert (
        client.config.resolve("lexicon:fakeprovider:auth_username")
        == "test-username@example.com"
    )


def test_client_init_with_resolve_zone_name_default_uses_tldextract(
    monkeypatch, mock_provider
):
    def fail(*_args, **_kwargs):
        raise AssertionError("dns.resolver must not be used")

    monkeypatch.setattr(dns.resolver, "zone_for_name", fail)
    # Direct library usage of Client: the option is not defined at all
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.config.resolve("lexicon:domain") == "example.com"


def test_client_init_with_resolve_zone_name_false_uses_tldextract(
    monkeypatch, mock_provider
):
    def fail(*_args, **_kwargs):
        raise AssertionError("dns.resolver must not be used")

    monkeypatch.setattr(dns.resolver, "zone_for_name", fail)
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
        # the CLI always defines the option; store_true defaults to False
        "resolve_zone_name": False,
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.config.resolve("lexicon:domain") == "example.com"


def test_client_init_with_resolve_zone_name_true_uses_dns_resolver(
    monkeypatch, mock_provider
):
    monkeypatch.setattr(
        dns.resolver, "zone_for_name", lambda *_: dns.name.from_text("example.com.")
    )
    options = {
        "provider_name": "fakeprovider",
        "action": "list",
        "domain": "www.example.com",
        "type": "TXT",
        "resolve_zone_name": True,
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.config.resolve("lexicon:domain") == "example.com"


def test_client_init_raises_when_extras_missing(monkeypatch, extras_provider):
    from lexicon import client as client_module
    from lexicon.exceptions import ProviderNotAvailableError

    monkeypatch.setattr(client_module, "_is_installed", lambda pkg: False)
    options = {
        "provider_name": "extrasprovider",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
    }
    with pytest.raises(ProviderNotAvailableError) as exc_info:
        lexicon.client.Client(ConfigResolver().with_dict(options))
    assert "--use-alt" in str(exc_info.value)


def test_client_init_does_not_raise_when_extras_missing_with_use_alt(
    monkeypatch, extras_provider
):
    from lexicon import client as client_module

    monkeypatch.setattr(client_module, "_is_installed", lambda pkg: False)
    options = {
        "provider_name": "extrasprovider",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
        "extrasprovider": {"use_alt": "yes"},
    }
    lexicon.client.Client(ConfigResolver().with_dict(options))


def test_client_init_does_not_raise_when_extras_installed(monkeypatch, extras_provider):
    from lexicon import client as client_module

    monkeypatch.setattr(client_module, "_is_installed", lambda pkg: True)
    options = {
        "provider_name": "extrasprovider",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
    }
    lexicon.client.Client(ConfigResolver().with_dict(options))


# TODO: add tests for Provider loading?


def test_client_init_with_auto_provider():
    # auto.Provider doesn't inherit from interfaces.Provider (it delegates to
    # the provider it resolves), but the client calls the extras classmethods
    # on it like on any other provider before instantiating it.
    options = {
        "provider_name": "auto",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
    }
    client = lexicon.client.Client(ConfigResolver().with_dict(options))

    assert client.provider_name == "auto"


def test_auto_provider_checks_resolved_provider_extras(monkeypatch):
    # The client only checks the extras of "auto", which has none; auto must
    # check those of the provider it resolves, here gransy without zeep.
    from lexicon import client as client_module
    from lexicon._private.providers import auto
    from lexicon.exceptions import ProviderNotAvailableError

    monkeypatch.setattr(client_module, "_is_installed", lambda pkg: pkg != "zeep")
    options = {
        "provider_name": "auto",
        "action": "list",
        "domain": "example.com",
        "type": "TXT",
        "auto": {"mapping_override": "example.com:gransy"},
    }
    provider = auto.Provider(ConfigResolver().with_dict(options))

    with pytest.raises(ProviderNotAvailableError) as exc_info:
        provider.authenticate()
    assert "--auth-token" in str(exc_info.value)
