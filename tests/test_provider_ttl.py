"""
Ensure that an unspecified TTL is distinguishable from an explicit one (see #107):
the default TTL is not injected in the config, and is only applied by providers
through Provider._get_lexicon_ttl().
"""

import pytest

from lexicon.config import ConfigResolver
from lexicon.interfaces import Provider


class _DummyProvider(Provider):
    def authenticate(self):
        pass

    def create_record(self, rtype, name, content):
        return True

    def list_records(self, rtype=None, name=None, content=None):
        return []

    def update_record(self, identifier=None, rtype=None, name=None, content=None):
        return True

    def delete_record(self, identifier=None, rtype=None, name=None, content=None):
        return True

    @staticmethod
    def get_ns_domains():
        return []

    @staticmethod
    def configure_parser(parser):
        pass


def _resolver_config(ttl=None):
    config = {"provider_name": "dummy", "domain": "example.com"}
    if ttl is not None:
        config["ttl"] = ttl
    return ConfigResolver().with_dict(config)


def _legacy_config(ttl=None):
    config = {"provider_name": "dummy", "domain": "example.com"}
    if ttl is not None:
        config["ttl"] = ttl
    return config


@pytest.mark.filterwarnings("ignore:Legacy configuration object:DeprecationWarning")
@pytest.mark.parametrize("build_config", [_resolver_config, _legacy_config])
def test_unspecified_ttl(build_config):
    provider = _DummyProvider(build_config())

    assert provider._get_lexicon_option("ttl") is None
    assert provider._get_lexicon_ttl() == Provider.DEFAULT_TTL == 3600
    assert provider._get_lexicon_ttl(use_default=False) is None


@pytest.mark.filterwarnings("ignore:Legacy configuration object:DeprecationWarning")
@pytest.mark.parametrize("build_config", [_resolver_config, _legacy_config])
@pytest.mark.parametrize("ttl", [300, 3600])
def test_explicit_ttl(build_config, ttl):
    provider = _DummyProvider(build_config(ttl))

    assert provider._get_lexicon_option("ttl") == ttl
    assert provider._get_lexicon_ttl() == ttl
    assert provider._get_lexicon_ttl(use_default=False) == ttl


def test_default_ttl_can_be_overridden_by_provider():
    class _OtherDefaultProvider(_DummyProvider):
        DEFAULT_TTL = 600

    provider = _OtherDefaultProvider(_resolver_config())

    assert provider._get_lexicon_ttl() == 600
    assert provider._get_lexicon_ttl(use_default=False) is None
