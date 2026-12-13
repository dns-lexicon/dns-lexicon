"""Integration tests for DreamHost"""

import pytest
from integration_tests import IntegrationTestsV2

from lexicon._private.providers.dreamhost import Provider
from lexicon.exceptions import LexiconError


# Hook into testing framework by inheriting unittest.TestCase and reuse
# the tests which *each and every* implementation of the interface must
# pass, by inheritance from integration_tests.IntegrationTests
class TestDreamhostProvider(IntegrationTestsV2):
    """TestCase for DreamHost"""

    provider_name = "dreamhost"
    domain = "lexicon-example.com"

    def _filter_headers(self):
        return ["Authorization"]

    def _test_parameters_overrides(self):
        return {"poll_interval": 0}

    @pytest.mark.skip(reason="the DreamHost API has no TTL")
    def test_provider_when_calling_list_records_after_setting_ttl(self):
        return


def test_identifier_round_trip():
    """An identifier gives back the name, type and value of the record"""
    dreamhost_record = {
        "name": "www",
        "domain": "www.example.com",
        "type": "A",
        "value": "192.0.2.10",
        "fields": {"ip": "192.0.2.10"},
    }

    identifier = Provider._identifier(dreamhost_record)

    assert Provider._id_to_criteria(identifier) == {
        "name": "www",
        "type": "A",
        "value": "192.0.2.10",
    }


def test_invalid_identifier():
    """An identifier that Lexicon did not make is rejected"""
    with pytest.raises(LexiconError):
        Provider._id_to_criteria("not-an-identifier")


def test_srv_fields():
    """An SRV record is split into its fields"""
    assert Provider._srv_fields("_sip._tcp.voice", "10 20 5060 sip.example.com") == {
        "priority": 10,
        "weight": 20,
        "port": 5060,
        "content": "sip.example.com",
        "symbolicName": "sip",
        "protocol": "tcp",
        "sub": "voice",
    }


def test_caa_fields():
    """A CAA record is split into its fields"""
    assert Provider._caa_fields('0 issue "letsencrypt.org"') == {
        "flag": 0,
        "tag": "issue",
        "value": "letsencrypt.org",
    }
