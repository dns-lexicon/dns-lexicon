"""Integration tests for Dreamhost"""

import pytest
from integration_tests import IntegrationTestsV2

from lexicon._private.providers.dreamhost import Provider
from lexicon.exceptions import LexiconError


# Hook into testing framework by inheriting unittest.TestCase and reuse
# the tests which *each and every* implementation of the interface must
# pass, by inheritance from integration_tests.IntegrationTests
class TestDreamhostProvider(IntegrationTestsV2):
    """TestCase for Dreamhost"""

    provider_name = "dreamhost"
    domain = "lexicon-example.com"

    def _filter_headers(self):
        return ["Authorization"]

    def _test_parameters_overrides(self):
        return {"retry_wait_time": 1}

    @pytest.mark.skip(reason="can not set ttl when creating/updating records")
    def test_provider_when_calling_list_records_after_setting_ttl(self):
        return

    def test_identifier(self):
        """Test _identifier and _id_to_criteria"""
        api_record = {
            "name": "www",
            "domain": "www.example.com",
            "type": "A",
            "value": "1.2.3.4",
        }
        identifier = Provider._identifier(api_record)

        assert Provider._id_to_criteria(identifier) == {
            "name": "www",
            "type": "A",
            "value": "1.2.3.4",
        }

    def test_fields_simple_types(self):
        """Test _fields for the record types with one value"""
        assert Provider._fields("A", "www", "1.2.3.4") == {"ip": "1.2.3.4"}
        assert Provider._fields("AAAA", "www", "2001:db8::1") == {"ip": "2001:db8::1"}
        assert Provider._fields("TXT", "@", "token") == {"content": "token"}
        assert Provider._fields("CNAME", "docs", "docs.example.com") == {
            "content": "docs.example.com"
        }

    def test_fields_srv(self):
        """Test _fields for a SRV record"""
        assert Provider._fields(
            "SRV", "_sip._tcp.sub", "10 5 5060 sip.example.com"
        ) == {
            "priority": 10,
            "weight": 5,
            "port": 5060,
            "content": "sip.example.com",
            "symbolicName": "sip",
            "protocol": "tcp",
            "sub": "sub",
        }
        with pytest.raises(LexiconError):
            Provider._fields("SRV", "www", "10 5 5060 sip.example.com")

    def test_fields_caa(self):
        """Test _fields for a CAA record"""
        assert Provider._fields("CAA", "@", '0 issue "letsencrypt.org"') == {
            "flag": 0,
            "tag": "issue",
            "value": "letsencrypt.org",
        }
