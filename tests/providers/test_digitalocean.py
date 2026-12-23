"""Integration tests for DigitalOcean"""

from unittest.mock import patch

import pytest
from integration_tests import IntegrationTestsV2


# Hook into testing framework by inheriting unittest.TestCase and reuse
# the tests which *each and every* implementation of the interface must
# pass, by inheritance from define_tests.TheTests
class TestDigitalOceanProvider(IntegrationTestsV2):
    """TestCase for DigitalOcean"""

    provider_name = "digitalocean"
    domain = "foxwoodswebsites.com"

    def _filter_headers(self):
        return ["Authorization"]

    @pytest.mark.skip(reason="new test, missing recording")
    def test_provider_when_calling_update_record_should_modify_record_name_specified(
        self,
    ):
        return

    # DigitalOcean gives "@" as the name of an apex record.
    def _provider_listing_apex(self):
        provider = self.provider_module.Provider(self._test_config())
        provider.domain_id = self.domain
        records = [
            {"id": 1, "type": "A", "name": "@", "data": "192.0.2.1", "ttl": 1800},
            {"id": 2, "type": "A", "name": "www", "data": "192.0.2.2", "ttl": 1800},
        ]
        return provider, {"domain_records": records, "links": {}}

    @pytest.mark.parametrize("name", [domain, f"{domain}.", "@", f"@.{domain}"])
    def test_provider_when_calling_delete_record_by_name_should_delete_apex_record(
        self, name
    ):
        provider, payload = self._provider_listing_apex()
        with (
            patch.object(provider, "_get", return_value=payload),
            patch.object(provider, "_delete") as delete,
        ):
            assert provider.delete_record(None, "A", name)
        delete.assert_called_once_with(f"/domains/{self.domain}/records/1")

    def test_provider_when_calling_list_records_should_name_apex_record_by_zone(self):
        provider, payload = self._provider_listing_apex()
        with patch.object(provider, "_get", return_value=payload):
            assert [record["name"] for record in provider.list_records()] == [
                self.domain,
                f"www.{self.domain}",
            ]

    def test_provider_when_calling_create_record_should_send_apex_name(self):
        provider, payload = self._provider_listing_apex()
        with (
            patch.object(provider, "_get", return_value=payload),
            patch.object(provider, "_post") as post,
        ):
            # The record is there: nothing is sent.
            assert provider.create_record("A", self.domain, "192.0.2.1")
            post.assert_not_called()
            assert provider.create_record("A", self.domain, "192.0.2.3")
        assert post.call_args.args[1]["name"] == "@"
