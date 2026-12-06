"""Integration tests for EasyDNS

To record against the easyDNS sandbox, set LEXICON_EASYDNS_DOMAIN to a domain of
the sandbox account, beside its LEXICON_EASYDNS_AUTH_USERNAME and
LEXICON_EASYDNS_AUTH_TOKEN, and LEXICON_EASYDNS_API_ENDPOINT to
https://sandbox.rest.easydns.net.  The recordings name easydnstemp.com and the
endpoint below in their place.
"""

import json
import os
from unittest.mock import patch

import pytest
from integration_tests import IntegrationTestsV1, vcr_integration_test

from lexicon.config import DictConfigSource

RECORDED_DOMAIN = "easydnstemp.com"
RECORDED_ENDPOINT = "http://sandbox.rest.easydns.net"


# Hook into testing framework by inheriting unittest.TestCase and reuse
# the tests which *each and every* implementation of the interface must
# pass, by inheritance from define_tests.TheTests
# TODO: migrate to IntegrationTestsV2 and its extended test suite
class TestEasyDnsProvider(IntegrationTestsV1):
    """TestCase for EasyDNS"""

    provider_name = "easydns"

    # The host that a test creates, when it sets one.  Its recording keeps only
    # the records of that host from a listed zone, so that it holds nothing else
    # of the sandbox account.
    kept_host = None

    @property
    def domain(self):
        return os.environ.get("LEXICON_EASYDNS_DOMAIN") or RECORDED_DOMAIN

    @property
    def endpoint(self):
        return os.environ.get("LEXICON_EASYDNS_API_ENDPOINT") or RECORDED_ENDPOINT

    def _test_parameters_overrides(self):
        return {"api_endpoint": self.endpoint}

    def _filter_headers(self):
        return ["Authorization"]

    def _filter_query_parameters(self):
        return ["_key", "_user"]

    def _filter_request(self, request):
        uri = request.uri.replace(self.endpoint, RECORDED_ENDPOINT)
        request.uri = uri.replace(self.domain, RECORDED_DOMAIN)
        if isinstance(request.body, bytes):
            request.body = request.body.replace(
                self.domain.encode(), RECORDED_DOMAIN.encode()
            )
        elif isinstance(request.body, str):
            request.body = request.body.replace(self.domain, RECORDED_DOMAIN)
        return request

    def _filter_response(self, response):
        body = response["body"]["string"].replace(
            self.domain.encode(), RECORDED_DOMAIN.encode()
        )
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if (
            self.kept_host
            and isinstance(payload, dict)
            and isinstance(payload.get("data"), list)
        ):
            payload["data"] = [
                record
                for record in payload["data"]
                if record.get("host") == self.kept_host
            ]
            body = json.dumps(payload).encode()
        response["body"]["string"] = body
        response["headers"].pop("Set-Cookie", None)
        return response

    def _listed(self, provider, rtype, name):
        return [record["content"] for record in provider.list_records(rtype, name)]

    @vcr_integration_test
    def test_provider_when_calling_create_record_for_MX_with_priority_in_content(
        self,
    ):
        self.kept_host = "mx.inline"
        provider = self._construct_authenticated_provider()
        content = f"10 mail.{self.domain}."
        assert provider.create_record("MX", "mx.inline", content)
        assert self._listed(provider, "MX", "mx.inline") == [content]
        assert provider.delete_record(None, "MX", "mx.inline", content)

    @vcr_integration_test
    def test_provider_when_calling_create_record_for_MX_with_priority_option(
        self,
    ):
        self.kept_host = "mx.option"
        config = self._test_config()
        config.add_config_source(DictConfigSource({"priority": "20"}), 0)
        provider = self.provider_module.Provider(config)
        provider.authenticate()
        assert provider.create_record("MX", "mx.option", f"mail.{self.domain}.")
        assert self._listed(provider, "MX", "mx.option") == [f"20 mail.{self.domain}."]
        assert provider.delete_record(None, "MX", "mx.option")

    # easyDNS reads the rdata of an SRV as its whole RDATA, priority first.  An
    # rdata without the priority is malformed, and easyDNS then publishes no
    # change to the zone.  A recording does not match on the body of a request,
    # so this keeps what the provider sent.
    def _sent(self, provider):
        sent = []
        put = provider._put

        def recording_put(url, data=None, **kwargs):
            sent.append((data["prio"], data["rdata"]))
            return put(url, data, **kwargs)

        provider._put = recording_put
        return sent

    @vcr_integration_test
    def test_provider_when_calling_create_record_for_SRV_with_priority_in_content(
        self,
    ):
        self.kept_host = "_imaps._tcp.srv"
        provider = self._construct_authenticated_provider()
        sent = self._sent(provider)
        content = f"10 5 993 mail.{self.domain}."
        assert provider.create_record("SRV", "_imaps._tcp.srv", content)
        assert sent == [(10, content)]
        assert self._listed(provider, "SRV", "_imaps._tcp.srv") == [content]
        assert provider.delete_record(None, "SRV", "_imaps._tcp.srv", content)

    @vcr_integration_test
    def test_provider_when_calling_create_record_for_SRV_with_priority_option(
        self,
    ):
        self.kept_host = "_imaps._tcp.srvopt"
        config = self._test_config()
        config.add_config_source(DictConfigSource({"priority": "20"}), 0)
        provider = self.provider_module.Provider(config)
        provider.authenticate()
        sent = self._sent(provider)
        content = f"20 5 993 mail.{self.domain}."
        assert provider.create_record(
            "SRV", "_imaps._tcp.srvopt", f"5 993 mail.{self.domain}."
        )
        assert sent == [(20, content)]
        assert self._listed(provider, "SRV", "_imaps._tcp.srvopt") == [content]
        assert provider.delete_record(None, "SRV", "_imaps._tcp.srvopt")

    @vcr_integration_test
    def test_provider_when_calling_update_record_should_modify_MX_priority(self):
        self.kept_host = "mx.update"
        provider = self._construct_authenticated_provider()
        assert provider.create_record("MX", "mx.update", f"10 mail.{self.domain}.")
        (record,) = provider.list_records("MX", "mx.update")
        content = f"30 mail.{self.domain}."
        assert provider.update_record(record["id"], "MX", "mx.update", content)
        assert self._listed(provider, "MX", "mx.update") == [content]
        assert provider.delete_record(record["id"])

    # easyDNS reads a CNAME target without its trailing dot as a name inside
    # the zone, and lexicon means it as an absolute name.
    @vcr_integration_test
    def test_provider_when_calling_create_record_for_CNAME_sends_an_absolute_target(
        self,
    ):
        self.kept_host = "cname.absolute"
        provider = self._construct_authenticated_provider()
        sent = self._sent(provider)
        target = f"target.{self.domain}"
        assert provider.create_record("CNAME", "cname.absolute", target)
        assert sent == [(0, f"{target}.")]
        assert self._listed(provider, "CNAME", "cname.absolute") == [target]
        assert provider.delete_record(None, "CNAME", "cname.absolute")

    # A target held without its dot, as the provider sent one before, lists as
    # the name that easyDNS serves for it.
    @vcr_integration_test
    def test_provider_when_calling_list_records_for_CNAME_held_without_its_dot(
        self,
    ):
        self.kept_host = "cname.relative"
        provider = self._construct_authenticated_provider()
        target = f"target.{self.domain}"
        provider._put(
            f"/zones/records/add/{provider.domain_id}/CNAME",
            {
                "type": "CNAME",
                "domain": provider.domain_id,
                "host": "cname.relative",
                "ttl": provider._get_lexicon_option("ttl"),
                "prio": 0,
                "rdata": target,
            },
        )
        assert self._listed(provider, "CNAME", "cname.relative") == [
            f"{target}.{self.domain}"
        ]
        assert provider.delete_record(None, "CNAME", "cname.relative")

    # easyDNS lists the host of an apex record as "" when the record was made
    # through its API, and as "@" when it was made in its console.
    def _provider_listing_apex(self):
        provider = self.provider_module.Provider(self._test_config())
        provider.domain_id = self.domain
        records = [
            {"id": "1", "host": "", "type": "A", "rdata": "192.0.2.1"},
            {"id": "2", "host": "@", "type": "TXT", "rdata": "v=spf1 -all"},
            {"id": "3", "host": "www", "type": "A", "rdata": "192.0.2.2"},
        ]
        for record in records:
            record.update({"domain": self.domain, "ttl": "3600", "prio": "0"})
        return provider, {"data": records}

    def test_provider_when_calling_list_records_should_name_apex_records_by_zone(
        self,
    ):
        provider, payload = self._provider_listing_apex()
        with patch.object(provider, "_get", return_value=payload):
            assert [record["name"] for record in provider.list_records()] == [
                self.domain,
                self.domain,
                f"www.{self.domain}",
            ]
            apex = provider.list_records(name=self.domain)
            assert [record["id"] for record in apex] == ["1", "2"]

    def test_provider_when_calling_delete_record_by_name_should_delete_apex_records(
        self,
    ):
        provider, payload = self._provider_listing_apex()
        with (
            patch.object(provider, "_get", return_value=payload),
            patch.object(provider, "_delete") as delete,
        ):
            assert provider.delete_record(None, "TXT", self.domain)
        delete.assert_called_once_with(f"/zones/records/{self.domain}/2")

    @pytest.mark.skip(reason="new test, missing recording")
    def test_provider_when_calling_update_record_should_modify_record_name_specified(
        self,
    ):
        return
