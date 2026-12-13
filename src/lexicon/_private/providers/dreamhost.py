"""Module provider for Dreamhost, based on the DreamHost v1 REST API"""

import base64
import json
import logging
import time
from argparse import ArgumentParser
from typing import Any, ClassVar

import requests

from lexicon.exceptions import AuthenticationError, LexiconError
from lexicon.interfaces import Provider as BaseProvider

LOGGER = logging.getLogger(__name__)

# Maximum number of status requests for one asynchronous task.
_TASK_MAX_POLLS = 60


class _DreamhostApiError(LexiconError):
    """The DreamHost API returned an error response."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"Dreamhost API error {status} ({code}): {message}")
        self.status = status
        self.code = code


class Provider(BaseProvider):
    """Provider class for Dreamhost"""

    # MX records are not writable with the v1 API.
    VALID_TYPES: ClassVar[list[str] | None] = [
        "A",
        "AAAA",
        "CNAME",
        "NS",
        "TXT",
        "SRV",
        "CAA",
    ]

    @staticmethod
    def get_ns_domains() -> list[str]:
        return ["dreamhost.com"]

    @staticmethod
    def configure_parser(parser: ArgumentParser) -> None:
        parser.add_argument(
            "--auth-token",
            help="specify the API key (DreamHost v1 API, "
            "with the dns:read and dns:write permissions)",
        )

    def __init__(self, config):
        super().__init__(config)
        self.domain_id = None
        self.api_endpoint = "https://api.dreamhost.com/v1"

    # The DreamHost API gives no identifier for a record. The API identifies
    # a record with its relative name, its type and its canonical value.
    # The identifier is base64(json({"type", "name", "content"})) of these values.
    @staticmethod
    def _identifier(api_record: dict[str, Any]) -> str:
        id_struct = {
            "type": api_record["type"],
            "name": api_record["name"],
            "content": api_record["value"],
        }
        return base64.urlsafe_b64encode(json.dumps(id_struct).encode("utf-8")).decode(
            "utf-8"
        )

    # Return the API criteria ({"name", "type", "value"}) of the identifier.
    @staticmethod
    def _id_to_criteria(identifier: str) -> dict[str, str]:
        id_struct = json.loads(
            base64.urlsafe_b64decode(identifier.encode("utf-8")).decode("utf-8")
        )
        return {
            "name": id_struct["name"],
            "type": id_struct["type"],
            "value": id_struct["content"],
        }

    def authenticate(self):
        try:
            self._get(f"/dns/{self.domain}")
        except _DreamhostApiError as error:
            if error.status == 404:
                raise AuthenticationError(f"Domain {self.domain} not found") from error
            raise
        self.domain_id = self.domain

    def cleanup(self) -> None:
        pass

    def create_record(self, rtype, name, content):
        if self.list_records(rtype, name, content):
            LOGGER.debug("create_record: the record exists already")
            return True

        record = self._record_input(rtype, name, content)
        try:
            task = self._post(f"/dns/{self.domain}", data={"records": [record]})
        except _DreamhostApiError as error:
            if error.code == "dns_record_already_exists":
                return True
            raise
        self._wait_task(task)

        return True

    # List all records. Return an empty list if no records are found.
    # The API filters on type and name, the content filter is local.
    def list_records(self, rtype=None, name=None, content=None):
        query_params = {}
        if rtype:
            query_params["type"] = rtype
        if name:
            query_params["name"] = self._api_name(name)

        payload = self._get(f"/dns/{self.domain}", query_params=query_params)
        api_records = payload.get("data", None)
        if not isinstance(api_records, list):
            raise LexiconError(f"unable to get records: {payload}")

        if content:
            api_records = [
                api_record
                for api_record in api_records
                if api_record["value"] == content
            ]

        records = [
            {
                "id": self._identifier(api_record),
                "type": api_record["type"],
                "name": api_record["domain"],
                "content": api_record["value"],
            }
            for api_record in api_records
        ]
        LOGGER.debug("list_records: %s", records)

        return records

    def update_record(self, identifier=None, rtype=None, name=None, content=None):
        if identifier:
            current = self._id_to_criteria(identifier)
        else:
            records = self.list_records(rtype, name)
            if len(records) != 1:
                raise LexiconError(
                    f"Cannot update: {len(records)} records match the filter, "
                    "1 record is necessary"
                )
            current = self._id_to_criteria(records[0]["id"])

        rtype = rtype or current["type"]
        if not name:
            name = (
                self.domain
                if current["name"] == "@"
                else self._full_name(current["name"])
            )
        content = content or current["value"]

        if rtype != current["type"]:
            # The API cannot change the type of a record.
            self._delete_criteria(current)
            return self.create_record(rtype, name, content)

        task = self._put(
            f"/dns/{self.domain}",
            data={
                "currentRecord": current,
                "newRecord": self._record_input(rtype, name, content),
            },
        )
        self._wait_task(task)

        return True

    # Delete existing records. If a record does not exist, do nothing.
    def delete_record(self, identifier=None, rtype=None, name=None, content=None):
        if identifier:
            to_delete = [self._id_to_criteria(identifier)]
        else:
            records = self.list_records(rtype, name, content)
            to_delete = [self._id_to_criteria(record["id"]) for record in records]

        for criteria in to_delete:
            self._delete_criteria(criteria)

        return True

    # Helpers
    def _delete_criteria(self, criteria: dict[str, str]) -> None:
        try:
            task = self._request(
                "DELETE", f"/dns/{self.domain}", data={"record": criteria}
            )
        except _DreamhostApiError as error:
            if error.code == "dns_record_not_found":
                LOGGER.debug("delete_record: the record does not exist")
                return
            raise
        self._wait_task(task)

    # Return the record name relative to the zone. "@" is the zone apex.
    def _api_name(self, name: str) -> str:
        return self._relative_name(name) or "@"

    def _record_input(self, rtype: str, name: str, content: str) -> dict[str, Any]:
        api_name = self._api_name(name)
        return {
            "name": api_name,
            "type": rtype,
            "fields": self._fields(rtype, api_name, content),
        }

    # Make the type-specific "fields" object of a record.
    @staticmethod
    def _fields(rtype: str, api_name: str, content: str) -> dict[str, Any]:
        if rtype in ("A", "AAAA"):
            return {"ip": content}
        if rtype in ("CNAME", "NS", "TXT"):
            return {"content": content}
        if rtype == "SRV":
            parts = content.split()
            labels = api_name.split(".")
            if (
                len(parts) != 4
                or len(labels) < 2
                or not labels[0].startswith("_")
                or not labels[1].startswith("_")
            ):
                raise LexiconError(
                    "SRV record must have a name _service._protocol[.sub] "
                    "and a content 'priority weight port target'"
                )
            fields = {
                "priority": int(parts[0]),
                "weight": int(parts[1]),
                "port": int(parts[2]),
                "content": parts[3],
                "symbolicName": labels[0][1:],
                "protocol": labels[1][1:],
            }
            if len(labels) > 2:
                fields["sub"] = ".".join(labels[2:])
            return fields
        if rtype == "CAA":
            parts = content.split(None, 2)
            if len(parts) != 3:
                raise LexiconError("CAA record must have a content 'flag tag value'")
            return {
                "flag": int(parts[0]),
                "tag": parts[1],
                "value": parts[2].strip('"'),
            }
        raise LexiconError(f"{rtype} records are not supported by dreamhost")

    # Wait until an asynchronous task is complete.
    def _wait_task(self, task: dict[str, Any]) -> None:
        wait_time = int(self._get_provider_option("retry_wait_time") or 1000)
        for _ in range(_TASK_MAX_POLLS):
            status = task.get("status")
            if status == "success":
                return
            if status != "scheduled":
                raise LexiconError(f"Dreamhost task failed: {task}")
            time.sleep(wait_time / 1000)
            task = self._get(f"/tasks/{task['taskId']}")
        raise LexiconError(f"Dreamhost task did not complete in time: {task}")

    def _request(self, action="GET", url="/", data=None, query_params=None):
        response = requests.request(
            action,
            self.api_endpoint + url,
            params=query_params,
            json=data,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._get_provider_option('auth_token')}",
            },
        )

        if response.status_code in (401, 403):
            raise AuthenticationError(
                f"Dreamhost authentication error {response.status_code}: "
                f"{response.text}"
            )
        if not response.ok:
            try:
                error = response.json()
            except ValueError:
                error = {}
            raise _DreamhostApiError(
                response.status_code,
                error.get("code", ""),
                error.get("message", response.text),
            )

        if not response.content:
            return None
        return response.json()
