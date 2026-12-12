"""Module provider for DreamHost, using the DreamHost API v1"""

import base64
import json
import logging
import time
from argparse import ArgumentParser
from collections.abc import Callable
from typing import Any, ClassVar

import requests

from lexicon.exceptions import AuthenticationError, LexiconError
from lexicon.interfaces import Provider as BaseProvider

LOGGER = logging.getLogger(__name__)

API_ENDPOINT = "https://api.dreamhost.com"

# Record types that the API can create, update and delete.
_WRITABLE_TYPES = ["A", "AAAA", "CNAME", "NS", "PTR", "ALIAS", "TXT", "SRV", "CAA"]

# Record types whose whole content is one field of the API record.
_IP_TYPES = ["A", "AAAA"]
_HOSTNAME_TYPES = ["CNAME", "NS", "PTR", "ALIAS"]

# Statuses of a finished task that mean the change was not applied.
_TASK_FAILURES = ["failure", "died", "killed", "canceled"]

# How long to wait for an asynchronous change to complete, in seconds.
_TASK_TIMEOUT = 120


class DreamhostError(LexiconError):
    """An error reported by the DreamHost API"""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"DreamHost API error {status} ({code}): {message}")
        self.status = status
        self.code = code


class Provider(BaseProvider):
    """
    Provider class for DreamHost.

    The API identifies a record by its name, type and value, and returns no
    identifier for it, so the identifier of a record in Lexicon encodes these
    three values. Changes are applied asynchronously: each one returns a task,
    which is polled until it completes.

    The API has no TTL: records are listed without one, and a TTL given to
    create or update a record is ignored.
    """

    VALID_TYPES: ClassVar[list[str]] = [*_WRITABLE_TYPES, "MX"]

    @staticmethod
    def get_ns_domains() -> list[str]:
        return ["dreamhost.com"]

    @staticmethod
    def configure_parser(parser: ArgumentParser) -> None:
        parser.add_argument(
            "--auth-token",
            help="specify the API key, with the dns:read and dns:write permissions",
        )

    def __init__(self, config):
        super().__init__(config)
        self.api_endpoint = API_ENDPOINT

    def authenticate(self) -> None:
        try:
            self._list_dreamhost_records()
        except DreamhostError as error:
            if error.status in (401, 403, 404):
                raise AuthenticationError(str(error)) from error
            raise
        self.domain_id = self.domain  # type: ignore[assignment]

    def cleanup(self) -> None:
        pass

    def create_record(self, rtype: str, name: str, content: str) -> bool:
        if self.list_records(rtype, name, content):
            LOGGER.debug("create_record: record already exists")
            return True

        new_record = self._to_dreamhost_input(rtype, name, content)
        try:
            self._change(
                "POST",
                {"records": [new_record]},
                lambda: self._is_present(new_record),
            )
        except DreamhostError as error:
            if error.code != "dns_record_already_exists":
                raise
        LOGGER.debug("create_record: %s", new_record)
        return True

    def list_records(
        self,
        rtype: str | None = None,
        name: str | None = None,
        content: str | None = None,
    ) -> list[dict[str, Any]]:
        records = [
            self._to_lexicon_record(dreamhost_record)
            for dreamhost_record in self._list_dreamhost_records(rtype, name)
        ]
        if content:
            records = [record for record in records if record["content"] == content]
        LOGGER.debug("list_records: %s", records)
        return records

    def update_record(
        self,
        identifier: str | None = None,
        rtype: str | None = None,
        name: str | None = None,
        content: str | None = None,
    ) -> bool:
        if content is None:
            raise LexiconError("update_record needs a content")

        if identifier:
            current = self._id_to_criteria(identifier)
        else:
            if not rtype or not name:
                raise LexiconError(
                    "update_record needs an identifier, or a type and a name"
                )
            matches = self._list_dreamhost_records(rtype, name)
            if not matches:
                return self.create_record(rtype, name, content)
            if len(matches) > 1:
                raise LexiconError(
                    f"{len(matches)} {rtype} records are named {name}: "
                    "give the identifier of the record to update"
                )
            current = self._to_criteria(matches[0])

        rtype = rtype or current["type"]
        name = name or self._from_dreamhost_name(current["name"])

        if rtype != current["type"]:
            # The API cannot change the type of a record.
            self._delete_dreamhost_record(current)
            return self.create_record(rtype, name, content)

        new_record = self._to_dreamhost_input(rtype, name, content)
        self._change(
            "PUT",
            {"currentRecord": current, "newRecord": new_record},
            lambda: self._is_present(new_record),
        )
        LOGGER.debug("update_record: %s -> %s", current, new_record)
        return True

    def delete_record(
        self,
        identifier: str | None = None,
        rtype: str | None = None,
        name: str | None = None,
        content: str | None = None,
    ) -> bool:
        if identifier:
            to_delete = [self._id_to_criteria(identifier)]
        else:
            to_delete = [
                self._id_to_criteria(record["id"])
                for record in self.list_records(rtype, name, content)
            ]

        for criteria in to_delete:
            self._delete_dreamhost_record(criteria)
        LOGGER.debug("delete_record: %s", to_delete)
        return True

    # Records

    def _list_dreamhost_records(
        self, rtype: str | None = None, name: str | None = None
    ) -> list[dict[str, Any]]:
        query_params = {}
        if rtype:
            query_params["type"] = rtype
        if name:
            query_params["name"] = self._to_dreamhost_name(name)
        payload = self._get(f"/v1/dns/{self.domain}", query_params=query_params)
        return payload.get("data", [])

    def _delete_dreamhost_record(self, criteria: dict[str, str]) -> None:
        try:
            self._change(
                "DELETE",
                {"record": criteria},
                lambda: self._is_absent(criteria),
            )
        except DreamhostError as error:
            if error.code != "dns_record_not_found":
                raise

    def _to_dreamhost_name(self, name: str) -> str:
        relative_name = self._relative_name(name)
        return relative_name or "@"

    def _from_dreamhost_name(self, name: str) -> str:
        if name == "@":
            return self.domain
        return f"{name}.{self.domain}"

    def _to_lexicon_record(self, dreamhost_record: dict[str, Any]) -> dict[str, Any]:
        rtype = dreamhost_record["type"]
        fields = dreamhost_record.get("fields") or {}
        if rtype in _IP_TYPES and "ip" in fields:
            content = fields["ip"]
        elif rtype in [*_HOSTNAME_TYPES, "TXT"] and "content" in fields:
            content = fields["content"]
        else:
            content = dreamhost_record["value"]

        return {
            "id": self._identifier(dreamhost_record),
            "type": rtype,
            "name": self._full_name(
                dreamhost_record.get("domain")
                or self._from_dreamhost_name(dreamhost_record["name"])
            ),
            "content": content,
        }

    def _to_dreamhost_input(self, rtype: str, name: str, content: str) -> dict:
        if rtype not in _WRITABLE_TYPES:
            raise LexiconError(f"the DreamHost API cannot write {rtype} records")

        dreamhost_name = self._to_dreamhost_name(name)
        if rtype in _IP_TYPES:
            return {"name": dreamhost_name, "type": rtype, "fields": {"ip": content}}
        if rtype in [*_HOSTNAME_TYPES, "TXT"]:
            return {
                "name": dreamhost_name,
                "type": rtype,
                "fields": {"content": content},
            }
        if rtype == "CAA":
            return {
                "name": dreamhost_name,
                "type": rtype,
                "fields": self._caa_fields(content),
            }
        # SRV: the API builds the name from the service, protocol and subdomain.
        return {"type": rtype, "fields": self._srv_fields(dreamhost_name, content)}

    @staticmethod
    def _caa_fields(content: str) -> dict[str, Any]:
        parts = content.split(None, 2)
        if len(parts) != 3:
            raise LexiconError(f'CAA content must be "flag tag value": {content}')
        flag, tag, value = parts
        return {"flag": int(flag), "tag": tag, "value": value.strip('"')}

    @staticmethod
    def _srv_fields(dreamhost_name: str, content: str) -> dict[str, Any]:
        labels = dreamhost_name.split(".")
        if (
            len(labels) < 2
            or not labels[0].startswith("_")
            or not labels[1].startswith("_")
        ):
            raise LexiconError(
                f"SRV name must start with _service._protocol: {dreamhost_name}"
            )
        parts = content.split()
        if len(parts) != 4:
            raise LexiconError(
                f'SRV content must be "priority weight port target": {content}'
            )
        priority, weight, port, target = parts
        fields: dict[str, Any] = {
            "priority": int(priority),
            "weight": int(weight),
            "port": int(port),
            "content": target,
            "symbolicName": labels[0][1:],
            "protocol": labels[1][1:],
        }
        if len(labels) > 2:
            fields["sub"] = ".".join(labels[2:])
        return fields

    # Identifiers

    @staticmethod
    def _to_criteria(dreamhost_record: dict[str, Any]) -> dict[str, str]:
        return {
            "name": dreamhost_record["name"],
            "type": dreamhost_record["type"],
            "value": dreamhost_record["value"],
        }

    @staticmethod
    def _identifier(dreamhost_record: dict[str, Any]) -> str:
        criteria = Provider._to_criteria(dreamhost_record)
        return base64.urlsafe_b64encode(json.dumps(criteria).encode("utf-8")).decode(
            "utf-8"
        )

    @staticmethod
    def _id_to_criteria(identifier: str) -> dict[str, str]:
        try:
            criteria = json.loads(
                base64.urlsafe_b64decode(identifier.encode("utf-8")).decode("utf-8")
            )
        except ValueError as error:
            raise LexiconError(f"invalid record identifier: {identifier}") from error
        if not isinstance(criteria, dict) or set(criteria) != {"name", "type", "value"}:
            raise LexiconError(f"invalid record identifier: {identifier}")
        return criteria

    # Helpers

    def _change(
        self, action: str, data: dict[str, Any], applied: Callable[[], bool]
    ) -> None:
        """
        Make a change to the zone, and wait until it is applied.

        The API applies a change asynchronously, and returns a task to follow
        it. The task can stay scheduled for minutes after the change shows in
        the zone, so the wait ends as soon as the task succeeds or the change
        shows, and fails if the task fails.
        """
        task = self._request(action, f"/v1/dns/{self.domain}", data=data)

        poll_interval_option = self._get_provider_option("poll_interval")
        poll_interval = (
            1.0 if poll_interval_option is None else float(poll_interval_option)
        )
        deadline = time.monotonic() + _TASK_TIMEOUT
        while True:
            status = task.get("status")
            if status in _TASK_FAILURES:
                raise LexiconError(
                    f"DreamHost task {task.get('taskId')} ended with status {status}"
                )
            if status == "success" or applied():
                return
            if time.monotonic() > deadline:
                raise LexiconError(
                    f"DreamHost task {task.get('taskId')} was not applied "
                    f"in {_TASK_TIMEOUT} seconds"
                )
            time.sleep(poll_interval)
            task = self._get(f"/v1/tasks/{task['taskId']}")

    def _is_present(self, dreamhost_input: dict[str, Any]) -> bool:
        """Tell if the zone holds a record matching the given API input."""
        rtype = dreamhost_input["type"]
        name = dreamhost_input.get("name")
        records = self._list_dreamhost_records(
            rtype, self._from_dreamhost_name(name) if name else None
        )
        expected = dreamhost_input["fields"]
        return any(
            all(
                (record.get("fields") or {}).get(key) == value
                for key, value in expected.items()
            )
            for record in records
        )

    def _is_absent(self, criteria: dict[str, str]) -> bool:
        """Tell if the zone holds no record matching the given criteria."""
        records = self._list_dreamhost_records(
            criteria["type"], self._from_dreamhost_name(criteria["name"])
        )
        return all(record["value"] != criteria["value"] for record in records)

    def _request(
        self,
        action: str = "GET",
        url: str = "/",
        data: dict[str, Any] | None = None,
        query_params: dict[str, Any] | None = None,
    ) -> Any:
        response = requests.request(
            action,
            f"{self.api_endpoint}{url}",
            params=query_params,
            json=data,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self._get_provider_option('auth_token')}",
            },
        )

        if not response.ok:
            try:
                error = response.json()
            except ValueError:
                error = {}
            if not isinstance(error, dict):
                error = {}
            raise DreamhostError(
                response.status_code,
                error.get("code", "unknown"),
                error.get("message", response.text[:200]),
            )

        try:
            return response.json()
        except ValueError as error:
            raise LexiconError(
                f"DreamHost API returned a non-JSON response for {action} {url}"
            ) from error
