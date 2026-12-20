"""Per-client Vault access for the agent.

Each client has its own AppRole. The agent logs in as that client, gets a
token that lives 15 minutes, and can only read that client's secrets.
Secrets are fetched when a request needs them and are never written to disk
or logged.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

RENEW_MARGIN_SECONDS = 60  # log in again this long before the token expires

# Same rule as scripts/lib.sh: client ids become file names and Vault paths.
CLIENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")


class VaultError(RuntimeError):
    pass


@dataclass
class _Token:
    value: str
    expires_at: float


class ClientVault:
    """Vault access scoped to exactly one client."""

    def __init__(self, client_id: str, vault_addr: str, approle_dir: str | Path,
                 http: httpx.Client | None = None):
        self.client_id = client_id
        self.vault_addr = vault_addr.rstrip("/")
        self.approle_file = Path(approle_dir) / f"{client_id}.json"
        self._http = http or httpx.Client(timeout=5.0)
        self._token: _Token | None = None
        self._lock = threading.Lock()

    def _login(self) -> _Token:
        try:
            creds = json.loads(self.approle_file.read_text())
        except FileNotFoundError as e:
            raise VaultError(f"no AppRole credentials for client '{self.client_id}'") from e
        r = self._http.post(f"{self.vault_addr}/v1/auth/approle/login",
                            json={"role_id": creds["role_id"], "secret_id": creds["secret_id"]})
        if r.status_code != 200:
            raise VaultError(f"AppRole login failed for '{self.client_id}' (HTTP {r.status_code})")
        auth = r.json()["auth"]
        return _Token(auth["client_token"], time.time() + auth["lease_duration"])

    def _valid_token(self) -> str:
        with self._lock:
            if self._token is None or time.time() > self._token.expires_at - RENEW_MARGIN_SECONDS:
                self._token = self._login()
            return self._token.value

    def read(self, kind: str) -> dict:
        """Read clients/<client_id>/<kind> (e.g. 'twilio', 'llm', 'limits')."""
        token = self._valid_token()
        r = self._http.get(f"{self.vault_addr}/v1/clients/data/{self.client_id}/{kind}",
                           headers={"X-Vault-Token": token})
        if r.status_code == 403:
            # Token revoked early (e.g. offboarding or incident response): drop it, fail closed.
            with self._lock:
                self._token = None
            raise VaultError(f"access denied to {self.client_id}/{kind}")
        if r.status_code != 200:
            raise VaultError(f"could not read {self.client_id}/{kind} (HTTP {r.status_code})")
        return r.json()["data"]["data"]


class VaultRegistry:
    """One ClientVault per client id, created on first use."""

    def __init__(self, vault_addr: str | None = None, approle_dir: str | None = None,
                 http: httpx.Client | None = None):
        self.vault_addr = vault_addr or os.environ["VAULT_ADDR"]
        self.approle_dir = approle_dir or os.environ.get("APPROLE_DIR", "/run/approle")
        self._http = http
        self._clients: dict[str, ClientVault] = {}
        self._lock = threading.Lock()

    def knows(self, client_id: str) -> bool:
        """True only for a well-formed id that has an AppRole file on disk.

        Checked before any Vault call, so a request for an unknown or malformed
        client never reaches Vault.
        """
        return bool(CLIENT_ID_RE.match(client_id)) and (Path(self.approle_dir) / f"{client_id}.json").is_file()

    def for_client(self, client_id: str) -> ClientVault:
        if not CLIENT_ID_RE.match(client_id):
            raise VaultError("malformed client id")
        with self._lock:
            if client_id not in self._clients:
                self._clients[client_id] = ClientVault(client_id, self.vault_addr,
                                                       self.approle_dir, self._http)
            return self._clients[client_id]
