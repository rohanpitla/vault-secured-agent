"""Guardrails that sit between the agent and anything that costs money or touches customers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import sqlite3
import threading
import time
from pathlib import Path


def twilio_signature_valid(auth_token: str, url: str, params: dict[str, str], signature: str) -> bool:
    """Verify Twilio's X-Twilio-Signature so nobody else can trigger the agent.

    Twilio signs: full URL + each POST param name and value, sorted by name.
    """
    payload = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(auth_token.encode(), payload.encode(), hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature or "")


class SpendGuard:
    """Per-client daily SMS cap and a per-conversation message limit.

    Stored in SQLite so the counts survive restarts.
    """

    MAX_MESSAGES_PER_CONVERSATION = 10

    def __init__(self, db_path: str | Path):
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS sms (client TEXT, caller TEXT, day TEXT, ts REAL)")

    @staticmethod
    def _today() -> str:
        return time.strftime("%Y-%m-%d")

    def allow(self, client: str, caller: str, daily_cap: int) -> tuple[bool, str]:
        with self._lock:
            day = self._today()
            sent_today = self._db.execute(
                "SELECT COUNT(*) FROM sms WHERE client=? AND day=?", (client, day)).fetchone()[0]
            if sent_today >= daily_cap:
                return False, "daily_cap"
            in_convo = self._db.execute(
                "SELECT COUNT(*) FROM sms WHERE client=? AND caller=? AND day=?",
                (client, caller, day)).fetchone()[0]
            if in_convo >= self.MAX_MESSAGES_PER_CONVERSATION:
                return False, "conversation_limit"
            return True, "ok"

    def record(self, client: str, caller: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO sms VALUES (?,?,?,?)",
                             (client, caller, self._today(), time.time()))
