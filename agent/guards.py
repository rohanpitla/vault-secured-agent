"""Guardrails that sit between the agent and anything that costs money or touches customers."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import sqlite3
import threading
import time
from pathlib import Path

# Rows older than this are deleted. Limits only look at today, so two days is
# enough for the counts and keeps caller numbers from piling up on disk.
RETENTION_SECONDS = 2 * 24 * 3600


def twilio_signature_valid(auth_token: str, url: str, params: dict[str, str], signature: str) -> bool:
    """Verify Twilio's X-Twilio-Signature so nobody else can trigger the agent.

    Twilio signs: full URL + each POST param name and value, sorted by name.
    """
    payload = url + "".join(k + params[k] for k in sorted(params))
    digest = hmac.new(auth_token.encode(), payload.encode(), hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode()
    return hmac.compare_digest(expected, signature or "")


# Twilio's default filter confirms and blocks these itself, so a reply from the
# agent would be a duplicate that Twilio refuses to send.
TWILIO_STOP_WORDS = {"stop", "stopall", "unsubscribe", "cancel", "end", "quit", "revoke", "optout"}
OPT_IN_WORDS = {"start", "unstop"}

# Twilio passes these through as ordinary texts. "me" is required after "don't
# text" so that "don't text my husband" is not read as an opt-out.
PLAIN_OPT_OUT = re.compile(
    r"\bstop (texting|messaging|contacting)\b"
    r"|\b(don'?t|do not) (text|message|contact) me\b(?! back)"
    r"|\bnever (text|message|contact) me again\b"
    r"|\bno more (texts|messages)\b"
    r"|\b(don'?t|do not) want (any ?more|these) (texts|messages)\b"
    r"|\b(take|remove) me (off|from)\b"
    r"|\bunsubscribe me\b"
    r"|\bopt me out\b"
    r"|\bno me (manden|escriban|envien|envíen)\b"
)


def _as_word(text: str) -> str:
    return re.sub(r"[^a-z ]", "", text.lower()).strip()


def twilio_confirms_opt_out(text: str) -> bool:
    return text.strip().lower() in TWILIO_STOP_WORDS


def is_opt_out(text: str) -> bool:
    """A stop word on its own, or a plain request such as "stop texting me".

    "Can you stop by at 5?" and "cancel my appointment" are customers, not opt-outs.
    """
    return (_as_word(text) in TWILIO_STOP_WORDS | {"opt out", "please stop", "stop please"}
            or bool(PLAIN_OPT_OUT.search(text.lower().replace("\u2019", "'"))))


def is_opt_in(text: str) -> bool:
    return _as_word(text) in OPT_IN_WORDS


class SpendGuard:
    """Per-client daily SMS cap, a per-caller daily limit, webhook dedup, and opt-outs.

    Stored in SQLite so all of it survives restarts. Opt-outs are never purged.
    """

    MAX_MESSAGES_PER_CALLER_PER_DAY = 10

    def __init__(self, db_path: str | Path):
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS sms (client TEXT, caller TEXT, day TEXT, ts REAL)")
            self._db.execute("CREATE TABLE IF NOT EXISTS webhooks "
                             "(client TEXT, sid TEXT, ts REAL, PRIMARY KEY (client, sid))")
            self._db.execute("CREATE TABLE IF NOT EXISTS opt_outs "
                             "(client TEXT, caller TEXT, ts REAL, PRIMARY KEY (client, caller))")

    @staticmethod
    def _today() -> str:
        return time.strftime("%Y-%m-%d")

    def _purge(self) -> None:
        cutoff = time.time() - RETENTION_SECONDS
        self._db.execute("DELETE FROM sms WHERE ts < ?", (cutoff,))
        self._db.execute("DELETE FROM webhooks WHERE ts < ?", (cutoff,))

    def first_delivery(self, client: str, sid: str) -> bool:
        """True the first time a Twilio CallSid/MessageSid is seen.

        Twilio retries a webhook when it doesn't get a fast 200, so the same
        event can arrive twice. Only the first one may send a text.
        """
        with self._lock, self._db:
            cur = self._db.execute("INSERT OR IGNORE INTO webhooks VALUES (?,?,?)",
                                   (client, sid, time.time()))
            return cur.rowcount == 1

    def opt_out(self, client: str, caller: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO opt_outs VALUES (?,?,?)",
                             (client, caller, time.time()))

    def opt_in(self, client: str, caller: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM opt_outs WHERE client=? AND caller=?", (client, caller))

    def opted_out(self, client: str, caller: str) -> bool:
        with self._lock:
            return self._db.execute("SELECT 1 FROM opt_outs WHERE client=? AND caller=?",
                                    (client, caller)).fetchone() is not None

    def reserve(self, client: str, caller: str, daily_cap: int) -> tuple[bool, str]:
        """Check both limits and count the message in one step.

        Checking and counting under one lock means concurrent requests can't
        both slip under the cap. A send that later fails still counts, which
        errs on the side of spending less.
        """
        with self._lock, self._db:
            self._purge()
            day = self._today()
            sent_today = self._db.execute(
                "SELECT COUNT(*) FROM sms WHERE client=? AND day=?", (client, day)).fetchone()[0]
            if sent_today >= daily_cap:
                return False, "daily_cap"
            from_caller = self._db.execute(
                "SELECT COUNT(*) FROM sms WHERE client=? AND caller=? AND day=?",
                (client, caller, day)).fetchone()[0]
            if from_caller >= self.MAX_MESSAGES_PER_CALLER_PER_DAY:
                return False, "caller_limit"
            self._db.execute("INSERT INTO sms VALUES (?,?,?,?)", (client, caller, day, time.time()))
            return True, "ok"
