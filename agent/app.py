"""Missed-call text-back agent with every credential held in Vault.

Twilio calls two webhooks per client:
  POST /t/{client_id}/missed-call   when a call goes unanswered
  POST /t/{client_id}/sms           when the customer texts back

For each request the agent:
  1. logs in to Vault as that client (AppRole, 15-minute token) and reads that client's secrets only
  2. verifies the request really came from Twilio, using the client's auth token from Vault
  3. drops Twilio retries of an event it already handled
  4. stores opt-outs, and never texts someone who has opted out
  5. asks the LLM for a reply; the prompt holds the customer's words and business name, never a key
  6. checks the client's daily SMS cap and the per-caller daily limit
  7. sends the reply through Twilio, or alerts the owner if a limit is hit
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

from guards import SpendGuard, is_opt_in, is_opt_out, twilio_confirms_opt_out, twilio_signature_valid
from vault_client import VaultError, VaultRegistry

log = logging.getLogger("agent")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
STATE_DIR = Path(os.environ.get("STATE_DIR", "/data"))
LLM_MODEL = os.environ.get("LLM_MODEL", "claude-haiku-4-5")

app = FastAPI(title="Vault-secured missed-call agent")
vaults = VaultRegistry() if os.environ.get("VAULT_ADDR") else None
STATE_DIR.mkdir(parents=True, exist_ok=True)
guard = SpendGuard(STATE_DIR / "spend.db")
http = httpx.Client(timeout=15.0)

SYSTEM_PROMPT = (
    "You text on behalf of {business}, a home-services company, after a missed call. "
    "Be brief and friendly. Find out what the customer needs (quote, scheduling, or a question) "
    "and the best time to call back. Never quote prices, book appointments or promise anything; "
    "say the owner will follow up. Reply in under 300 characters."
)


def _empty_twiml() -> Response:
    return Response('<?xml version="1.0" encoding="UTF-8"?><Response/>', media_type="application/xml")


async def _verified_form(request: Request, client_id: str, twilio: dict) -> dict[str, str]:
    form = {k: str(v) for k, v in (await request.form()).items()}
    url = f"{PUBLIC_BASE_URL}{request.url.path}"
    if not twilio_signature_valid(twilio["auth_token"], url, form,
                                  request.headers.get("X-Twilio-Signature", "")):
        log.warning("rejected unsigned request for client=%s", client_id)
        raise HTTPException(status_code=403, detail="invalid signature")
    if not form.get("From"):
        raise HTTPException(status_code=400, detail="missing From")
    return form


def _is_retry(client_id: str, form: dict[str, str]) -> bool:
    sid = form.get("MessageSid") or form.get("CallSid")
    if sid and not guard.first_delivery(client_id, sid):
        log.info("ignored repeated webhook client=%s", client_id)
        return True
    return False


def llm_reply(api_key: str, business: str, customer_text: str) -> str:
    """The key goes in the HTTP header only. The model never sees it."""
    r = http.post(
        "https://api.anthropic.com/v1/messages",
        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01"},
        json={
            "model": LLM_MODEL,
            "max_tokens": 200,
            "system": SYSTEM_PROMPT.format(business=business),
            "messages": [{"role": "user", "content": customer_text[:1000]}],
        },
    )
    r.raise_for_status()
    return r.json()["content"][0]["text"].strip()


def send_sms(twilio: dict, to: str, body: str) -> None:
    r = http.post(
        f"https://api.twilio.com/2010-04-01/Accounts/{twilio['account_sid']}/Messages.json",
        auth=(twilio["account_sid"], twilio["auth_token"]),
        data={"From": twilio["from_number"], "To": to, "Body": body[:320]},
    )
    r.raise_for_status()


def _secrets(client_id: str) -> tuple[dict, dict, dict]:
    if vaults is None:
        raise HTTPException(status_code=503, detail="vault not configured")
    if not vaults.knows(client_id):
        raise HTTPException(status_code=404, detail="unknown client")
    v = vaults.for_client(client_id)
    try:
        return v.read("twilio"), v.read("llm"), v.read("limits")
    except VaultError as e:
        log.error("vault: %s", e)  # message names the client and path, never a value
        raise HTTPException(status_code=503, detail="credentials unavailable")


def _send_guarded(client_id: str, twilio: dict, limits: dict, caller: str, body: str,
                  *, confirms_opt_out: bool = False) -> None:
    # Checked here too, because an opt-out can arrive while the LLM is writing a reply.
    if guard.opted_out(client_id, caller) and not confirms_opt_out:
        log.info("skipped send to opted-out caller client=%s", client_id)
        return
    ok, reason = guard.reserve(client_id, caller, int(limits.get("daily_sms_cap", 50)))
    if not ok:
        log.warning("blocked send client=%s reason=%s", client_id, reason)
        if limits.get("owner_phone"):
            send_sms(twilio, limits["owner_phone"],
                     f"Agent paused for a caller ({reason.replace('_', ' ')}). Please follow up directly.")
        return
    send_sms(twilio, caller, body)


@app.post("/t/{client_id}/missed-call")
async def missed_call(client_id: str, request: Request):
    twilio, _, limits = _secrets(client_id)
    form = await _verified_form(request, client_id, twilio)
    if _is_retry(client_id, form):
        return _empty_twiml()
    if form.get("DialCallStatus", form.get("CallStatus")) in {"completed", "answered"}:
        return _empty_twiml()
    business = limits.get("business_name", "our team")
    opener = (f"Hi, this is {business}. Sorry we missed your call! "
              "What can we help you with: a quote, scheduling, or a question? Reply STOP to opt out.")
    _send_guarded(client_id, twilio, limits, form["From"], opener)
    return _empty_twiml()


@app.post("/t/{client_id}/sms")
async def inbound_sms(client_id: str, request: Request):
    twilio, llm, limits = _secrets(client_id)
    form = await _verified_form(request, client_id, twilio)
    if _is_retry(client_id, form):
        return _empty_twiml()
    caller, body, business = form["From"], form.get("Body", ""), limits.get("business_name", "our team")
    if is_opt_in(body):
        guard.opt_in(client_id, caller)  # Twilio sends the welcome-back text
        return _empty_twiml()
    if guard.opted_out(client_id, caller):
        return _empty_twiml()
    if is_opt_out(body):
        guard.opt_out(client_id, caller)  # stored first, so a failed confirmation can't lose it
        if not twilio_confirms_opt_out(body):
            try:
                _send_guarded(client_id, twilio, limits, caller,
                              f"You won't get any more texts from {business}. Reply START to undo.",
                              confirms_opt_out=True)
            except httpx.HTTPError:
                log.exception("opt-out confirmation failed client=%s", client_id)
        return _empty_twiml()
    try:
        reply = llm_reply(llm["api_key"], business, body)
    except httpx.HTTPError:
        log.exception("llm call failed client=%s", client_id)
        reply = "Thanks! The owner will reach out shortly."
    _send_guarded(client_id, twilio, limits, caller, reply)
    return _empty_twiml()


@app.get("/healthz")
def healthz():
    return {"ok": True}
