"""
Notification system — webhook + email.
Config stored at config/notifications.json.
"""

import asyncio
import json
import smtplib
import ssl
import time
from dataclasses import dataclass, asdict, field
from email.message import EmailMessage
from pathlib import Path
from typing import Optional

CONFIG_PATH = Path(__file__).parent / "config" / "notifications.json"
CONFIG_PATH.parent.mkdir(exist_ok=True)

# ── Events ─────────────────────────────────────────────────────────────────
EVENT_CRASH     = "crash_found"
EVENT_STALL     = "stall_detected"
EVENT_COMPLETED = "job_completed"
EVENT_FAILED    = "job_failed"

ALL_EVENTS = [EVENT_CRASH, EVENT_STALL, EVENT_COMPLETED, EVENT_FAILED]


# ── Config model ───────────────────────────────────────────────────────────
@dataclass
class NotifConfig:
    enabled: bool = False

    webhook_url:    str = ""
    webhook_events: list = field(default_factory=lambda: list(ALL_EVENTS))

    email_to:       str = ""
    email_from:     str = "fuzzpanel@localhost"
    smtp_host:      str = "localhost"
    smtp_port:      int = 587
    smtp_user:      str = ""
    smtp_pass:      str = ""
    smtp_tls:       bool = True
    email_events:   list = field(default_factory=lambda: list(ALL_EVENTS))

    def save(self):
        CONFIG_PATH.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls) -> "NotifConfig":
        if CONFIG_PATH.exists():
            try:
                return cls(**json.loads(CONFIG_PATH.read_text()))
            except Exception:
                pass
        return cls()


_config: NotifConfig = NotifConfig.load()


def get_config() -> NotifConfig:
    return _config


def update_config(data: dict) -> NotifConfig:
    global _config
    for k, v in data.items():
        if hasattr(_config, k):
            setattr(_config, k, v)
    _config.save()
    return _config


# ── Dispatch ────────────────────────────────────────────────────────────────
async def notify(event: str, job_name: str, job_id: str, detail: str = ""):
    """Fire-and-forget notification dispatch."""
    if not _config.enabled:
        return
    asyncio.create_task(_dispatch(event, job_name, job_id, detail))


async def _dispatch(event: str, job_name: str, job_id: str, detail: str):
    payload = {
        "event":    event,
        "job_id":   job_id,
        "job_name": job_name,
        "detail":   detail,
        "timestamp": int(time.time()),
    }
    tasks = []
    if _config.webhook_url and event in _config.webhook_events:
        tasks.append(_send_webhook(_config.webhook_url, payload))
    if _config.email_to and event in _config.email_events:
        tasks.append(_send_email(payload))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


# ── Webhook ─────────────────────────────────────────────────────────────────
async def _send_webhook(url: str, payload: dict):
    import urllib.request, urllib.error
    body = json.dumps(payload).encode()
    req  = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json", "User-Agent": "FuzzPanel/1.0"},
        method="POST",
    )
    loop = asyncio.get_event_loop()
    try:
        await loop.run_in_executor(None, lambda: urllib.request.urlopen(req, timeout=10))
    except Exception as e:
        print(f"[notif] webhook failed: {e}")


# ── Email ────────────────────────────────────────────────────────────────────
_EVENT_LABELS = {
    EVENT_CRASH:     "Crash found",
    EVENT_STALL:     "Fuzzer stalled",
    EVENT_COMPLETED: "Job completed",
    EVENT_FAILED:    "Job failed",
}

async def _send_email(payload: dict):
    cfg     = _config
    subject = f"[FuzzPanel] {_EVENT_LABELS.get(payload['event'], payload['event'])}: {payload['job_name']}"
    body    = (
        f"Event:   {payload['event']}\n"
        f"Job:     {payload['job_name']} ({payload['job_id']})\n"
        f"Detail:  {payload['detail']}\n"
        f"Time:    {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(payload['timestamp']))}\n"
    )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"]    = cfg.email_from
    msg["To"]      = cfg.email_to
    msg.set_content(body)

    loop = asyncio.get_event_loop()
    try:
        await loop.run_in_executor(None, lambda: _smtp_send(cfg, msg))
    except Exception as e:
        print(f"[notif] email failed: {e}")


def _smtp_send(cfg: NotifConfig, msg: EmailMessage):
    if cfg.smtp_tls:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port) as s:
            s.ehlo()
            s.starttls(context=ctx)
            if cfg.smtp_user:
                s.login(cfg.smtp_user, cfg.smtp_pass)
            s.send_message(msg)
    else:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port) as s:
            if cfg.smtp_user:
                s.login(cfg.smtp_user, cfg.smtp_pass)
            s.send_message(msg)


# ── Test ────────────────────────────────────────────────────────────────────
async def test_notification(channel: str) -> bool:
    """Send a test message. Returns True if no exception."""
    try:
        payload = {
            "event": "test", "job_id": "test-000",
            "job_name": "test-job", "detail": "This is a test notification from FuzzPanel.",
            "timestamp": int(time.time()),
        }
        if channel == "webhook" and _config.webhook_url:
            await _send_webhook(_config.webhook_url, payload)
        elif channel == "email" and _config.email_to:
            await _send_email(payload)
        return True
    except Exception:
        return False
