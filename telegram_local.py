"""Fixed Telegram Bot API destination. No token, chat ID or API URLs in logs or dashboard."""

import ctypes as ct
import json
import os
import re
from pathlib import Path

import httpx

PAIR = Path(__file__).resolve().with_name(".telegram.dpapi")
TOKEN = re.compile(r"[0-9]{5,20}:[a-zA-Z0-9_-]{25,100}")


class Blob(ct.Structure):
    _fields_ = [("size", ct.c_uint32), ("pointer", ct.c_void_p)]


def dpapi(raw: bytes, encrypt: bool) -> bytes:
    """Windows Data Protection API in the current user's context, without interactive prompts."""
    crypt = ct.WinDLL("crypt32", winmode=0x800)
    kernel = ct.WinDLL("kernel32", winmode=0x800)
    fn = crypt.CryptProtectData if encrypt else crypt.CryptUnprotectData
    buf = ct.create_string_buffer(raw)
    inp = Blob(len(raw), ct.addressof(buf))
    out = Blob()
    if not fn(ct.byref(inp), None, None, None, None, 1, ct.byref(out)):
        raise OSError("Windows credential protection unavailable")
    try:
        return ct.string_at(out.pointer, out.size)
    finally:
        kernel.LocalFree(ct.c_void_p(out.pointer))


def save_pair(token, chat):
    if not TOKEN.fullmatch(token) or type(chat) is not int or chat <= 0:
        raise ValueError("Invalid private chat")
    import tempfile

    with tempfile.NamedTemporaryFile(
        dir=PAIR.parent, prefix=".telegram-", suffix=".dpapi", delete=False
    ) as f:
        f.write(dpapi(json.dumps([token, chat]).encode(), True))
    os.replace(f.name, PAIR)


def credentials():
    token, chat = json.loads(dpapi(PAIR.read_bytes(), False))
    if not TOKEN.fullmatch(token) or type(chat) is not int or chat <= 0:
        raise ValueError("Invalid private chat")
    return token, chat


class BotError(Exception):
    pass


def call(client, token, action, **payload):
    if not TOKEN.fullmatch(token) or action not in {"getMe", "getWebhookInfo", "getUpdates", "sendMessage"}:
        raise BotError("Invalid bot token.")
    try:
        r = client.post(f"https://api.telegram.org/bot{token}/{action}", json=payload, follow_redirects=False)
        if r.status_code in (401, 404):
            raise BotError("Check the token from BotFather.")
        if r.status_code == 409:
            raise BotError("This bot is already in use. Choose a dedicated bot.")
        if r.status_code == 403:
            raise BotError("The private chat blocked this bot.")
        data = r.json()
        if r.status_code != 200 or not data.get("ok"):
            raise BotError("Telegram did not accept the request.")
        return data["result"]
    except (httpx.HTTPError, ValueError, KeyError, AttributeError):
        raise BotError("Telegram is unavailable. Check your connection.") from None


def paired_chat(updates, nonce):
    for update in updates:
        msg = update.get("message", {})
        chat = msg.get("chat", {})
        sender = msg.get("from", {})
        if (
            msg.get("text") == "/start " + nonce
            and chat.get("type") == "private"
            and not sender.get("is_bot", True)
            and type(chat.get("id")) is int
            and chat["id"] > 0
            and chat["id"] == sender.get("id")
        ):
            return chat["id"]
    return None


def send(client, token, chat, message):
    result = call(client, token, "sendMessage", chat_id=chat, text=message, protect_content=True)
    if result.get("chat", {}).get("id") != chat or not result.get("message_id"):
        raise BotError("Telegram did not confirm the target chat.")
