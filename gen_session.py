#!/usr/bin/env python3
"""Cloud X relay — interactive Telegram session-string generator.

Run this LOCALLY (never on the Space) to produce the TG_SESSION string:

    pip install kurigram
    python gen_session.py

It asks for your api_id / api_hash (get them at https://my.telegram.org →
"API development tools"), your phone number, and the login code Telegram
sends you — then prints the Pyrogram StringSession to paste into the
Hugging Face Space secret `TG_SESSION`.

IMPORTANT:
  * Use a Telegram account that IS A MEMBER of the private storage channel —
    the relay can only download from chats this account can read.
  * This session string grants FULL access to that Telegram account. Treat it
    like a password: never commit it, never share it.
  * tip: you can revoke the session later in Telegram → Settings → Devices.
"""

from __future__ import annotations

import asyncio
import sys

import pyrogram
from pyrogram import Client

BANNER = r"""
   ____ _                __  __                  _          _ _
  / ___| | _____      __ |  \/  | ___   ___ __ _| | ___   _| | |
 | |   | |/ _ \ \ /\ / / | |\/| |/ _ \ / __/ _` | |/ / | | | | |
 | |___| | (_) \ V  V /  | |  | | (_) | (_| (_| |   <| |_| | | |
  \____|_|\___/ \_/\_/   |_|  |_|\___/ \___\__,_|_|\_\\__,_|_|_|
        Telegram session-string generator (Cloud X relay)
"""


async def main() -> int:
    print(BANNER)
    print("Step 1 — Go to https://my.telegram.org → 'API development tools'")
    print("         and copy your api_id and api_hash.\n")

    raw_id = input("api_id  (integer, e.g. 1234567): ").strip()
    try:
        api_id = int(raw_id)
    except ValueError:
        print("\n[error] api_id must be an integer.")
        return 1

    api_hash = input("api_hash (32 hex chars)        : ").strip()
    if not api_hash:
        print("\n[error] api_hash is required.")
        return 1

    print("\nStep 2 — Logging in. Telegram will send you a login code")
    print("         (in-app message, or SMS if you have 2FA set up).\n")

    # In-memory session: nothing is written to disk.
    # `start()` triggers Pyrogram's interactive authorize() flow, which
    # prompts for phone number → login code → 2FA password (if enabled).
    app = Client("cloudx_gen", api_id=api_id, api_hash=api_hash, in_memory=True)

    await app.start()
    try:
        me = await app.get_me()
        username = getattr(me, "username", None) or "(no username)"
        print(f"\nSigned in as: {getattr(me, 'first_name', '')} (@{username})")

        session_string = await app.export_session_string()
    finally:
        await app.stop()

    print("=" * 64)
    print("Your TG_SESSION string (copy the ENTIRE line below):")
    print("=" * 64)
    print(session_string)
    print("=" * 64)
    print("\nNext steps:")
    print("  1. Create a Hugging Face Space (SDK: Docker) and upload the")
    print("     4 relay files (app.py, requirements.txt, Dockerfile, README.md).")
    print("  2. Add Space secrets:")
    print("       TG_API_ID    = <your api_id>")
    print("       TG_API_HASH  = <your api_hash>")
    print("       TG_SESSION   = <the string above>")
    print("       RELAY_SECRET = openssl rand -hex 32   (generate fresh)")
    print("  3. In Vercel (Cloud X) set the matching env vars:")
    print("       HF_RELAY_URL    = https://<user>-<space>.hf.space")
    print("       HF_RELAY_SECRET = <same RELAY_SECRET>")
    print("       DOWNLOAD_MODE   = hf")
    print("\nKeep this string secret — it is full access to your Telegram account.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except (KeyboardInterrupt, EOFError):
        print("\nAborted.")
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001 — friendly CLI errors only
        print(f"\n[error] {type(exc).__name__}: {exc}")
        sys.exit(1)