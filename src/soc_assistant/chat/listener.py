"""Questions in the thread: the bot reads the war room's event stream and picks them out.

Mattermost pushes every new post to a websocket. A post is a question for the assistant when it
is a reply in an incident's thread (its root is a thread the bot opened), written by a person
(not a bot), and starts with the bot's mention (``@socassist``): analysts talk among themselves
in the thread too, and only what is addressed to the bot costs a model call.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable, Mapping
from typing import Any

from websockets.exceptions import WebSocketException
from websockets.sync.client import connect

from soc_assistant.chat.threads import Threads

log = logging.getLogger(__name__)
Ask = Callable[[str, str, str], None]  # incident id, user id, question


def question_of(
    event: Mapping[str, Any], bot_id: str, bot_name: str, channel_id: str, threads: Threads
) -> tuple[str, str, str] | None:
    """(incident, user id, question) when ``event`` is a question for the bot, else None."""
    if event.get("event") != "posted":
        return None
    try:
        post = json.loads(event["data"]["post"])
    except (KeyError, TypeError, json.JSONDecodeError):
        return None
    if post.get("channel_id") != channel_id or post.get("user_id") in ("", None, bot_id):
        return None
    if (post.get("props") or {}).get("from_bot") or post.get("type"):
        return None  # bots and system messages
    incident = threads.incident_of(str(post.get("root_id") or ""))
    message = str(post.get("message", "")).strip()
    mention = f"@{bot_name}"
    if incident is None or not message.lower().startswith(mention.lower()):
        return None
    question = message[len(mention) :].strip(" :,")
    return (incident, str(post["user_id"]), question) if question else None


class Listener:
    def __init__(
        self,
        url: str,
        token: str,
        bot_id: str,
        bot_name: str,
        channel_id: str,
        threads: Threads,
        ask: Ask,
    ) -> None:
        base = url.rstrip("/").replace("https://", "wss://").replace("http://", "ws://")
        self.ws_url = f"{base}/api/v4/websocket"
        self.token = token
        self.bot_id, self.bot_name, self.channel_id = bot_id, bot_name, channel_id
        self.threads = threads
        self.ask = ask
        self.stop = threading.Event()
        self.connected = False  # read by the heartbeat: questions arrive only while connected

    def start(self) -> threading.Thread:
        thread = threading.Thread(target=self.run, name="war-room-listener", daemon=True)
        thread.start()
        return thread

    def run(self) -> None:
        delay = 1.0
        while not self.stop.is_set():
            try:
                with connect(
                    self.ws_url, additional_headers={"Authorization": f"Bearer {self.token}"}
                ) as ws:
                    delay = 1.0
                    self.connected = True
                    while not self.stop.is_set():
                        try:
                            raw = ws.recv(timeout=1)
                        except TimeoutError:
                            continue
                        self.handle(json.loads(raw))
            except (OSError, WebSocketException, json.JSONDecodeError) as exc:
                self.connected = False
                log.warning("war room stream lost (%s), reconnecting in %.0f s", exc, delay)
                self.stop.wait(delay)
                delay = min(delay * 2, 30)

    def handle(self, event: Mapping[str, Any]) -> None:
        found = question_of(event, self.bot_id, self.bot_name, self.channel_id, self.threads)
        if found is not None:
            try:
                self.ask(*found)
            except Exception:  # one bad question must not stop the listener
                log.exception("answering a question failed")
