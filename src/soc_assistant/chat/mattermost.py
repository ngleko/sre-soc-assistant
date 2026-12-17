"""A small Mattermost REST client: what the bot needs, nothing more."""

from __future__ import annotations

from typing import Any

import httpx

from soc_assistant.config import Settings


class ChatError(RuntimeError):
    pass


class Mattermost:
    def __init__(self, settings: Settings, http: httpx.Client | None = None) -> None:
        if http is None:
            if settings.chat_token is None:
                raise ChatError("SOCA_CHAT_TOKEN is not set (make chat-up writes MM_BOT_TOKEN)")
            http = httpx.Client(
                base_url=f"{str(settings.chat_url).rstrip('/')}/api/v4",
                headers={"Authorization": f"Bearer {settings.chat_token.get_secret_value()}"},
                timeout=20,
            )
        self.settings = settings
        self._http = http

    def __enter__(self) -> Mattermost:
        return self

    def __exit__(self, *_: object) -> None:
        self._http.close()

    def _call(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._http.request(method, path, **kwargs)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise ChatError(f"Mattermost {method} {path} failed: {exc}") from exc
        return response.json()

    def me(self) -> dict[str, Any]:
        return dict(self._call("GET", "/users/me"))

    def channel_id(self, name: str | None = None) -> str:
        """The id of a channel of the configured team (default: the incident channel)."""
        channel = name or self.settings.chat_channel
        team = self.settings.chat_team
        return str(self._call("GET", f"/teams/name/{team}/channels/name/{channel}")["id"])

    def post(
        self,
        channel_id: str,
        message: str,
        root_id: str | None = None,
        props: dict[str, Any] | None = None,
        file_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"channel_id": channel_id, "message": message}
        if root_id:
            body["root_id"] = root_id
        if props:
            body["props"] = props
        if file_ids:
            body["file_ids"] = file_ids
        return dict(self._call("POST", "/posts", json=body))

    def upload(self, channel_id: str, name: str, content: bytes) -> str:
        """A file for a post (``post(..., file_ids=[...])``); returns its id."""
        answer = self._call(
            "POST",
            "/files",
            data={"channel_id": channel_id},
            files={"files": (name, content, "text/markdown")},
        )
        return str(answer["file_infos"][0]["id"])

    def update(self, post_id: str, message: str, props: dict[str, Any] | None = None) -> None:
        body: dict[str, Any] = {"id": post_id, "message": message}
        if props is not None:
            body["props"] = props
        self._call("PUT", f"/posts/{post_id}/patch", json=body)

    def open_dialog(self, trigger_id: str, url: str, dialog: dict[str, Any]) -> None:
        """An interactive dialog, for the text a Modify or an Investigate needs."""
        self._call(
            "POST",
            "/actions/dialogs/open",
            json={"trigger_id": trigger_id, "url": url, "dialog": dialog},
        )

    def usernames(self, channel_id: str) -> set[str]:
        """Who is in a channel (the leads are the members of ~soc-leads)."""
        members = self._call("GET", f"/channels/{channel_id}/members", params={"per_page": 200})
        ids = [m["user_id"] for m in members]
        if not ids:
            return set()
        users = self._call("POST", "/users/ids", json=ids)
        return {u["username"] for u in users if not u.get("is_bot")}

    def username(self, user_id: str) -> str:
        return str(self._call("GET", f"/users/{user_id}")["username"])

    def permalink(self, post_id: str) -> str:
        return f"{str(self.settings.chat_url).rstrip('/')}/{self.settings.chat_team}/pl/{post_id}"
