"""Schema files may only name hosts on this list."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from agent_permission_diff_bot.server_card_schema import server_card_json_schema

ALLOWED_HOSTS = {
    "saagarpatel.dev",
    "json-schema.org",
    "static.modelcontextprotocol.io",
    "github.com",
    # `.local` cannot be registered, so nobody else can take this name.
    "agent-permission-diff-bot.local",
}
# Written by earlier releases and still accepted when reading; see KNOWN_REPORT_SCHEMAS.
ACCEPTED_OLD_ADDRESSES = {
    "https://agent-permission-diff.dev/schemas/mcp-server-card-drift-report-v1.json",
}


def test_schemas_name_only_listed_hosts() -> None:
    files = sorted((Path(__file__).parents[1] / "schemas").glob("*.json"))
    assert files
    documents = {path.name: path.read_text(encoding="utf-8") for path in files}
    for kind in ("report", "contract"):
        documents[f"generated {kind}"] = json.dumps(server_card_json_schema(kind))

    refused = [
        (name, address)
        for name, text in documents.items()
        for address in re.findall(r"https?://[^\s\"'<>)\\]+", text)
        if address not in ACCEPTED_OLD_ADDRESSES and urlsplit(address).hostname not in ALLOWED_HOSTS
    ]

    assert refused == []
