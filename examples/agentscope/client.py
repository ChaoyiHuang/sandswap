# Copyright 2026 Gangyi Luo. All rights reserved.
#
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""AgentScope's public MCPTool adapter with an owned, verified HTTP transport."""
import os
import ssl
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from agentscope.tool import MCPTool, Toolkit


def http_client(url, key, ca=None, ssl_context=None, timeout=90):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("SANDSWAP_MCP_URL must be HTTPS without credentials")
    context = ssl_context if ssl_context is not None else ssl.create_default_context()
    ca = ca if ca is not None else os.environ.get("SANDSWAP_CA")
    if ca:
        context.load_verify_locations(cafile=ca)
    return httpx2.AsyncClient(
        verify=context,
        headers={"Authorization": f"Bearer {key}", "X-Sandswap-Api-Key": key},
        timeout=httpx2.Timeout(timeout),
        limits=httpx2.Limits(max_connections=8, max_keepalive_connections=8,
                            keepalive_expiry=None),
        follow_redirects=True,
        trust_env=False,
    )


@asynccontextmanager
async def connect(*, key=None, ca=None, ssl_context=None, timeout=90):
    url = os.environ.get("SANDSWAP_MCP_URL", "https://localhost:3000/mcp")
    key = key if key is not None else os.environ["SANDSWAP_API_KEY"]
    async with http_client(url, key, ca, ssl_context, timeout) as http:
        async with Client(streamable_http_client(url, http_client=http), mode="auto",
                          read_timeout_seconds=timeout) as session:
            catalog = await session.list_tools()
            tools = {t.name: MCPTool(mcp_name="sandswap", tool=t, session=session,
                                    timeout=timeout) for t in catalog.tools}
            yield tools, Toolkit(tools=list(tools.values()))


def text_content(chunk):
    return "\n".join(b.text for b in chunk.content if b.type == "text")
