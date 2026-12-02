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

"""Provision fresh SandFS instances and seed the standalone AgentScope task."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import shlex
import subprocess

from client import connect, http_client, text_content

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def build_seed_script():
    files = {str(p.relative_to(HERE / "fixtures"))[:-3]: p.read_text()
             for p in sorted((HERE / "fixtures").rglob("*.in"))}
    seed = """import json, pathlib, subprocess
root = pathlib.Path('/workspace')
if any(root.iterdir()):
    raise RuntimeError('Refusing to seed a nonempty workspace')
files = json.loads(FILES_JSON)
for name, contents in files.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)
def git(*args):
    subprocess.run(['git', *args], cwd=root, check=True)
git('init', '-q', '-b', 'main')
git('add', '-A')
git('-c', 'user.name=agent', '-c', 'user.email=agent@sandswap',
    'commit', '-qm', 'add failing calc suite')
print('Standalone AgentScope fixture ready')
""".replace("FILES_JSON", repr(json.dumps(files)))
    return "python3 -B - <<'PY'\n" + seed + "PY"


async def setup(output, sandctl, template, url, ca):
    # Validate URL/CA and reach the endpoint before allocating any resources.
    async with http_client(url, "invalid-integration-test-key", ca, timeout=5) as http:
        response = await http.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        if response.status_code != 401:
            raise RuntimeError(f"MCP preflight expected HTTP 401 for an invalid key, got {response.status_code}")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    # Administrative CLI calls must not inherit an unrelated sandbox credential.
    admin_env = {k: v for k, v in os.environ.items()
                 if k not in {"SANDSWAP_API_KEY", "SANDSWAP_API_KEY_FILE"}}

    def api(*args):
        try:
            result = subprocess.run([str(sandctl), "--raw", "api", *args], cwd=ROOT,
                                    env=admin_env, capture_output=True, text=True,
                                    check=True, timeout=60)
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"sandctl failed: {exc.stderr.strip()}") from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("sandctl timed out after 60 seconds") from exc
        return json.loads(result.stdout)

    resources = {"agent_ids": [], "sandfs_ids": []}

    def record(kind, resource_id):
        resources[kind].append(resource_id)
        (output / "resources.json").write_text(json.dumps(resources, indent=2))

    templates = api("template", "list")
    if not any(f"{t['name']}:{t['version']}" == template and t.get("mode") == "flat"
               for t in templates or []):
        raise ValueError(f"Flat template {template} is not registered")
    owner = api("agent", "create", "--name", "agentscope")
    record("agent_ids", owner["agent_id"])
    other = api("agent", "create", "--name", "agentscope-isolation")
    record("agent_ids", other["agent_id"])

    def sandbox(agent, name):
        sid = api("sandfs", "create", "--agent", agent, "--name", name,
                  "--template", template, "--mode", "flat", "--vcpus", "2",
                  "--memory-mb", "512")["sandfs_id"]
        record("sandfs_ids", sid)
        return sid

    env = {
        "SANDSWAP_MCP_URL": url,
        "SANDSWAP_CA": ca,
        "SANDSWAP_API_KEY": owner["api_key"],
        "SANDSWAP_SANDFS_ID": sandbox(owner["agent_id"], "agentscope-coding"),
        "SANDSWAP_SECONDARY_ID": sandbox(owner["agent_id"], "agentscope-files"),
        "SANDSWAP_FOREIGN_ID": sandbox(other["agent_id"], "agentscope-foreign"),
    }
    with open(output / "env.sh", "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
        f.write("\n".join(f"export {k}={shlex.quote(v)}" for k, v in env.items()) + "\n")
    os.environ.update(env)
    # Prove the foreign workspace has a readable file before testing rejection
    # with the primary key. The foreign key is not written to env.sh or given to the agent.
    async with connect(key=other["api_key"]) as (tools, _):
        canary = "agentscope-isolation-canary.txt"
        content = "foreign-owner-only\n"
        result = await tools["file_write"](sandfs_id=env["SANDSWAP_FOREIGN_ID"], path=canary, data=content)
        if result.state == "error":
            raise RuntimeError(text_content(result))
        result = await tools["file_read"](sandfs_id=env["SANDSWAP_FOREIGN_ID"], path=canary)
        if result.state == "error" or json.loads(text_content(result))["data"] != content:
            raise RuntimeError("Foreign-owner canary verification failed")
    async with connect() as (tools, _):
        result = await tools["execute"](
            sandfs_id=env["SANDSWAP_SANDFS_ID"], language="shell",
            code=build_seed_script(),
        )
        if result.state == "error":
            raise RuntimeError(text_content(result))
        payload = json.loads(text_content(result))
        if payload["exit_code"] != 0:
            raise RuntimeError(payload)
    task = (HERE / "TASK.md").read_text().replace("{{SANDFS_ID}}", env["SANDSWAP_SANDFS_ID"])
    (output / "task.md").write_text(task)
    print(f"Created three fresh sandboxes. Source {output / 'env.sh'}; task: {output / 'task.md'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sandctl", type=Path, default=ROOT / "output/sandctl")
    parser.add_argument("--template", required=True, help="registered template with Python 3 and Git")
    parser.add_argument("--mcp-url", default="https://localhost:3000/mcp")
    parser.add_argument("--ca", default="/etc/sandswap/certs/ca.crt")
    args = parser.parse_args()
    asyncio.run(setup(args.output_dir, args.sandctl.resolve(), args.template, args.mcp_url, args.ca))
