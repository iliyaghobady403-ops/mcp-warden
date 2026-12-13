from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    summary: str
    remediation: str


_RULES = [
    Rule("MCP001", "unpinned-package", "medium",
         "MCP server is launched from an unpinned registry package (npx/uvx/bunx/pipx)",
         "Pin an exact version (`npx -y @scope/server@1.4.2`, `uvx package==0.6.1`) and review diffs before upgrading."),
    Rule("MCP002", "hardcoded-secret", "high",
         "A credential is hardcoded in the MCP configuration",
         "Move the secret to an environment variable or OS keychain, reference it (`${env:GITHUB_TOKEN}`) and rotate the exposed key."),
    Rule("MCP003", "broad-filesystem-scope", "high",
         "Filesystem access is granted to the root, home or another overly broad directory",
         "Scope filesystem servers to the specific project directories they actually need."),
    Rule("MCP004", "shell-execution", "high",
         "Server is launched through a shell interpreter with an inline command string",
         "Invoke the server binary directly with explicit arguments instead of `sh -c` / `cmd /c`."),
    Rule("MCP005", "insecure-transport", "medium",
         "Remote MCP endpoint uses plaintext HTTP",
         "Use https:// for every non-localhost MCP endpoint."),
    Rule("MCP006", "ssrf-internal-endpoint", "high",
         "Remote MCP endpoint targets a cloud metadata service or internal network address",
         "Never point agents at link-local/metadata IPs; use an authenticated public HTTPS endpoint or a local stdio server."),
    Rule("MCP007", "remote-script-execution", "critical",
         "Configuration downloads a remote script and pipes it into an interpreter",
         "Install the server from a pinned, verified package instead of `curl | sh`."),
    Rule("MCP008", "tool-poisoning", "critical",
         "Tool description or agent instructions contain hidden directives typical of tool poisoning / prompt injection",
         "Remove the server or skill, report it to the maintainer and treat data it could reach as exposed."),
    Rule("MCP009", "invisible-unicode", "high",
         "Invisible Unicode (zero-width, bidi override, tag characters) can smuggle instructions to the model",
         "Strip invisible characters and review the raw bytes of the text in a hex viewer."),
    Rule("MCP010", "auto-approve", "medium",
         "Tools are auto-approved, so the agent can call them without human confirmation",
         "Remove `autoApprove` / `alwaysAllow` / `trust` for tools that write, execute or send data."),
    Rule("MCP011", "privileged-container", "high",
         "Server runs in a privileged container or mounts the host root / Docker socket",
         "Drop `--privileged`, mount only required directories read-only and never mount `/var/run/docker.sock`."),
    Rule("MCP012", "obfuscated-payload", "medium",
         "A long Base64 blob is embedded in a tool description or instruction file",
         "Decode and review the blob; legitimate tool descriptions rarely need encoded payloads."),
    Rule("MCP013", "sensitive-path-reference", "high",
         "Instructions tell the agent to access credential files such as ~/.ssh, .env or MCP configs",
         "Agent tools should never instruct the model to read or transmit credential stores."),
    Rule("MCP014", "dangerous-flags", "medium",
         "Server is started with flags that disable safety controls",
         "Remove flags such as `--allow-all`, `--no-sandbox` or `--dangerously-skip-permissions`."),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}
