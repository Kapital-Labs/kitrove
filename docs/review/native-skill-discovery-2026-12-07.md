# Native skill discovery acceptance, December 7, 2026

The exact locally built, unsigned Kitrove 0.1.6 CLI at source
`30996be9b61019156ebf394aeb91221ef4549238` was exercised on an existing
Apple Silicon Mac. Its executable SHA-256 was
`09b5cb8aea51425b5e7855351b1f594261efe12b4f7a0fdf95c9bcd953db00f8`.
This is source-matched acceptance evidence, not a public 0.1.6 release or
signed-artifact verification.

Each run created a disposable home, workspace, collection and machine-local
state. The fixture was Markdown text with no scripts, hooks or tool calls. The
runner generated an exact adoption preview, approved it, verified the input
was unchanged, and moved that original out of the discovery roots owned by the
fixture. Then it confirmed the native skill list was empty for that name,
previewed and approved placement, and checked the native result again. The real
installation, collection, sync and saved application credentials were not used.

| Tool | Exact version | Observation |
| --- | --- | --- |
| Claude Code | 2.1.326 | Native CLI initialization exposed the placed project skill after the project was supplied with `--add-dir` in bare mode. No claim about default user-scope discovery. |
| Codex | 0.169.0 | Local app-server `skills/list` reported the exact placed user file and marked it enabled. |
| Pi | 0.80.2 | The official resource loader returned the exact placed user file. An added, different shared-folder copy did not win. |
| OpenCode | 2.4.5 | The private server's authenticated, local `skill.list` route returned the exact placed user file. An added, different shared-folder copy did not win. |

For Pi and OpenCode the additional shared file had different content and was
left untouched. This records the winner in those exact fixture configurations,
not a promise about every settings combination, plugin, or future version.
No model prompt, invocation of the skill, network sync or native loading on
Windows or Linux was part of this test.

Reference methods: [Claude Code CLI options](https://code.claude.com/docs/en/cli-reference),
[Pi skill discovery](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/skills.md),
and [OpenCode skill API](https://opencode.ai/docs/build/api). Codex's installed
CLI generated the protocol schema used for its local inspection.
