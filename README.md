# Kitrove

[Kitrove website](https://kitrove.dev/) · [Setup docs](https://kitrove.dev/docs/) · [Guides](https://kitrove.dev/guides/)

Use Kitrove to move agent capabilities between Claude Code, Codex, Pi, and OpenCode,
and to sync them across your computers. The CLI reads your existing setup and
preserves native files when adapting capabilities for supported destinations.

Credentials, authentication settings, and machine-specific trust stay local.

## What you can do

- Discover skills and other supported capabilities in your agent tools without
  changing their files.
- Adopt and update capabilities in a portable collection while preserving the
  original content.
- Preview and apply changes to supported tools. Kitrove reports what transfers,
  what would lose meaning, and what it cannot apply.
- Create and edit packs in the local dashboard. Search saved members and preview
  membership changes. Inspect provenance before importing or applying a pack,
  and update, remove or restore packs from verified history.
- Sync between computers through a filesystem location or an HTTPS or SSH Git
  remote you configure.
- Get a redacted storage report with `kitrove doctor --support-report`. Scripts
  can use [non-interactive commands and versioned sync results](docs/AGENT-WORKFLOW.md).

For example, you can adopt a skill from Claude Code, preview how it maps to Codex,
and apply it there. Kitrove reports any feature that has no equivalent at the
destination, so you can see what would be lost.

## Install and set up

On an Apple Silicon Mac with [Homebrew](https://brew.sh/) installed:

```sh
brew install --cask kapital-labs/tap/kitrove
kitrove --version
kitrove init
```

The Homebrew cask installs Kitrove for Apple Silicon. Run `kitrove --version`
to confirm you have `0.1.9`. Preview recommended skills, exclude entries by number,
and approve the displayed ready set once or review individually. Application
remains separately confirmed. Existing-install conflicts are not overwritten.

Already using the `kitrove` cask? Follow the
[Homebrew upgrade steps](docs/GETTING-STARTED.md#upgrade-with-homebrew).
[Getting started](docs/GETTING-STARTED.md) also covers setup and verified downloads
for Linux and Windows. macOS downloads require Apple Silicon. Homebrew and
the reviewed tap are your package trust authority. Keep using Homebrew for the
executable it installed.

Try the [five-minute starter pack](examples/starter-pack/README.md) with two
example skills and a disposable OpenCode folder.

## Build from source

You need Rust 1.89 or newer. Build from a source revision you have reviewed:

```sh
cargo build --locked --release -p kitrove-cli
./target/release/kitrove help
```

On Windows, use `./target/release/kitrove.exe`.

Inspect your existing setup without initializing or changing it:

```sh
./target/release/kitrove scan --json
```

Start the interactive first-computer or second-computer walkthrough:

```sh
./target/release/kitrove init
```

The walkthrough selects a collection location, previews initialization, discovers
skills by name, and offers separately confirmed adoption, remote synchronization
or selective import, and destination application. Revisit it with
`kitrove configure`. See [Getting started](docs/GETTING-STARTED.md) for both computer
setups and scripted commands. No credentials or trust decisions are synchronized.
Workflows that change managed files separate planning from confirmation;
`kitrove lock` rebuilds derived lock data immediately.

Run `kitrove ui` to browse skills and packs, compare installed copies, and
preview changes in a browser on this computer. See the
[local dashboard guide](docs/LOCAL-DASHBOARD.md).

## Supported tools and boundaries

Kitrove targets Claude Code, Codex, Pi, and OpenCode on macOS, Linux, and Windows.
WSL has its own Linux machine profile. Support varies by capability, tool layout,
and version; a shared format does not guarantee equivalent behavior everywhere.

Capabilities include skills, prompt commands, instructions, agents, remote HTTPS
MCP declarations, and native Pi extensions. Extensions require explicit local trust
and supported-version evidence. Kitrove does not execute them or change Pi's trust
settings.

Kitrove reports missing prerequisites without installing them. It does not resolve
conflicts for you or overwrite unmanaged files. Package management, credential and
chat-history synchronization, and agent execution are outside its scope.

For installation and release-verification requirements, see the
[installer guide](docs/INSTALLER.md) and [release documentation](docs/RELEASES.md).

## Documentation and development

- [Product positioning and alternatives](docs/PRODUCT-POSITIONING.md)
- [Product priorities](docs/PRODUCT-PRIORITIES.md) and [launch preparation](docs/launch/README.md)
- [Grok Bot pilot proposal and offline demonstration](docs/integrations/grokbot/README.md)
- [Product specification](docs/01-PRODUCT-SPEC.md)
- [Architecture](docs/02-ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Security policy](SECURITY.md) and [threat model](docs/04-THREAT-MODEL.md)
- [Contributing](CONTRIBUTING.md)

Before changing the code, read the [North Star](NORTH_STAR.md),
[development rules](DEVELOPMENT_RULES.md), and relevant
[architecture decisions](docs/adr/README.md). Harness-policy changes also follow
the [adapter guide](docs/ADAPTER_GUIDE.md).

Run the full local validation suite with:

```sh
cargo ci
```

## License

Kitrove is dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT),
at your option. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies.
