# Try Kitrove with a starter pack

Use two small text skills to try the complete journey in about five minutes
after installing Kitrove. You'll collect the skills, group them into one pack
and place the pack in a disposable OpenCode folder. Both skills are original
examples under the [Kitrove license](../../LICENSE.md).

## 1. Set up the demo

[Install and verify Kitrove 0.1.2](../../docs/GETTING-STARTED.md#install-kitrove-012).
Use a POSIX shell on macOS or Linux. If you already have the Kitrove repository,
open its root directory. Otherwise, get the example files with Git:

```sh
git clone https://github.com/Kapital-Labs/kitrove.git
cd kitrove
```

```sh
demo_kitrove() (
  [ -n "${demo:-}" ] && [ -d "$demo/home" ] && cd "$demo" &&
  env -i PATH="$PATH" HOME="$demo/home" KITROVE_STATE_HOME="$demo/state" \
    XDG_CONFIG_HOME="$demo/home/.config" XDG_DATA_HOME="$demo/home/.local/share" \
    kitrove "$@"
)
demo=$(mktemp -d "$HOME/.kitrove-starter.XXXXXX") &&
mkdir "$demo/home" "$demo/source" &&
cp -R examples/starter-pack/skills/. "$demo/source/" &&
demo_kitrove init --environment "$demo/collection" --machine-id starter-demo
```

The demo uses a new collection, state directory and tool home. The source
copies are under `$demo/source`.

## 2. Collect the two skills

```sh
demo_kitrove adopt starter-change-summary --harness claude --scope user \
  --root "claude:user:$demo/source" --environment "$demo/collection"
demo_kitrove adopt starter-review-checklist --harness claude --scope user \
  --root "claude:user:$demo/source" --environment "$demo/collection"
```

Review each skill's preview and type `yes` then Enter to save it. The files under
`source` stay in place.

## 3. Make the pack

```sh
demo_kitrove pack create --authored --pack starter-review \
  --member starter-change-summary --member starter-review-checklist \
  --environment "$demo/collection"
```

Review the two members and type `yes` then Enter to approve. The pack gives you
one name to select when adding both skills to a tool.

## 4. Add it to the demo's OpenCode folder

```sh
demo_kitrove apply --pack starter-review --target opencode --scope user \
  --environment "$demo/collection"
```

Review the two destinations under `$demo/home`, then type `yes` and press Enter.
Check where Kitrove placed the files:

```sh
ls "$demo/home/.config/opencode/skills"
demo_kitrove status --environment "$demo/collection"
```

Look for `starter-change-summary`, `starter-review-checklist`, and
`portable status: clean`. You can do the walkthrough without installing or
starting OpenCode. Keep the demo directory if you want to inspect it later.
