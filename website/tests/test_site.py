"""Offline checks for the public static site; run from any working directory."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, unquote
from xml.etree import ElementTree
import unittest
import importlib.util
import tempfile
import shutil

ROOT = Path(__file__).resolve().parents[1]
BUILD_SPEC = importlib.util.spec_from_file_location("site_build", ROOT / "build.py")
SITE_BUILD = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(SITE_BUILD)


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = []
        self.refs = []
        self.tags = []
        self.text = []
        self.feed(path.read_text())

    def handle_data(self, data):
        self.text.append(data)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append((tag, attrs))
        if "id" in attrs:
            self.ids.append(attrs["id"])
        for key in ("href", "src"):
            if key in attrs:
                self.refs.append(attrs[key])


class SiteTests(unittest.TestCase):
    def test_deployment_inventory_and_no_reuse(self):
        with tempfile.TemporaryDirectory() as temp:
            # Static build semantics stay offline; package staging has separate tests.
            fixture = Path(temp) / "source"
            fixture.mkdir()
            for name in ("build.py", "package_assets.py", *SITE_BUILD.ASSETS):
                target = fixture / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            (fixture / "package_inventory.json").write_text('{"version":1,"files":[]}')
            spec = importlib.util.spec_from_file_location("site_build", fixture / "build.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            target = Path(temp) / "public"
            module.build(target)
            self.assertEqual(
                {str(path.relative_to(target)) for path in target.rglob("*") if path.is_file()},
                set(module.ASSETS) | {"CNAME", ".nojekyll"},
            )
            self.assertEqual((target / "CNAME").read_text(), "kitrove.dev\n")
            verification = ElementTree.parse(target / "BingSiteAuth.xml")
            homepage = Page(target / "index.html")
            self.assertTrue(
                [verification.findtext("user")]
                == [attrs.get("content") for tag, attrs in homepage.tags
                    if tag == "meta" and attrs.get("name") == "msvalidate.01"],
                "Bing's two public ownership proofs must match",
            )
            with self.assertRaises(FileExistsError):
                module.build(target)

    def test_canonical_pages_and_sitemap_match_public_html(self):
        site = "https://kitrove.dev/"
        expected = set()
        for name in SITE_BUILD.ASSETS:
            if not name.endswith(".html"):
                continue
            self.assertTrue(name.endswith("index.html"), name)
            url = site + name.removesuffix("index.html")
            page = Page(ROOT / name)
            self.assertEqual(
                [attrs.get("href") for tag, attrs in page.tags
                 if tag == "link" and attrs.get("rel") == "canonical"],
                [url],
                name,
            )
            self.assertEqual(
                [attrs.get("content") for tag, attrs in page.tags
                 if tag == "meta" and attrs.get("property") == "og:url"],
                [url],
                name,
            )
            expected.add(url)
        namespace = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
        sitemap = ElementTree.parse(ROOT / "sitemap.xml")
        published = [loc.text for loc in sitemap.findall(f"{namespace}url/{namespace}loc")]
        self.assertCountEqual(published, expected)
        self.assertIn(f"Sitemap: {site}sitemap.xml", (ROOT / "robots.txt").read_text().splitlines())

    def test_guides_are_linked_from_the_site(self):
        for relative in ("index.html", "docs/index.html"):
            pages = Page(ROOT / relative)
            self.assertTrue(any(ref.endswith("/guides/") for ref in pages.refs), relative)
        index = Page(ROOT / "guides/index.html")
        for name in SITE_BUILD.ASSETS:
            if name.startswith("guides/") and name.count("/") == 2:
                self.assertIn("./" + name.removeprefix("guides/").removesuffix("index.html"), index.refs)

    def test_local_links_and_fragments(self):
        for path in ROOT.rglob("*.html"):
            page = Page(path)
            self.assertEqual(len(page.ids), len(set(page.ids)), path)
            for ref in page.refs:
                url = urlsplit(ref)
                if url.scheme or url.netloc:
                    self.assertEqual(url.scheme, "https", ref)
                    continue
                target = (path.parent / unquote(url.path)).resolve() if url.path else path
                if target.is_dir():
                    target /= "index.html"
                self.assertTrue(target.is_relative_to(ROOT), ref)
                self.assertTrue(target.is_file(), str(target))
                if url.fragment:
                    self.assertIn(unquote(url.fragment), Page(target).ids, ref)

    def test_accessible_document_basics(self):
        for path in ROOT.rglob("*.html"):
            tags = Page(path).tags
            self.assertEqual(sum(tag == "h1" for tag, _ in tags), 1)
            self.assertTrue(any(tag == "html" and attrs.get("lang") == "en" for tag, attrs in tags))
            self.assertTrue(any(tag == "meta" and attrs.get("name") == "viewport" for tag, attrs in tags))
            for tag, attrs in tags:
                if tag == "img":
                    self.assertIn("alt", attrs)
                if tag == "script":
                    self.assertFalse(attrs.get("src", "").startswith("http"))

    def test_current_distribution_claims(self):
        home = (ROOT / "index.html").read_text()
        visible = " ".join(" ".join(Page(ROOT / "index.html").text).split())
        self.assertIn("brew install --cask kapital-labs/tap/kitrove</code>", home)
        self.assertIn("releases/tag/v0.1.9\"", home)
        self.assertNotIn("v0.1.0-rc.4.1", home)
        self.assertIn("macOS · Apple Silicon", visible)
        for platform in ("Windows", "Linux"):
            self.assertIn(f"{platform} · x86-64", visible)
            self.assertIn(f"Download for {platform}", visible)
        for command in ("winget install", "choco install", "apt install", "dnf install"):
            self.assertNotIn(command, home)
        self.assertIn("APT and DNF · RC4.2", visible)
        self.assertIn("docs/LINUX-INSTALL.md", home)
        self.assertIn("./docs/#local-dashboard", home)

    def test_dashboard_walkthrough_links_to_released_reference(self):
        docs = ROOT / "docs/index.html"
        page = Page(docs)
        self.assertIn("local-dashboard", page.ids)
        self.assertIn("https://github.com/Kapital-Labs/kitrove/blob/v0.1.9/docs/LOCAL-DASHBOARD.md", page.refs)
        self.assertIn("<pre><code>kitrove ui</code></pre>", docs.read_text())

    def test_current_pack_review_diagnostics_and_automation_paths(self):
        docs = ROOT / "docs/index.html"
        page = Page(docs)
        visible = " ".join(" ".join(page.text).split())
        self.assertIn("Pack sources", visible)
        self.assertIn("provenance, compatibility, bindings", visible)
        self.assertIn("Create pack", visible)
        self.assertIn("Edit pack members", visible)
        self.assertIn("affected parent packs", visible)
        self.assertIn("leaves collected items, tool placements and trust intact", visible)
        self.assertIn("JSON sync results include a schema version, operation and status", visible)
        self.assertIn("ready and blocked plans, committed changes and recovery", visible)
        self.assertIn("kitrove doctor --support-report", visible)
        self.assertIn("small redacted JSON report", visible)
        self.assertIn("kitrove --json-errors --non-interactive plan --asset review --target codex --json", visible)
        self.assertIn("Use the documented preview and confirmation when applying changes", visible)
        self.assertIn("https://github.com/Kapital-Labs/kitrove/blob/v0.1.9/docs/AGENT-WORKFLOW.md", page.refs)
        self.assertIn("https://github.com/Kapital-Labs/kitrove/blob/v0.1.9/docs/DOCTOR.md", page.refs)
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        self.assertIn("kitrove doctor --support-report", guide)
        self.assertIn("--non-interactive", guide)
        self.assertIn("**Pack sources**", guide)
        self.assertIn("**Edit pack members**", guide)
        self.assertIn("include a schema version, operation and explicit", guide)

    def test_release_and_acceptance_boundaries(self):
        for relative in ("index.html", "docs/index.html"):
            page = ROOT / relative
            source = page.read_text()
            visible = " ".join(" ".join(Page(page).text).split())
            self.assertIn("0.1.9", visible)
            self.assertIn("RC4.2", visible)
            self.assertIn("#ubuntu--apt", source)
            self.assertIn("#fedora--dnf", source)
            self.assertIn("Apple Silicon", visible)
            self.assertNotIn("fresh-install evaluation preview", visible)
            self.assertNotIn("winget install", source)
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        self.assertIn("APT, DNF, and the separate WinGet submission are for RC4.2", docs)
        self.assertIn("quarantine and Gatekeeper enabled", docs)
        self.assertIn("authored packs", docs)
        self.assertIn("Use the 0.1.9 guarded installer for a fresh destination", docs)
        self.assertIn("Binary rollback leaves collection data at its current state", docs)
        self.assertIn("new isolated collection", docs)
        self.assertIn("Keep legacy RC4.2 state separate", docs)
        self.assertIn("Cloud-provider sync is roadmap work", docs)

    def test_exact_release_links_and_verification_before_execution(self):
        release = "https://github.com/Kapital-Labs/kitrove/releases/tag/v0.1.9"
        versioned = "https://github.com/Kapital-Labs/kitrove/blob/v0.1.9/"
        for relative in ("index.html", "docs/index.html"):
            page = Page(ROOT / relative)
            self.assertIn(release, page.refs)
            self.assertNotIn(release + "-rc.5.24", page.refs)
            self.assertIn(versioned + "docs/INSTALLER.md", page.refs)
            self.assertIn(versioned + "release/notes/v0.1.9.md", page.refs)
            visible = " ".join(" ".join(page.text).split())
            if relative == "index.html":
                self.assertIn("Verify manual downloads before running them", visible)
            else:
                self.assertIn("verification guide to check the download before running it", visible)
            self.assertIn("Homebrew", visible)
            self.assertNotIn("Intel Mac and Windows", visible)
            self.assertNotIn("curl |", visible)
            self.assertNotIn("iex", visible)

    def test_homebrew_is_current_fresh_install_not_hidden_in_legacy_details(self):
        for relative in ("index.html", "docs/index.html"):
            source = (ROOT / relative).read_text()
            command = "<pre><code>brew install --cask kapital-labs/tap/kitrove"
            self.assertRegex(source, command + r"(?:\n|</code>)")
            self.assertLess(source.index(command), source.index("<details>"))
            self.assertNotIn("Homebrew remains on RC4.2", source)
            self.assertNotIn("Homebrew and APT/DNF still distribute RC4.2", source)
        docs = " ".join((ROOT / "docs/index.html").read_text().split())
        self.assertIn("Homebrew checks the archive against the checksum", docs)

    def test_repository_setup_guide_starts_with_current_homebrew_install(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        readme = (ROOT.parent / "README.md").read_text()
        for text in (guide, readme):
            self.assertIn("brew install --cask kapital-labs/tap/kitrove\n", text)
        self.assertLess(guide.index("brew install"), guide.index("kitrove init"))
        self.assertIn("## Existing installations", guide)

    def test_homebrew_upgrade_refreshes_the_tap_before_upgrading_current_cask(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        docs = (ROOT / "docs/index.html").read_text()
        commands = "brew update\nbrew upgrade --cask kapital-labs/tap/kitrove\nkitrove --version"
        self.assertIn(commands, guide)
        self.assertIn(commands, docs)
        self.assertIn("./docs/#upgrade-with-homebrew", Page(ROOT / "index.html").refs)

    def test_current_setup_explains_selection_and_exact_bulk_confirmation(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (" ".join(guide.split()), docs):
            self.assertIn("Enter previews", text)
            self.assertIn("all,-3,-8", text)
            self.assertIn("ready set", text)
            self.assertIn("sequential", text)
            self.assertIn("stale", text)
        self.assertIn("Type y and press Enter to save it", docs)
        self.assertIn("Enter alone skips saving", docs)
        self.assertIn("individual", docs)

    def test_scan_guide_explains_terminal_navigation_and_read_only_boundary(self):
        visible = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        guide = " ".join((ROOT.parent / "docs/GETTING-STARTED.md").read_text().split())
        for document in (visible, guide):
            for guidance in ("Up/Down", "displayed shortcut", "View scan issues",
                             "scan again with the same filters", "marked Enter default",
                             "Browsing changes no files"):
                self.assertIn(guidance, document)
        self.assertIn("Adoption still captures fresh content", visible)

    def test_saved_packs_have_a_direct_guided_apply_command(self):
        guide = (ROOT.parent / "docs/ADD-TO-TOOLS.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (guide, docs):
            self.assertIn("kitrove apply", text)
            self.assertIn("Packs", text)
            self.assertIn("separate", text)
        self.assertIn("exact complete bundle", guide)
        self.assertIn("does not run helpers", docs)

    def test_docs_explain_the_skill_comparison(self):
        docs = (ROOT / "docs/index.html").read_text()
        self.assertIn("<code>compare N</code>", docs)
        self.assertIn("<code>diff N</code>", docs)
        self.assertIn("which copy", docs)

    def test_setup_docs_use_current_goal_labels_and_optional_prompt_color(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (guide, docs):
            for label in ("Add saved skills or packs to a tool", "Sync this collection with another computer"):
                self.assertIn(label, text)
            self.assertNotIn("Connect / sync the whole collection", text)
            self.assertIn("NO_COLOR", text)
            self.assertIn("existing setup", text)
            self.assertIn("cyan", text)
        self.assertIn("does not delete or recreate", docs)

    def test_current_source_selection_docs_do_not_offer_empty_approval(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        quick = (ROOT.parent / "docs/SETUP-QUICK-ADOPTION.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (guide, quick, docs):
            with self.subTest(document=text[:40]):
                for guidance in ("from codex", "from codex,-13,-20", "same scan",
                                 "no adoption approval"):
                    self.assertIn(guidance, text)
        for text in (" ".join(guide.split()), docs):
            self.assertIn("numbered source tool", text)
            self.assertIn("skipped-item counts by reason", text)
        self.assertIn("Up to three", quick)
        self.assertIn("named blocker explanations", quick)
        self.assertIn("Ready to preview", quick)
        self.assertIn("**Add skills to collection**", quick)
        self.assertIn("handoff is included in RC5.17", quick)
        self.assertIn("11 names are already", quick)
        self.assertTrue(quick.startswith("# Quick skill collection\n"))
        self.assertNotIn("Next-preview improvement", quick)
        self.assertNotIn("These improvements require a future release", quick)

    def test_current_setup_requires_explicit_write_approval(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        quick = (ROOT.parent / "docs/SETUP-QUICK-ADOPTION.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (guide, quick, docs):
            normalized = " ".join(text.split())
            with self.subTest(document=normalized[:40]):
                self.assertIn("Enter submits", normalized)
                self.assertIn("shortcut", normalized)
                self.assertRegex(normalized, r"selects? immediately")
                self.assertIn("Enter alone skips", normalized)
                self.assertNotIn("without Enter", normalized)
                self.assertNotIn("Enter or y approves", normalized)
        self.assertIn("Check collection storage", docs)
        self.assertIn("approve the move", docs)

    def test_current_git_setup_explains_existing_repository_and_scheme_choice(self):
        guide = (ROOT.parent / "docs/GETTING-STARTED.md").read_text()
        docs = " ".join(" ".join(Page(ROOT / "docs/index.html").text).split())
        for text in (guide, docs):
            normalized = " ".join(text.split())
            for guidance in ("Git repository", "https://", "ssh://", "without its scheme",
                             "known-hosts", "does not create", "current project's remotes"):
                self.assertIn(guidance, normalized)
            self.assertNotIn("In the upcoming setup", normalized)
            self.assertNotIn("still shows HTTPS and SSH as separate", normalized)


if __name__ == "__main__":
    unittest.main()
