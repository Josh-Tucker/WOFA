import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from bs4 import BeautifulSoup

from processors import api, site


class DocumentationTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        self.feed = {
            "OSVersions": [
                {
                    "Group": "Windows 11",
                    "OSVersion": "Windows 11 24H2",
                    "VersionLabel": "24H2",
                    "SecurityReleases": [],
                }
            ]
        }
        with patch.object(site, "OUTPUT_DIR", self.output):
            site.generate(self.feed)

    def page(self, name):
        return BeautifulSoup((self.output / name).read_text(), "html.parser")

    def test_homepage_assets_and_accessible_labels(self):
        page = self.page("index.html")
        self.assertTrue(page.select_one('meta[name="description"]')["content"].strip())
        self.assertTrue(page.select_one("#nav-drawer")["aria-label"].strip())
        for tag in page.select('link[rel="stylesheet"], script[src]'):
            path = tag.get("href") or tag["src"]
            self.assertTrue((self.output / path).is_file(), path)
            if tag.name == "script" and tag.find_parent("head"):
                self.assertTrue(tag.has_attr("defer"), path)
        for button in page.select("button[data-feed-url]"):
            name = button.get("aria-label", button.get_text(" ", strip=True))
            self.assertIn("Copy URL", name)

    def test_directory_matches_published_feed_paths(self):
        links = [a["href"] for a in self.page("feeds.html").select("#directory a")]
        expected = ["v1/windows_data_feed.json", "windows_release_feed.rss"]
        for path, *_ in api.filtered_feeds(self.feed):
            expected.extend([f"v1/{path}.json", f"v1/{path}.rss"])
        self.assertCountEqual(links, expected)

    def test_navigation_and_current_page(self):
        for href in ("docs.html", "feeds.html"):
            self.assertEqual(
                len(self.page("index.html").select(f'a[href="{href}"]:not(main a)')), 2
            )
        nav = self.page("docs.html").select_one(".docs-nav")
        for link in nav.select('a[href^="docs"]'):
            name = link["href"]
            page = self.page(name)
            self.assertEqual(page.select_one("h1").get_text(strip=True), link.get_text(strip=True))
            self.assertEqual(page.select_one(".docs-nav [aria-current]")["href"], name)

    def test_search_index_covers_docs_and_links_to_real_sections(self):
        index = json.loads((self.output / "docs-search.json").read_text())
        pages = {path.name: self.page(path.name) for path in self.output.glob("docs*.html")}
        entries = {item["url"]: item for item in index}
        self.assertEqual(len(index), len(entries))
        self.assertEqual(set(pages), {url for url in entries if "#" not in url})
        for url, entry in entries.items():
            name, _, anchor = url.partition("#")
            if anchor:
                heading = pages[name].find(id=anchor)
                self.assertIsNotNone(heading, url)
                self.assertEqual(entry["heading"], heading.get_text(" ", strip=True))
            self.assertNotIn("Documentation menu", entry["text"])
        self.assertIn("UpdateHash", entries["docs-api.html#root"]["fields"])
        self.assertTrue(
            any(
                item["page"] == "PowerShell" and "Invoke-RestMethod" in item["text"]
                for item in index
            )
        )
