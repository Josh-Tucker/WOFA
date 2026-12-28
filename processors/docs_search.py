"""Build a section index from the rendered documentation, excluding site navigation."""

from bs4 import BeautifulSoup, Comment, NavigableString


def index_sections(html: str, filename: str) -> list[dict]:
    article = BeautifulSoup(html, "html.parser").select_one(".docs-article")
    title = article.h1.get_text(strip=True)
    sections = []
    for node in article.descendants:
        if node.name in ("h1", "h2", "h3"):
            anchor = "" if node.name == "h1" else "#" + node["id"]
            sections.append(
                {
                    "page": title,
                    "heading": node.get_text(" ", strip=True),
                    "url": filename + anchor,
                    "text": "",
                    "fields": [],
                }
            )
        elif node.name == "tr" and node.td and sections:
            sections[-1]["fields"].append(node.td.get_text(strip=True))
        elif (
            sections
            and isinstance(node, NavigableString)
            and not isinstance(node, Comment)
            and node.parent.name not in ("h1", "h2", "h3", "script", "style")
        ):
            sections[-1]["text"] += str(node) + " "
    for section in sections:
        section["text"] = " ".join(section["text"].split())
    return sections
