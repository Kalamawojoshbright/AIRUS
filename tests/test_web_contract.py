"""Static contract checks for the AIRUS browser interface."""

from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"


class _IdParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "id" and value:
                self.ids.add(value)


class WebContractTests(unittest.TestCase):
    def test_javascript_id_selectors_exist_in_html(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        javascript = (WEB / "app.js").read_text(encoding="utf-8")
        parser = _IdParser()
        parser.feed(html)

        selectors = set(re.findall(r'\\$\\("#([A-Za-z0-9_-]+)"\\)', javascript))
        self.assertTrue(selectors, "expected the app to use explicit ID selectors")
        self.assertEqual(
            selectors - parser.ids,
            set(),
            "JavaScript references HTML IDs that do not exist",
        )

    def test_trap_session_stop_control_is_present_and_initially_disabled(self):
        html = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertRegex(
            html,
            r'<button\\b(?=[^>]*\\bid="trap-end-button")(?=[^>]*\\bdisabled)[^>]*>',
        )


if __name__ == "__main__":
    unittest.main()
