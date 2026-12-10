#!/usr/bin/env python3
"""Text size floor on every page: python3 -m unittest test_fonts."""
import glob, os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FLOOR = 12  # px; uppercase labels and chart axes may sit here
TEXT = 13   # px; running text, captions, cells and hovers on desktop
SIZE = re.compile(r"font-size:\s*([\d.]+)px|font:\s*(?:italic\s+)?(?:\d{3}\s+)?([\d.]+)px")


def sources():
    for p in ["ui.css", "ui.js", "index.html", "proofs_view.html", "eez_view.html"]:
        with open(os.path.join(HERE, p)) as f:
            yield p, f.read()


def rules(css):
    """(selector, body, inside a media query) for each rule."""
    depth, media, out = 0, [], []
    for m in re.finditer(r"([^{}]*)\{|\}", css):
        if m.group(0) == "}":
            depth -= 1
            if media and media[-1] == depth:
                media.pop()
            continue
        sel = m.group(1).strip()
        if sel.startswith("@media"):
            media.append(depth)
        else:
            end = css.index("}", m.end())
            out.append((sel, css[m.end():end], bool(media)))
        depth += 1
    return out


class Floor(unittest.TestCase):
    def test_nothing_below_the_floor_in_styles_or_scripts(self):
        bad = []
        for p, s in sources():
            for i, line in enumerate(s.split("\n"), 1):
                for m in SIZE.finditer(line):
                    v = float(m.group(1) or m.group(2))
                    if v < FLOOR:
                        bad.append((p, i, v))
        self.assertEqual(bad, [])
        with open(os.path.join(HERE, "ui.css")) as f:
            css = f.read()
        self.assertIn(".mono{font-family:var(--mono);font-size:max(.92em,13px)}", css)  # em sizes keep the floor
        self.assertIn("font-size:max(.56em,13px)", css)  # units beside a figure
        for m in re.finditer(r"font-size:\s*(0?\.\d+)em|font:\s*(?:italic\s+)?(?:\d{3}\s+)?(0?\.\d+)em", css):
            self.fail("relative size without a floor: " + css[max(0, m.start() - 40):m.end()])

    def test_desktop_running_text_is_13_px_or_more(self):
        with open(os.path.join(HERE, "ui.css")) as f:
            css = f.read()
        small = []
        for sel, body, in_media in rules(css):
            m = SIZE.search(body)
            if in_media or not m:
                continue
            v = float(m.group(1) or m.group(2))
            caps = "uppercase" in body or ".cap" in sel or sel.startswith("svg") or "svg " in sel or "th" in re.split(r"[\s>.,:]+", sel)
            if v < TEXT and not caps and "island" not in sel and ".pill" not in sel:
                small.append((sel, v))
        self.assertEqual(small, [])
        self.assertIn("body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.5", css)


if __name__ == "__main__":
    unittest.main()
