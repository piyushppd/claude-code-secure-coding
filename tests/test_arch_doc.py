"""Offline tests for the security architecture helper: inventory, draw.io reading, the document check and the baseline."""
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins/secure-coding/architecture"))
import arch_doc  # noqa: E402

TEMPLATE = Path(arch_doc.TEMPLATE).read_text(encoding="utf-8")
DOC = "docs/security-architecture.md"
MODEL = "docs/security-architecture.model.json"
DIAGRAM = "docs/security-architecture.drawio"
GRAPH = ('<mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
         '<mxCell id="z" value="Private zone" vertex="1" parent="1"/>'
         '<mxCell id="a" value="&lt;b&gt;Web&lt;/b&gt;&lt;br&gt;app" vertex="1" parent="1"/>'
         '<object id="b" label="Database"><mxCell vertex="1" parent="z"/></object>'
         '<mxCell id="e" edge="1" source="a" target="b" parent="1"/>'
         '<mxCell id="t" value="TLS 5432" vertex="1" parent="e"/></root></mxGraphModel>')


def item(kind, name, source="`main.tf:1`", **fields):
    return {"type": kind, "id": name, "name": name, "source": source, **fields}


BEFORE = [item("component", "web", zone="public"), item("component", "db", zone="private"),
          item("component", "batch"), item("flow", "web-db", **{"from": "web", "to": "db", "protocol": "TLS"})]
NOW = [item("component", "web", zone="Public", technology="nginx"), item("component", "db", zone="public"),
       item("service", "mail"), item("flow", "web-db", **{"from": "web", "to": "db", "protocol": "tls"})]


class ArchDocTests(unittest.TestCase):
    object_format = "sha1"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name, "repo")
        self.root.mkdir()
        self.write("main.tf", 'resource "a" "b" {}\n\nx = 1\n')
        self.write("README.md", "# App\n")

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")
        return str(path)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("init", "-q", "--object-format=" + self.object_format)
        self.git("add", "-A")
        self.git("commit", "-qm", "x")
        return self.git("rev-parse", "--short", "HEAD")

    def run_tool(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = arch_doc.main(["--root", str(self.root), *args])
        return code, out.getvalue()

    # --- inventory
    def test_inventory_sorts_sources_and_hides_secrets(self):
        self.write("docs/overview.drawio", GRAPH)
        self.write("docs/design.docx", "x")
        self.write("ops/rules.yml", "groups:\n- name: a\n")
        self.write("k8s/app.yaml", "apiVersion: v1\nkind: Pod\n")
        self.write("node_modules/x/README.md", "x")
        self.write(DOC, "old output")
        for secret in (".env", "certs/server.key", "secrets/README.md", "terraform.tfstate"):
            self.write(secret, "x")
        code, out = self.run_tool("inventory")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"Diagrams: 1\n- docs/overview.drawio  \[read with")
        self.assertRegex(out, r"Observability: 1\n- ops/rules.yml")
        self.assertRegex(out, r"README files: 1\n- README.md")
        self.assertRegex(out, r"Infrastructure: 2\n- main.tf\n- k8s/app.yaml")
        self.assertRegex(out, r"Design documents: 1\n- docs/design.docx  \[cannot be read")
        self.assertIn("secrets: 4 file(s)", out)
        for hidden in ("server.key", ".env", "tfstate", "node_modules", DOC):
            self.assertNotIn(hidden, out)

    def test_inventory_does_not_follow_links_out_of_the_repository(self):
        outside = self.root.parent / "outside.md"
        outside.write_text("x")
        os.symlink(outside, self.root / "README-link.md")
        self.assertNotIn("README-link", self.run_tool("inventory")[1])

    # --- diagram
    def test_diagram_plain_compressed_and_svg(self):
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        packed = base64.b64encode(deflate.compress(urllib.parse.quote(GRAPH).encode()) + deflate.flush()).decode()
        plain = f'<mxfile><diagram name="Main">{GRAPH}</diagram></mxfile>'
        escaped = plain.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;")
        for text in (plain, f'<mxfile><diagram name="Main">{packed}</diagram></mxfile>',
                     '<!DOCTYPE svg PUBLIC "x" "y"><svg xmlns="http://www.w3.org/2000/svg" content="' + escaped + '"/>'):
            code, out = self.run_tool("diagram", self.write("d.drawio", text))
            self.assertEqual(code, 0, out)
            self.assertIn("- Web app\n", out)
            self.assertIn("- Database  [inside: Private zone]", out)
            self.assertIn("- Web app -> Database: TLS 5432", out)

    def test_diagram_rejects_entities_and_junk(self):
        for text in ('<!DOCTYPE x [<!ENTITY a "b">]><mxfile/>', "not xml", "<mxfile/>",
                     "<mxfile><diagram>!!!!</diagram></mxfile>"):
            self.assertEqual(self.run_tool("diagram", self.write("d.drawio", text))[0], 2, text)

    def test_diagram_without_sizes_is_reported(self):
        self.assertIn("no box has a size", self.run_tool("diagram", self.write("d.drawio", GRAPH))[1])

    # --- draw
    def drawing(self, items=NOW):
        code, out = self.run_tool("draw", self.write(MODEL, {"items": items}))
        self.assertEqual(code, 0, out)
        return arch_doc.ET.parse(self.root / DIAGRAM).getroot()

    def test_drawing_has_visible_boxes_that_do_not_overlap(self):
        names = [item("component", f"c{n}", zone=f"zone {n % 3}") for n in range(9)] + [item("service", "x"), item("service", "y")]
        flows = [item("flow", f"f{a}-{b}", **{"from": a, "to": b, "protocol": "HTTPS", "data": "a long description " * 9})
                 for a, b in (("c0", "c1"), ("c0", "c2"), ("c0", "c3"), ("c0", "c6"), ("c1", "c0"), ("c2", "c0"), ("c3", "c0"),
                              ("c1", "x"), ("c5", "y"), ("x", "c4"), ("c8", "c8"))]
        root = self.drawing(names + flows)
        cells = {c.get("id"): c for c in root.iter("mxCell")}
        boxes = {}
        for key, cell in cells.items():
            if cell.get("vertex") == "1":
                g = cell.find("mxGeometry")
                self.assertGreater(float(g.get("width")) * float(g.get("height")), 0, key)
                if key.startswith(("component:", "service:")):
                    zone = cells[cell.get("parent")].find("mxGeometry")
                    x, y = (float(g.get(k)) + float(zone.get(k)) for k in "xy")
                    boxes[key] = (x, y, x + float(g.get("width")), y + float(g.get("height")))
                    self.assertLess(boxes[key][3], float(zone.get("y")) + float(zone.get("height")))
        self.assertEqual(len(boxes), 11)
        for a, p in boxes.items():
            for b, q in boxes.items():
                self.assertTrue(a == b or p[2] <= q[0] or q[2] <= p[0] or p[3] <= q[1] or q[3] <= p[1], (a, b))
        arrows = [c for c in cells.values() if c.get("edge") == "1"]
        self.assertEqual(len(arrows), 10)
        for arrow in arrows:
            for point in arrow.iter("mxPoint"):
                x, y = float(point.get("x")), float(point.get("y"))
                for key, p in boxes.items():
                    self.assertFalse(p[0] < x < p[2] and p[1] < y < p[3], (arrow.get("id"), key))

    def test_drawing_marks_changes_and_reads_back(self):
        self.baseline()
        self.drawing()
        out = self.run_tool("diagram", str(self.root / DIAGRAM))[1]
        self.assertIn("- mail (added)  [inside: Outside the system]", out)
        self.assertIn("- db (changed)  [inside: Public]", out)
        self.assertIn("- batch (not found in the code)", out)
        self.assertIn("web nginx -> db (changed): tls", out)
        code, _ = self.run_tool("draw", str(self.root / arch_doc.BASELINE), "--output", str(self.root / "b.drawio"))
        self.assertEqual(code, 0)
        self.assertNotIn("not found", (self.root / "b.drawio").read_text())

    def test_drawing_escapes_names(self):
        self.drawing([dict(item("component", "a"), name="<img src=x onerror=alert(1)>")])
        text = (self.root / DIAGRAM).read_text()
        self.assertIn("&amp;lt;img", text)
        self.assertNotIn("&lt;img", text)

    def test_drawing_edited_by_a_person_is_kept(self):
        self.drawing()
        path = self.root / DIAGRAM
        path.write_text(path.read_text().replace('host="arch_doc.py"', 'host="app.diagrams.net"'))
        code, out = self.run_tool("draw", str(self.root / MODEL))
        self.assertEqual(code, 2)
        self.assertIn("edited by a person", out)
        self.assertIn("was edited by a person", self.check()[1])

    def test_missing_or_old_drawing_fails_the_check(self):
        self.write(MODEL, {"items": NOW})
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("security-architecture.drawio is missing", out)
        self.drawing()
        self.assertEqual(self.check()[0], 0)
        self.write(MODEL, {"items": NOW[:2]})
        self.assertIn("is out of date", self.check()[1])

    # --- check
    def document(self, rows=None, delta=(), profile="To be confirmed by the system owner"):
        """The template filled in: every control Unknown, except those in `rows` {id: (status, how, evidence, action)}."""
        lines, skip = [], False
        for line in TEMPLATE.splitlines():
            skip = skip or line.startswith("<!-- guide:")
            if not skip:
                cells = arch_doc.split_row(line) if line.startswith("|") else []
                if cells and arch_doc.CONTROL_ID.match(cells[0]):
                    values = (rows or {}).get(cells[0], ("Unknown", "Not in the sources.", "-", "Ask the owner"))
                    line = "| " + " | ".join([cells[0], cells[1], "To be confirmed", *values]) + " |"
                elif line.startswith("| SSP profile |"):
                    line = f"| SSP profile | {profile} |"
                elif line.startswith("| <<type:id>>"):
                    line = "\n".join("| " + " | ".join(r) + " |" for r in delta)
                lines.append(arch_doc.re.sub(r"<<[^<>]+>>", "text", line))
            skip = skip and "-->" not in line
        return self.write(DOC, "\n".join(lines) + "\n")

    def check(self, *args, **kwargs):
        return self.run_tool("check", self.document(*args, **kwargs))

    def test_template_itself_is_not_a_finished_document(self):
        code, out = self.run_tool("check", self.write(DOC, TEMPLATE))
        self.assertEqual(code, 1)
        self.assertIn("not filled", out)
        self.assertIn("guide comment not removed", out)

    def test_complete_document_passes(self):
        code, out = self.check({"DP-1": ("Implemented", "Region is set.", "`main.tf:1-3`", "-"),
                                "DP-2": ("Documented", "Owner says so.", "`user:2026-01-31`", "-"),
                                "DP-3": ("Not applicable", "No network.", "-", "-")})
        self.assertEqual(code, 0, out)
        self.assertIn("1 Implemented, 1 Documented", out)

    def test_unsupported_claims_fail(self):
        (self.root / ".env").write_text("A=1\n")
        cases = {
            ("Implemented", "x", "-", "-"): "cites no valid source",
            ("Implemented", "x", "`README.md:1`", "-"): "cites only documents",
            ("Implemented", "x", "`user:2026-01-31`", "-"): "cites only documents",
            ("Implemented", "x", "`missing.tf:1`", "-"): "is not a file in this repository",
            ("Implemented", "x", "`main.tf:99`", "-"): "the file has 3 lines",
            ("Implemented", "x", "`main.tf:2`", "-"): "points at blank lines",
            ("Implemented", "x", "`../outside.tf`", "-"): "is not a file in this repository",
            ("Documented", "x", "`" + DOC + "`", "-"): "cites this document itself",
            ("Documented", "x", "`user:2026-02-31`", "-"): "not a valid date",
            ("Implemented", "x", "`.env`", "-"): "may hold secrets",
            ("Compliant", "x", "`main.tf`", "-"): "is not one of",
            ("Gap", "x", "-", "-"): "needs a next action",
            ("Unknown", "-", "-", "Ask"): "needs an explanation",
        }
        (self.root.parent / "outside.tf").write_text("x\n")
        for row, message in cases.items():
            code, out = self.check({"DP-1": row})
            self.assertEqual(code, 1, row)
            self.assertIn(message, out)

    def test_removed_or_renamed_parts_fail(self):
        text = Path(self.document()).read_text()
        for old, new, message in (("## 7. Network security", "## Network", "section missing: '7. Network security'"),
                                  ("| NS-1 |", "| NS-99 |", "control row missing: NS-1"),
                                  ("| Data Residency |", "| Data Location |", "title should be 'Data Residency'"),
                                  ("## 1. Summary", "(source: `nope.md`)\n## 1. Summary", "`nope.md` is not a file")):
            self.assertIn(old, text)
            code, out = self.run_tool("check", self.write(DOC, text.replace(old, new)))
            self.assertEqual(code, 1)
            self.assertIn(message, out)

    # --- SSP profiles and levels
    def test_profile_data_matches_the_template(self):
        ssp = arch_doc.load_profiles()
        rows = {cells[0]: cells[1] for _, cells in arch_doc.parse_doc(TEMPLATE)[1]}
        outside = {c for c in ssp["titles"] if c.startswith(("PM-", "HR-"))}
        self.assertEqual(rows, {c: t for c, t in ssp["titles"].items() if c not in outside})
        self.assertEqual(set(ssp["summaries"]), set(rows))
        listed = " ".join(TEMPLATE.split("## 18.")[1].split())
        for control in outside:
            self.assertIn(f"{control} {ssp['titles'][control]}", listed)
        for control, title in ssp["not_in_a_profile"].items():
            self.assertIn(f"{control} {title}", listed)
        # The number of controls that each published page states or lists.
        self.assertEqual({name: len(p["levels"]) for name, p in ssp["profiles"].items()},
                         {"Low-Risk Cloud": 118, "Low-Risk On-Premises": 104, "Low-Risk SaaS": 50, "Medium-Risk Cloud": 118,
                          "Medium-Risk SaaS": 54, "High-Risk Cloud CII": 138, "Generative AI": 15, "Sandbox": 117})

    def test_levels_follow_the_confirmed_profile(self):
        doc = self.document(profile="Medium-Risk Cloud (`user:2026-01-31`) + Generative AI")
        code, out = self.run_tool("check", doc)
        self.assertEqual(code, 1)
        self.assertIn("level 'To be confirmed' does not match", out)
        self.assertIn("DC-1 is not in the document's SSP profile", out)
        code, out = self.run_tool("levels", doc)
        self.assertEqual(code, 0, out)
        self.assertIn("removed, not in this profile: DP-5", out)
        self.assertIn("- AS-7: Perform access control checks on every authenticated request.", out)
        text = Path(doc).read_text()
        self.assertIn("| AS-7 | Access Control Check Enforcement | 0 |", text)
        self.assertIn("| AS-13 | Exposure of Internal System Details | 2 |", text)
        self.assertIn("| GA-9 | External AI API services - Data classification | 0 |", text)
        self.assertNotIn("| DC-1 |", text)
        code, out = self.run_tool("check", doc)
        self.assertEqual(code, 0, out)
        self.assertNotIn("has not confirmed", out)
        gap = "| 2 | New supplier | Data | Assess it | System owner | SA-1 |\n\n## 17."
        code, out = self.run_tool("check", self.write(DOC, text.replace("\n## 17.", gap)))
        self.assertIn("SA-1 is not in the document's SSP profile", out)
        self.write(DOC, text)
        self.run_tool("levels", doc)
        self.assertEqual(Path(doc).read_text(), text)

    def test_new_document(self):
        doc = str(self.root / "docs/new.md")
        self.assertIn("is not one of", self.run_tool("new", doc, "--profile", "Medium")[1])
        self.assertIn("inside the repository", self.run_tool("new", str(self.root.parent / "new.md"))[1])
        self.assertFalse(Path(doc).exists())
        code, out = self.run_tool("new", doc)
        self.assertEqual(code, 0, out)
        text = Path(doc).read_text()
        self.assertIn(f"| SSP profile | {arch_doc.DEFAULT_PROFILE} |", text)
        self.assertEqual(len(arch_doc.parse_doc(text)[1]), 112)
        self.assertNotIn("<<level>>", text)
        self.assertIn("- AC-10: ", out)
        code, out = self.run_tool("new", doc)
        self.assertEqual(code, 2)
        self.assertIn("already exists", out)
        self.assertEqual(self.run_tool("new", str(self.root / "docs/low.md"), "--profile", "Low-Risk SaaS (user:2026-01-31)")[0], 0)
        self.assertIn("| Low-Risk SaaS (user:2026-01-31) |", (self.root / "docs/low.md").read_text())

    def test_unconfirmed_or_unknown_profile(self):
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertIn("no status can be read as compliant", out)
        doc = self.document(profile=arch_doc.DEFAULT_PROFILE)
        code, out = self.run_tool("levels", doc)
        self.assertEqual(code, 0, out)
        text = Path(doc).read_text()
        self.assertIn("| AS-7 | Access Control Check Enforcement | 0 |", text)
        self.assertNotIn("| GA-9 |", text)
        self.assertEqual(text.count("| Control | Title | Level |"), 8)  # none left empty in sections 13 and 14
        self.assertIn("## 14. Generative AI", text)
        code, out = self.run_tool("check", doc)
        self.assertEqual(code, 0, out)
        self.assertIn("no status can be read as compliant", out)
        self.assertIn(f"| SSP profile | {arch_doc.DEFAULT_PROFILE} |", TEMPLATE)
        code, out = self.check(profile="Medium Risk")
        self.assertEqual(code, 1)
        self.assertIn("SSP profile 'Medium Risk' is not one of", out)

    def test_ids_outside_every_profile_fail(self):
        text = Path(self.document()).read_text()
        self.assertIn("DP-7", text)  # section 18 may name it
        for control, message in (("DP-7", "in the SSP catalogue but in no published security profile"),
                                 ("DP-9", "not a control in any published SSP profile")):
            gap = f"| 2 | Data leaves | Exposure | Stop it | System owner | {control} |\n"
            code, out = self.run_tool("check", self.write(DOC, text.replace("\n## 17.", gap + "\n## 17.")))
            self.assertEqual(code, 1)
            self.assertIn(f"{control} is {message}" if control == "DP-7" else message, out)

    def test_handling_notice_is_required(self):
        doc = self.document()
        text = Path(doc).read_text()
        code, out = self.run_tool("check", self.write(DOC, text.replace("**Handling:**", "Note:")))
        self.assertEqual(code, 1)
        self.assertIn("handling notice is missing", out)
        self.assertIn(arch_doc.drawio.NOTICE, arch_doc.drawio.build({}, {}, "x"))

    def test_custom_template(self):
        template = self.write("template.md", "## Our section\n\n| XY-1 | Our rule | a | b | c | d |\n")
        doc = self.write(DOC, "## Our section\n\n| XY-1 | Our rule | Gap | None. | - | Add it |\n")
        self.assertEqual(self.run_tool("check", doc, "--template", template)[0], 0)
        self.assertEqual(self.run_tool("check", doc)[0], 1)

    # --- baseline and delta
    def baseline(self):
        self.write("docs/overview.drawio", GRAPH)
        self.commit()
        draft = self.write("../draft.json", {"sources": ["docs/overview.drawio"], "items": BEFORE})
        return self.run_tool("baseline", draft)

    def delta_rows(self, ref):
        return [["component:db", "Changed", "private", "public", "Higher: reachable from the internet.", "NS-1", ref, "Pending"],
                ["component:batch", "Not built yet", "job", "-", "No change until it is built.", "-", "-", "Pending"],
                ["service:mail", "Added", "-", "mail", "Higher: personal data leaves the system.", "DP-1", ref, "Pending"]]

    def test_baseline_is_recorded_once(self):
        code, out = self.baseline()
        self.assertEqual(code, 0, out)
        record = json.loads((self.root / arch_doc.BASELINE).read_text())
        self.assertEqual(record["commit"], self.git("rev-parse", "HEAD"))
        self.assertEqual(len(record["sources"][0]["sha256"]), 64)
        code, out = self.run_tool("baseline", str(self.root.parent / "draft.json"))
        self.assertEqual(code, 2)
        self.assertIn("already exists", out)

    def test_bad_models_are_rejected(self):
        self.commit()
        for data in ({"items": BEFORE}, {"sources": ["nope.drawio"], "items": BEFORE},
                     {"sources": ["README.md"], "items": []},
                     {"sources": ["README.md"], "items": [BEFORE[0], BEFORE[0]]},
                     {"sources": ["README.md"], "items": [item("server", "a")]},
                     {"sources": ["README.md"], "items": [item("flow", "a", **{"from": "x", "to": "y"})]}, []):
            self.assertEqual(self.run_tool("baseline", self.write("../draft.json", data))[0], 2, data)
        self.assertFalse((self.root / arch_doc.BASELINE).exists())

    def test_delta_lists_changes_and_commits(self):
        self.baseline()
        self.write("main.tf", "changed\n")
        self.write("app.py", "not an architecture file\n")
        ref = self.commit()
        self.write("compose.yaml", "services: {}\n")
        self.write(DIAGRAM, GRAPH)
        code, out = self.run_tool("delta", self.write(MODEL, {"items": NOW}))
        self.assertEqual(code, 0, out)
        self.assertIn("component:db | changed | db | zone: private -> public", out)
        self.assertIn("component:batch | missing", out)
        self.assertIn("service:mail | added", out)
        # Letter case, and detail that the baseline did not state, are not changes.
        self.assertNotIn("component:web |", out)
        self.assertNotIn("flow:web-db |", out)
        self.assertRegex(out, rf"- main.tf: {ref} \d{{4}}-\d\d-\d\d\n")
        self.assertIn("- compose.yaml: never committed", out)
        self.assertNotIn("app.py", out)
        self.assertNotIn(DIAGRAM, out)

    def test_every_change_must_be_explained(self):
        self.baseline()
        self.drawing()
        ref = f"2026-01-31, `{self.git('rev-parse', '--short', 'HEAD')}`"
        code, out = self.check(delta=self.delta_rows(ref))
        self.assertEqual(code, 0, out)
        self.assertIn("Changes from the baseline: 3", out)
        full = f"2026-01-31, `{self.git('rev-parse', 'HEAD')}`"
        self.assertEqual(self.check(delta=self.delta_rows(full))[0], 0)
        for row, column, value, message in ((0, None, None, "not explained: component:db (changed)"),
                                            (0, 1, "Added", "change should be Changed"),
                                            (0, 4, "Fine", "security impact must start with"),
                                            (0, 6, "2026-01-31, `abcdef1`", "commit `abcdef1` not found"),
                                            (0, 6, "2026-01-31", "needs a commit"),
                                            (0, 6, "uncommitted", "needs the date"),
                                            (0, 7, "-", "needs a decision"),
                                            (0, 0, "component:web", "does not differ")):
            rows = self.delta_rows(ref)
            if column is None:
                del rows[row]
            else:
                rows[row][column] = value
            code, out = self.check(delta=rows)
            self.assertEqual(code, 1, message)
            self.assertIn(message, out)

    def test_current_model_needs_built_evidence(self):
        self.baseline()
        ref = "2026-01-31, uncommitted"
        code, out = self.check(delta=self.delta_rows(ref))
        self.assertIn("security-architecture.model.json is needed", out)
        copied = [dict(NOW[0], source="`docs/overview.drawio`")] + NOW[1:]
        self.write(MODEL, {"items": copied})
        code, out = self.check(delta=self.delta_rows(ref))
        self.assertEqual(code, 1)
        self.assertIn("model component:web: cite the code", out)

    def test_edited_baseline_diagram_is_noted(self):
        self.baseline()
        self.write("docs/overview.drawio", GRAPH.replace("Database", "Cache"))
        out = self.run_tool("delta", self.write(MODEL, {"items": NOW}))[1]
        self.assertIn("docs/overview.drawio was edited or removed after the baseline", out)

    def test_changes_without_a_baseline_fail(self):
        code, out = self.check(delta=self.delta_rows("2026-01-31, uncommitted"))
        self.assertEqual(code, 1)
        self.assertIn("does not exist", out)


class Sha256RepositoryTests(ArchDocTests):
    """The same tests in a repository with 64-character commit ids, like this plugin's own."""
    object_format = "sha256"


if __name__ == "__main__":
    unittest.main()
