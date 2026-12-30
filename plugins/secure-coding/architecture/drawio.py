"""Draws an architecture model as a draw.io file: one container per zone, one box per component or service, and the data
flows between them. Used by arch_doc.py. Standard library only.

Zones are columns. Each arrow runs in its own track in the gaps between columns, so arrows do not cross boxes, and its
text sits beside the right edge of a box, where every arrow has its own row."""
import html
import re
import textwrap
import xml.etree.ElementTree as ET

NOTICE = "Handling: describes security weaknesses. Keep in a private, approved repository. Do not publish."
HOST = "arch_doc.py"  # draw.io writes its own host when a person saves the file, so this marks an unedited one.
BOX_W, BOX_H, ROW_GAP, PORT = 190, 76, 68, 50
PAD, HEADER, LABEL_W, TRACK = 28, 40, 200, 16
TOP = 90

BOX = "rounded=1;absoluteArcSize=1;arcSize=16;whiteSpace=wrap;html=1;fontSize=12;"
STORE = "shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;backgroundOutline=1;size=9;fontSize=12;"
ZONE = ("swimlane;startSize=32;html=1;whiteSpace=wrap;rounded=1;dashed=1;fontStyle=1;fontSize=13;collapsible=0;"
        "fillColor=#F5F7FA;swimlaneFillColor=#FBFCFD;strokeColor=#5B6B7F;fontColor=#2B3A4B;")
TEXT = "text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontColor=#2B3A4B;"
ARROW = "edgeStyle=orthogonalEdgeStyle;html=1;rounded=1;endArrow=block;endFill=1;fontSize=11;labelBackgroundColor=#FFFFFF;"
COLOURS = {  # change: (fill, line)
    None: ("#DAE8FC", "#6C8EBF"), "external": ("#EEEEEE", "#666666"), "added": ("#D5E8D4", "#4E8A3E"),
    "changed": ("#FFE6CC", "#C77700"), "missing": ("#F8CECC", "#B85450")}
WORDS = {"added": "added", "changed": "changed", "missing": "not found in the code"}
STORES = {"database", "postgres", "postgresql", "mysql", "sqlite", "mongodb", "redis", "bucket", "dynamodb", "rds", "s3"}


def norm(text):
    return " ".join(text.split()).casefold()


def lines_to_html(lines):
    """draw.io shows labels as HTML, and names come from the repository, so every line is escaped."""
    return "<br>".join(html.escape(line) for line in lines)


def shorten(text, width, rows):
    lines = textwrap.wrap(" ".join(text.split()), width) or [""]
    if len(lines) > rows:
        lines = lines[:rows]
        lines[-1] = lines[-1][:width - 3].rstrip(" ,;") + "..."
    return lines


def order_columns(boxes, flows):
    """Zones in the order that data reaches them, with the services that are outside every zone last."""
    targets = {f["to"] for f in flows}
    queue = [b for b in boxes if b not in targets] or list(boxes)[:1]
    seen = []
    while queue or len(seen) < len(boxes):
        box = queue.pop(0) if queue else next(b for b in boxes if b not in seen)
        if box not in seen:
            seen.append(box)
            queue += [f["to"] for f in flows if f["from"] == box]
    columns = {}
    for box in seen:
        columns.setdefault(boxes[box]["column"], []).append(box)
    return sorted(columns.items(), key=lambda c: c[0] == "external")


def build(items, changes, title):
    """items: {key: item}, including the ones only in the baseline. changes: {key: (kind, [details])}."""
    boxes, flows = {}, []
    for key, item in items.items():
        if item["type"] in ("component", "service") and item["id"] not in boxes:
            zone = item.get("zone", "")
            outside = item["type"] == "service" and not zone
            boxes[item["id"]] = {"key": key, "item": item, "right": [], "left": [],
                                 "column": "external" if outside else norm(zone),
                                 "zone": "Outside the system" if outside else zone[:1].upper() + zone[1:] or "Zone not stated"}
    for key, item in items.items():
        if item["type"] == "flow" and item["from"] != item["to"]:
            flows.append(dict(item, key=key))
    columns = order_columns(boxes, flows)
    place = {box: (c, r) for c, (_, names) in enumerate(columns) for r, box in enumerate(names)}

    # Choose a route for each arrow, then give it a port on each box and a track in each gap it uses.
    tracks, lanes, straight = [0] * (len(columns) + 1), 0, set()
    for flow in flows:
        a, b = flow["from"], flow["to"]
        (ca, ra), (cb, rb) = place[a], place[b]
        if ca == cb and abs(ra - rb) == 1 and frozenset((a, b)) not in straight:
            straight.add(frozenset((a, b)))
            flow["route"] = "straight"
            continue
        flow["route"] = "side" if ca == cb else "forward" if ca < cb else "back"
        boxes[a]["right" if ca <= cb else "left"].append((flow, "out"))
        boxes[b]["left" if ca < cb else "right"].append((flow, "in"))
        # Gap n is to the right of column n - 1.
        flow["gap_out"], flow["gap_in"] = (ca + 1 if ca <= cb else ca), (cb if ca < cb else cb + 1)
        flow["track_out"] = tracks[flow["gap_out"]]
        tracks[flow["gap_out"]] += 1
        if flow["gap_in"] != flow["gap_out"]:
            flow["track_in"] = tracks[flow["gap_in"]]
            tracks[flow["gap_in"]] += 1
            flow["lane"] = lanes
            lanes += 1

    top = TOP + lanes * TRACK
    x, gap_x = 40, [40]
    for c, (_, names) in enumerate(columns):
        y = top + HEADER + PAD
        for name in names:
            box = boxes[name]
            box["h"] = max(BOX_H, PORT * max(len(box["right"]), len(box["left"])) + 8)
            box["x"], box["y"] = x + PAD, y
            y += box["h"] + ROW_GAP
        gap_x.append(x + BOX_W + 2 * PAD)
        x = gap_x[-1] + (LABEL_W if tracks[c + 1] else 40) + TRACK * tracks[c + 1] + 20
    bottom = max(b["y"] + b["h"] for b in boxes.values()) + PAD if boxes else top

    for box in boxes.values():
        for side in ("right", "left"):
            for n, (flow, end) in enumerate(box[side], 1):
                share = n / (len(box[side]) + 1)
                flow["y_" + end], flow["share_" + end] = box["y"] + box["h"] * share, share

    for flow in flows:  # A small step in an arrow looks like a mistake, so straighten it where the target has room.
        if flow["route"] in ("forward", "back") and "lane" not in flow:
            box = boxes[flow["to"]]
            share = (flow["y_out"] - box["y"]) / box["h"]
            if len(box["left" if flow["route"] == "forward" else "right"]) == 1 and 0.15 <= share <= 0.85:
                flow["y_in"], flow["share_in"] = flow["y_out"], share

    file = ET.Element("mxfile", host=HOST)
    page = ET.SubElement(file, "diagram", id="architecture", name="Architecture")
    model = ET.SubElement(page, "mxGraphModel", grid="1", gridSize="10", page="0", tooltips="1", connect="1", arrows="1")
    root = ET.SubElement(model, "root")
    ET.SubElement(root, "mxCell", id="0")
    ET.SubElement(root, "mxCell", id="1", parent="0")

    def vertex(cell_id, lines, style, x, y, w, h, parent="1", **more):
        cell = ET.SubElement(root, "mxCell", id=cell_id, value=lines_to_html(lines), style=style, vertex="1",
                             parent=parent, **more)
        ET.SubElement(cell, "mxGeometry", x=f"{x:g}", y=f"{y:g}", width=f"{w:g}", height=f"{h:g}", **{"as": "geometry"})

    vertex("title", [title], TEXT + "fontSize=18;fontStyle=1;", 40, 20, 900, 30)
    vertex("handling", [NOTICE], TEXT + "fontSize=12;fontStyle=1;fontColor=#B00020;", 40, 48, 900, 20)
    for c, (_, names) in enumerate(columns):
        zone_x = boxes[names[0]]["x"] - PAD
        vertex(f"zone-{c}", [boxes[names[0]]["zone"]], ZONE, zone_x, top, BOX_W + 2 * PAD, bottom - top)
        for name in names:
            box, item = boxes[name], boxes[name]["item"]
            kind = changes.get(box["key"], (None,))[0]
            detail = item.get("technology") or item.get("purpose") or ""
            lines = shorten(item.get("name") or name, 26, 2) + (shorten(detail, 26, 1) if detail else [])
            if kind:
                lines.append(f"({WORDS[kind]})")
            fill, line = COLOURS[kind or ("external" if item["type"] == "service" else None)]
            store = STORES & set(re.findall(r"[a-z0-9]+", norm(f"{item.get('name', '')} {item.get('technology', '')}")))
            style = (STORE if store else BOX) + f"fillColor={fill};strokeColor={line};fontColor=#1F2933;"
            style += "strokeWidth=2;" if kind else ""
            style += "dashed=1;" if kind == "missing" else ""
            vertex(box["key"], lines, style, box["x"] - zone_x, box["y"] - top, BOX_W, box["h"], f"zone-{c}")

    for flow in flows:
        a, b = boxes[flow["from"]], boxes[flow["to"]]
        kind, details = changes.get(flow["key"], (None, []))
        points = []
        if flow["route"] == "straight":
            down = a["y"] < b["y"]
            start, end = (a["x"] + BOX_W / 2, a["y"] + (a["h"] if down else 0)), (b["x"] + BOX_W / 2, b["y"] + (0 if down else b["h"]))
            ports = f"exitX=0.5;exitY={int(down)};entryX=0.5;entryY={int(not down)};"
            at = 0
        else:
            out_right, in_right = flow["route"] != "back", flow["route"] != "forward"
            start = (a["x"] + (BOX_W if out_right else 0), flow["y_out"])
            end = (b["x"] + (BOX_W if in_right else 0), flow["y_in"])
            ports = (f"exitX={int(out_right)};exitY={flow['share_out']:.4f};entryX={int(in_right)};"
                     f"entryY={flow['share_in']:.4f};")
            track = lambda side: gap_x[flow["gap_" + side]] + LABEL_W + TRACK * flow["track_" + side]  # noqa: E731
            points = [(track("out"), start[1])]
            if "lane" in flow:
                lane = TOP - 10 + TRACK * flow["lane"]
                points += [(track("out"), lane), (track("in"), lane), (track("in"), end[1])]
            else:
                points.append((track("out"), end[1]))
            path = [start, *points, end]
            lengths = [abs(p[0] - q[0]) + abs(p[1] - q[1]) for p, q in zip(path, path[1:])]
            # Centre of the label area beside the right edge of the box, as a share of the arrow from -1 to 1.
            near = PAD + LABEL_W / 2 - 6
            at = 2 * ((sum(lengths) - near if flow["route"] == "back" else near) / sum(lengths)) - 1
        text = ", ".join(filter(None, [flow.get("protocol"), flow.get("data")])) or flow.get("name", "")
        was = next((d.split(": ", 1)[1].split(" -> ")[0] for d in details if d.startswith("protocol: ")), "")
        if was:
            text = f"{flow.get('protocol', 'not stated')} (was {was})" + (f", {flow['data']}" if flow.get("data") else "")
        rows = shorten(text, 28, 2)
        if kind and not was:
            rows.append(f"({WORDS[kind]})")
        line = COLOURS[kind][1] if kind else "#44546A"
        style = ARROW + ports + f"strokeColor={line};fontColor={line};" + ("strokeWidth=2;" if kind else "")
        style += "dashed=1;" if kind == "missing" else ""
        cell = ET.SubElement(root, "mxCell", id=flow["key"], value=lines_to_html(rows), style=style, edge="1", parent="1",
                             source=a["key"], target=b["key"])
        geometry = ET.SubElement(cell, "mxGeometry", x=f"{at:.4f}", y="0", relative="1", **{"as": "geometry"})
        if points:
            array = ET.SubElement(geometry, "Array", **{"as": "points"})
            for px, py in points:
                ET.SubElement(array, "mxPoint", x=f"{px:g}", y=f"{py:g}")

    y = bottom + 30
    if changes:
        vertex("legend", ["Compared with the baseline:"], TEXT + "fontStyle=1;", 40, y, 200, 24)
        for n, kind in enumerate(WORDS):
            fill, line = COLOURS[kind]
            vertex(f"legend-{kind}", [WORDS[kind].capitalize()], BOX + f"fillColor={fill};strokeColor={line};strokeWidth=2;"
                   + ("dashed=1;" if kind == "missing" else ""), 240 + 180 * n, y - 4, 165, 28)
        y += 44
    notes = []
    for key, item in items.items():
        if item["type"] == "boundary":
            facts = [item.get("name") or item["id"], item.get("separates"), item.get("enforced-by")]
            kind = changes.get(key, (None,))[0]
            notes.append(": ".join(filter(None, facts)) + (f" ({WORDS[kind]})" if kind else ""))
    if notes:
        rows = ["Trust boundaries:"] + [line for note in notes for line in textwrap.wrap("- " + note, 130)]
        vertex("boundaries", rows, TEXT, 40, y, 900, 18 * len(rows) + 10)
    ET.indent(file)
    return ET.tostring(file, encoding="unicode") + "\n"
