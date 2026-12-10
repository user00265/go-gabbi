# Regenerates the FuzzParseConfig seeds real-{base,zonemap,enums,depth}-cut.
#
# Reads testdata/config-11.34.tq6 (gzip around a <tqsldata> wrapper), cuts it
# down to a complete configuration of about 13 KB, and writes four files into
# testdata/fuzz/FuzzParseConfig in Go's fuzz corpus format: the cut file, and
# three copies with one mutation each (zonemaps, <enums> blocks, nesting depth).
#
# Run from the repository root:
#   python3 testdata/fuzz/mkseeds.py
import copy
import gzip
import xml.etree.ElementTree as ET

SRC = "testdata/config-11.34.tq6"
OUT = "testdata/fuzz/FuzzParseConfig"

root = ET.fromstring(gzip.open(SRC).read())          # <tqsldata>
cfg = root.find("tqslconfig")

KEEP_DEP = {"291", "TX", "CT", "110", "1"}
KEEP_VAL = {"TX", "CT", "Travis", "HI", "ON"}

def head(sec, n, pred=None):
    kids = list(sec)
    keep = [k for k in kids if pred and pred(k)]
    for k in kids[:n]:
        if k not in keep:
            keep.append(k)
    for k in kids:
        if k not in keep:
            sec.remove(k)

def cut(name, n, pred=None):
    head(cfg.find(name), n, pred)

cut("bands", 3, lambda e: (e.text or "") in {"20M", "2M", "70CM", "6M"})
cut("modes", 4, lambda e: (e.text or "") in {"CW", "SSB", "FT8"})
cut("adifmap", 5, lambda e: e.get("adif-mode") == "MFSK" and e.get("adif-submode") == "FT4")
cut("propmodes", 4)
cut("satellites", 3)
cut("dxcc", 2, lambda e: e.get("arrlId") in {"0", "1", "2", "110", "291"})
if cfg.find("cabrillomap") is not None:
    cut("cabrillomap", 3)
for f in cfg.find("locfields"):
    groups = f.findall("enums")
    dep = f.get("dependsOn")
    for g in groups:
        if dep and g.get("dependency") not in KEEP_DEP:
            f.remove(g)
            continue
        items = g.findall("enum")
        keep = [e for e in items if e.get("value") in KEEP_VAL]
        for e in items[:3]:
            if e not in keep:
                keep.append(e)
        for e in items:
            if e not in keep:
                g.remove(e)

def go_quote(b):
    esc = {0x22: '\\"', 0x5C: "\\\\", 0x0A: "\\n", 0x09: "\\t", 0x0D: "\\r"}
    return '"' + "".join(esc.get(c, chr(c) if 0x20 <= c < 0x7F else "\\x%02x" % c) for c in b) + '"'


def write(name, el):
    data = b'<?xml version="1.0" encoding="UTF-8" ?>\n' + ET.tostring(el) + b"\n"
    with open(f"{OUT}/real-{name}-cut", "w") as f:
        f.write("go test fuzz v1\n[]byte(" + go_quote(data) + ")\n")


write("base", root)

# Mutation 1: zonemaps TrustedQSL's inMap reads leniently (empty parts, a
# space, a part sscanf reads only partly, junk), on a used and an unused one.
r = copy.deepcopy(root)
c = r.find("tqslconfig")
for e in c.find("dxcc"):
    if e.get("arrlId") == "291":
        e.set("zonemap", "08:05, 07:04,,x,9:,6:04abc")
    if e.get("arrlId") == "2":
        e.set("zonemap", "x")
for f in c.find("locfields"):
    if f.get("Id") == "US_STATE":
        for en in f.iter("enum"):
            if en.get("value") == "HI":
                en.set("zonemap", ",")
write("zonemap", r)

# Mutation 2: <enums> blocks the selection rules treat differently: one
# without a dependency attribute in a dependsOn field, one with dependency=""
# and a duplicate dependency, and a second block in a field without dependsOn.
r = copy.deepcopy(root)
c = r.find("tqslconfig")
for f in c.find("locfields"):
    if f.get("Id") == "US_COUNTY":
        a = ET.SubElement(f, "enums"); ET.SubElement(a, "enum", value="NOATTR").text = "no attribute"
        b = ET.SubElement(f, "enums", dependency=""); ET.SubElement(b, "enum", value="EMPTY").text = "empty"
        d = ET.SubElement(f, "enums", dependency="TX"); ET.SubElement(d, "enum", value="Dup").text = "again"
    if f.get("Id") == "AU_STATE":
        g = ET.SubElement(f, "enums", dependency="9"); ET.SubElement(g, "enum", value="Second", zonemap="1:2").text = "second"
write("enums", r)

# Mutation 3: an unknown section nested so the document is 32 elements deep,
# the deepest the parser accepts (tqsldata is 1, tqslconfig 2).
r = copy.deepcopy(root)
c = r.find("tqslconfig")
el = ET.SubElement(c, "zzz")
for _ in range(29):
    el = ET.SubElement(el, "a")
write("depth", r)
