# modules/metadata.py — file/document/image intelligence (geoint included)
#   EXIF extraction (JPEG/TIFF) incl. GPS → maps link · PDF author/producer ·
#   DOCX/XLSX/PPTX core properties · PNG text chunks. Pure stdlib.

import os
import re
import struct
import sys
import zipfile

sys.path.insert(0, ".")
from core.util import bullet, head, kv, save_json


def _exif_gps(gps):
    try:
        def dms(vals, ref):
            v = [c if isinstance(c, (int, float)) else c[0] / c[1] if isinstance(c, tuple) and c[1] else 0 for c in vals[:3]]
            dec = v[0] + v[1] / 60 + v[2] / 3600 if len(v) == 3 else v[0]
            return -dec if ref in ("S", "W") else dec
        lat = dms(gps.get(2, []), gps.get(1, "N"))
        lon = dms(gps.get(4, []), gps.get(3, "E"))
        return lat, lon
    except Exception:
        return None, None


def jpeg_exif(path):
    """Minimal EXIF IFD walker: camera, dates, GPS (pure Python)."""
    with open(path, "rb") as fp:
        data = fp.read(400000) if os.path.getsize(path) < 400000 else open(path, "rb").read(400000)
    if data[:2] != b"\xff\xd8":
        return None
    i = 2
    exif = None
    while i < min(len(data), 200000):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
        if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
            exif = data[i + 10:i + 2 + seg_len]
            break
        if marker == 0xDA:
            break
        i += 2 + seg_len
    if not exif or exif[:2] not in (b"MM", b"II"):
        return None
    big = exif[:2] == b"MM"
    fmt = ">" if big else "<"

    def u16(o):
        return struct.unpack(fmt + "H", exif[o:o + 2])[0]

    def u32(o):
        return struct.unpack(fmt + "I", exif[o:o + 4])[0]

    ifd0 = u32(4)
    gps_ifd_off = maker = model = datetime = software = None
    for _ in range(40):
        tag = u16(ifd0)
        if tag == 0:
            break
        typ, cnt = u16(ifd0 + 2), u32(ifd0 + 4)
        valoff = ifd0 + 8
        if typ == 2 and cnt > 4:  # ASCII, value at offset
            s = exif[u32(valoff):u32(valoff) + cnt - 1].decode("ascii", "replace")
            if tag == 0x010F:
                maker = s
            elif tag == 0x0110:
                model = s
            elif tag == 0x0131:
                software = s
            elif tag == 0x0132:
                datetime = s
        if tag == 0x8825:
            gps_ifd_off = u32(valoff)
        ifd0 += 12
    out = {"exif_maker": maker, "exif_model": model,
           "exif_software": software, "exif_datetime": datetime}
    if gps_ifd_off:
        gps = {}
        for _ in range(30):
            tag = u16(gps_ifd_off)
            if tag == 0:
                break
            typ, cnt = u16(gps_ifd_off + 2), u32(gps_ifd_off + 4)
            if typ in (5, 10):  # RATIONAL / SRATIONAL
                vals = []
                for k in range(cnt):
                    off = u32(gps_ifd_off + 8) if cnt > 4 else gps_ifd_off + 8
                    base = off + k * 8 if cnt > 4 else off + k * 8
                    n, d = struct.unpack(fmt + ("II" if typ == 5 else "ii"),
                                         exif[base:base + 8])
                    vals.append((n, d))
                gps[tag] = vals
            gps_ifd_off += 12
        lat, lon = _exif_gps(gps)
        if lat and lon:
            out["gps_lat"] = round(lat, 6)
            out["gps_lon"] = round(lon, 6)
            out["gps_maps"] = f"https://maps.google.com/?q={lat:.6f},{lon:.6f}"
            out["gps_note"] = "REAL geotag found — verify on the map"
    return {k: v for k, v in out.items() if v is not None}


def office_props(path):
    try:
        with zipfile.ZipFile(path) as z:
            with z.open("docProps/core.xml") as c:
                xml = c.read().decode("utf-8", "replace")
        props = {}
        for tag in ("dc:creator", "cp:lastModifiedBy", "dc:title", "dc:subject",
                    "dc:description", "cp:keywords", "cp:revision",
                    "dcterms:created", "dcterms:modified"):
            m = re.search(f"<{tag}[^>]*>(.*?)</{tag}>", xml, re.S)
            if m and m.group(1).strip():
                props[tag.split(":")[-1]] = m.group(1).strip()[:120]
        return props or None
    except (OSError, zipfile.BadZipFile, KeyError):
        return None


def pdf_props(path):
    try:
        with open(path, "rb") as fp:
            head_bytes = fp.read(200000)
        props = {}
        for key in ("Author", "Producer", "Creator", "Title", "CreationDate",
                    "ModDate"):
            m = re.search(rb"/" + key.encode() + rb"\s*\(([^)]{0,120})\)",
                          head_bytes)
            if m:
                props["pdf_" + key.lower()] = m.group(1).decode("latin-1", "replace")
        return props or None
    except OSError:
        return None


def png_props(path):
    try:
        with open(path, "rb") as fp:
            data = fp.read(60000)
        props = {}
        for m in re.finditer(rb"tEXt(.{1,120}?)" + b"\x00", data):
            chunk = m.group(1)
            if b"\x00" in chunk:
                k, _, v = chunk.partition(b"\x00")
                props["png_" + k.decode("latin-1", "replace")] = \
                    v.decode("latin-1", "replace")[:100]
        return props or None
    except OSError:
        return None


def run(path):
    f = [{"file": path, "size": os.path.getsize(path),
          "type_hint": path.rsplit(".", 1)[-1].lower()}]
    r = path.lower().rsplit(".", 1)[-1]
    if r in ("jpg", "jpeg"):
        ex = jpeg_exif(path)
        if ex:
            f.append(ex)
        else:
            f.append({"exif": "none found (probably scrubbed)"})
    elif r == "pdf":
        p = pdf_props(path)
        if p:
            f.append(p)
    elif r in ("docx", "xlsx", "pptx", "odt", "ods"):
        p = office_props(path)
        if p:
            f.append(p)
    elif r == "png":
        p = png_props(path)
        if p:
            f.append(p)
    else:
        f.append({"note": "unsupported type — try jpg/jpeg/pdf/docx/png"})
    return f


def main():
    import argparse
    p = argparse.ArgumentParser(description="file metadata intelligence")
    p.add_argument("file")
    p.add_argument("--json", metavar="FILE")
    a = p.parse_args()
    head(f"Metadata — {a.file}")
    res = run(a.file)
    for r in res:
        kv(" | ".join(r)[:40], " ".join(f"{k}={str(v)[:80]}" for k, v in r.items())[:170])
    if a.json:
        save_json(a.json, res)


if __name__ == "__main__":
    main()
