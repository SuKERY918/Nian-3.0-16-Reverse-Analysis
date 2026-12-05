import io, json, os, shutil, struct

from PIL import Image

ROOT = r"D:\workspace\Nian"
BIN = os.path.join(ROOT, "payload.bin")
OUT = os.path.join(ROOT, "report_assets")
os.makedirs(OUT, exist_ok=True)

data = open(BIN, "rb").read()
pngs = [p for p in json.load(open(os.path.join(ROOT, "extract", "pngs.json"))) if p.get("valid")]

def sheet(items, path, cols=8, cell=96):
    rows = (len(items) + cols - 1) // cols
    canvas = Image.new("RGB", (cols * cell, rows * cell), (18, 18, 22))
    for idx, p in enumerate(items):
        try:
            im = Image.open(io.BytesIO(data[p["off"]:p["end"]])).convert("RGBA")
        except Exception:
            continue
        im.thumbnail((cell - 6, cell - 6), Image.LANCZOS)
        bg = Image.new("RGBA", (cell - 6, cell - 6), (30, 30, 36, 255))
        bg.alpha_composite(im, ((cell - 6 - im.width) // 2, (cell - 6 - im.height) // 2))
        canvas.paste(bg.convert("RGB"), ((idx % cols) * cell + 3, (idx // cols) * cell + 3))
    canvas.save(path)
    print(path, canvas.size)

sheet([p for p in pngs if (p["w"], p["h"]) == (108, 108)], os.path.join(OUT, "avatars_108.png"))
sheet([p for p in pngs if (p["w"], p["h"]) == (128, 128)], os.path.join(OUT, "icons_128.png"), cols=12, cell=72)
sheet([p for p in pngs if (p["w"], p["h"]) == (93, 93)], os.path.join(OUT, "icons_93.png"), cols=12, cell=72)

# 单张原始头像样本
for p, name in ((pngs[0], "sample_hero_avatar.png"), (pngs[120], "sample_icon.png")):
    open(os.path.join(OUT, name), "wb").write(data[p["off"]:p["end"]])

# GIF
g0 = data.find(b"GIF89a")
g1 = data.find(b";", g0 + 1000)
open(os.path.join(OUT, "loading_anim.gif"), "wb").write(data[g0:g0 + 260000])
print("gif", hex(g0))

# 字体
f0, f1 = 0x1360A68, 0x1E178FA
open(os.path.join(OUT, "AaMINIXKA_subset.ttf"), "wb").write(data[f0:f1])
print("font bytes", f1 - f0)

# APK
shutil.copy(os.path.join(ROOT, "extract", "embedded.apk"), os.path.join(OUT, "skui.android.imehelper.apk"))
print("done")
