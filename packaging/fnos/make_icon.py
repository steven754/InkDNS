#!/usr/bin/env python3
"""Generate the InkDNS （墨析） fnOS icon.
Design: deep-ink rounded square, cream DNS node graph (hub + spokes with
gold nodes), vermilion seal with 析. Drawn at 1024, downscaled."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import math
S = 1024
INK = (30, 38, 44, 255)
PAPER = (246, 240, 226, 255)
SEAL = (196, 52, 40, 255)
CREAM = (240, 226, 196, 255)
GOLD = (201, 162, 75, 255)
TEAL = (64, 150, 140, 255)
FONT = "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"

def draw():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, S, S], radius=200, fill=INK)
    cx, cy = 430, 440
    # orbit ring
    d.ellipse([cx - 290, cy - 290, cx + 290, cy + 290], outline=TEAL, width=26)
    # spokes to satellite nodes
    nodes = []
    for ang_deg in (-90, -18, 54, 126, 198):
        ang = math.radians(ang_deg)
        x, y = cx + math.cos(ang) * 290, cy + math.sin(ang) * 290
        nodes.append((x, y))
        d.line([cx, cy, x, y], fill=CREAM, width=34)
    for x, y in nodes:
        d.ellipse([x - 58, y - 58, x + 58, y + 58], fill=GOLD)
        d.ellipse([x - 24, y - 24, x + 24, y + 24], fill=INK)
    # hub
    d.ellipse([cx - 105, cy - 105, cx + 105, cy + 105], fill=CREAM)
    d.ellipse([cx - 46, cy - 46, cx + 46, cy + 46], fill=TEAL)
    # seal with 析
    seal = [668, 700, 856, 888]
    d.rounded_rectangle(seal, radius=36, fill=SEAL)
    try:
        font = ImageFont.truetype(FONT, 132, index=2)
        d.text(((seal[0] + seal[2]) / 2, (seal[1] + seal[3]) / 2), "析",
               font=font, fill=PAPER, anchor="mm")
    except OSError:
        pass
    return img

def main():
    here = Path(__file__).resolve().parent
    img = draw()
    img.resize((256, 256), Image.LANCZOS).save(here / "ICON_256.PNG")
    img.resize((64, 64), Image.LANCZOS).save(here / "ICON.PNG")
    ui = here / "app" / "ui" / "images"
    ui.mkdir(parents=True, exist_ok=True)
    img.resize((256, 256), Image.LANCZOS).save(ui / "icon_256.png")
    img.resize((64, 64), Image.LANCZOS).save(ui / "icon_64.png")
    root = here.parent.parent
    web = root / "internal" / "web"
    web.mkdir(parents=True, exist_ok=True)
    img.resize((256, 256), Image.LANCZOS).save(web / "icon.png")
    print("icons done")

if __name__ == "__main__":
    main()
