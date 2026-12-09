"""Generate the Ciberespai .ico used by the Windows launcher."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 256
OUT = Path(__file__).parent / "ciberespai.ico"


def _gradient(size: int, a: tuple, b: tuple) -> Image.Image:
    img = Image.new("RGB", (size, size))
    px = img.load()
    for y in range(size):
        for x in range(size):
            t = (x + y) / (2 * (size - 1))
            px[x, y] = tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))
    return img


def main() -> None:
    base = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    d = ImageDraw.Draw(base)
    d.rounded_rectangle((6, 6, SIZE - 6, SIZE - 6), radius=56, fill=(10, 16, 28, 255))
    d.rounded_rectangle((6, 6, SIZE - 6, SIZE - 6), radius=56, outline=(56, 189, 248, 90), width=2)

    shield = [(128, 34), (210, 64), (210, 124), (196, 160), (128, 224), (60, 160), (46, 124), (46, 64)]
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).polygon(shield, fill=255)
    grad = _gradient(SIZE, (56, 189, 248), (139, 92, 246)).convert("RGBA")
    base.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(base)
    d.ellipse((104, 96, 152, 144), fill=(9, 14, 24, 255))
    d.ellipse((118, 110, 138, 130), fill=(56, 189, 248, 255))
    d.rounded_rectangle((122, 150, 134, 184), radius=6, fill=(9, 14, 24, 255))

    base.save(OUT, sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
