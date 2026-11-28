"""一次性脚本：生成桌壳托盘/窗口图标（不入库运行产物，只用于生成 PNG 资源）。"""
from PIL import Image, ImageDraw

COPPER = (193, 122, 69, 255)
BONE = (255, 253, 249, 255)
INK = (31, 41, 51, 255)


def shield(size: int) -> Image.Image:
    scale = size / 256.0
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def pts(coords):
        return [(x * scale, y * scale) for x, y in coords]

    outer = [(128, 14), (232, 54), (232, 132), (128, 244), (24, 132), (24, 54)]
    inner = [(128, 40), (208, 71), (208, 126), (128, 214), (48, 126), (48, 71)]
    d.polygon(pts(outer), fill=COPPER)
    d.polygon(pts(inner), fill=BONE)
    # 铜色 "A"
    aw = max(2, int(16 * scale))
    d.line(pts([(86, 190), (128, 92), (170, 190)]), fill=COPPER, width=aw, joint="curve")
    d.line(pts([(106, 154), (150, 154)]), fill=COPPER, width=aw)
    return img


if __name__ == "__main__":
    import os

    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "renderer", "assets")
    shield(256).save(os.path.join(out, "icon.png"))
    shield(32).save(os.path.join(out, "tray.png"))
    print("written:", out)
