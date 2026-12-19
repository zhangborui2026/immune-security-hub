"""一次性脚本：生成窗口 / 托盘 / 安装包图标（运行产物不入库，只用于生成资源）。

v2 图标重制（2026-11-28），修掉桌面快捷方式「糊 + 白底」的两个根因：

  1. **白底**：旧 `favicon.ico` 的 256 帧把整块画布填成纯白 (`255,255,255`)，
     盾牌压在白板上面。Windows 快捷方式直接显示这块白板，所以在深色桌面上很突兀。
     → 新图标**背景全透明**，只保留盾牌本体。

  2. **糊**：旧 ICO 只有 16/32/256 三档，缺 24/48/64/128。Windows 在 150% DPI 下要 48px、
     200% 下要 64px，拿不到就用 256px 硬缩放 → 边缘发虚。
     → 新 ICO 覆盖 **16/24/32/48/64/128/256 七档**（Pillow 会静默丢档，所以带回读校验）。

另外用 **4 倍超采样 + LANCZOS 降采样** 替代原来的直接 `ImageDraw`（后者完全没有抗锯齿，
小尺寸边缘是硬阶梯）。

保留原设计：**盾牌左右对半分色**（左 INK 深灰蓝 / 右 COPPER 铜色）。轮廓点从旧 256 帧实测得到，
不是重新想象出来的形状。

2026-12-19 图标微调：顶部中央的「免疫节点」圆点加大并上移到盾牌上方（与品牌 SVG 一致：
240 坐标系 cy=52 / r=10）。左右盾牌的内缝宽度与品牌 SVG 一致（240 坐标系 32，换算到
256 坐标系约 34），圆点居中于缝内，两侧各留约 6 单位透明间隔。

用法：
    python desktop/tools/make-icons.py

产物（写入 desktop/renderer/assets/）：
    icon.png    1024x1024  RGBA  窗口图标 / 关于页
    tray.png      64x64    RGBA  托盘（系统会自行缩到 16/20/24）
    favicon.ico   7 档           安装包 / NSIS / 桌面快捷方式 / 任务栏
"""
from __future__ import annotations

import os

from PIL import Image, ImageDraw

#: 与旧图标一致的两种主色。
INK = (31, 41, 51, 255)
COPPER = (193, 122, 69, 255)
#: 顶部「免疫节点」圆点（暖白）。
DOT = (243, 237, 228, 255)
#: 圆点几何（256 坐标系，对应品牌 SVG 240 坐标系的 cy=52 / r=10，按 256/240 等比换算）。
DOT_CX = 127.5
DOT_CY = 55.2
DOT_R = 10.7

#: 超采样倍数。4 倍足以让 16px 档也平滑，再高收益递减、内存翻倍。
SUPERSAMPLE = 4

#: 分色位置（256 坐标系）。旧图标实测：左边界最右 230、右边界最左 25，中线 127.5。
SPLIT_X = 127.5

#: 盾牌轮廓（256 坐标系，左半自上而下）。
#: 这些点是**从旧 ICO 的 256px 帧逐行实测**边界得到的，用于复现原本的形状。
_SHIELD_LEFT: list[tuple[float, float]] = [
    (110, 17), (94, 25), (72, 33), (51, 41), (30, 49), (25, 57), (25, 65), (25, 73),
    (25, 81), (25, 89), (25, 97), (25, 105), (25, 113), (25, 121), (25, 129),
    (26, 137), (27, 145), (29, 153), (31, 161), (34, 169), (38, 177), (42, 185),
    (48, 193), (55, 201), (63, 209), (73, 217), (86, 225), (102, 233), (110, 238),
]

#: 盾牌轮廓（右半自下而上）。
_SHIELD_RIGHT: list[tuple[float, float]] = [
    (145, 233), (169, 225), (182, 217), (192, 209), (200, 201), (207, 193),
    (213, 185), (217, 177), (221, 169), (224, 161), (226, 153), (228, 145),
    (229, 137), (229, 129), (230, 121), (230, 57), (225, 49), (204, 41),
    (182, 33), (161, 25), (145, 17),
]

#: 闭合多边形 = 左半 + 右半（右半已自下而上，首尾相接即闭合）。
SHIELD = _SHIELD_LEFT + _SHIELD_RIGHT

#: ICO 必须包含的尺寸。Windows 在 100/125/150/200% DPI 下分别取 16/24/32/48/64 等。
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)


def shield(size: int) -> Image.Image:
    """渲染盾牌图标（透明背景、左右分色、抗锯齿）。

    :param size: 输出边长（像素）。
    :returns: ``size x size`` 的 RGBA 图像；盾牌外为全透明。
    :raises ValueError: ``size`` 非正整数。
    """
    if size <= 0:
        raise ValueError('size 必须为正整数')

    # 在放大画布上作画，最后整体降采样 —— 这是抗锯齿的关键。
    big = size * SUPERSAMPLE
    scale = big / 256.0

    # 1) 用左右两半各自的轮廓多边形生成 alpha 蒙版。
    #    注意：不能把 SHIELD（左半+右半首尾相接）当成一个闭合多边形填充，
    #    那样会把中间的缝隙也填满（2026-12-19 曾因此把缝合并）。两半分开画，
    #    中间保留原始 25 宽的透明缝隙。
    mask = Image.new('L', (big, big), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.polygon([(x * scale, y * scale) for x, y in _SHIELD_LEFT], fill=255)
    mask_draw.polygon([(x * scale, y * scale) for x, y in _SHIELD_RIGHT], fill=255)

    # 2) 生成左右分色的纯色层
    color = Image.new('RGBA', (big, big), INK)
    split = round(SPLIT_X * scale)
    ImageDraw.Draw(color).rectangle([split, 0, big, big], fill=COPPER)

    # 3) 把蒙版当 alpha 贴上去
    color.putalpha(mask)

    # 4) 顶部中央的免疫节点圆点（画在分色层之上，不参与左右分色）
    draw = ImageDraw.Draw(color)
    cx, cy, radius = DOT_CX * scale, DOT_CY * scale, DOT_R * scale
    draw.ellipse([cx - radius, cy - radius, cx + radius, cy + radius], fill=DOT)

    return color.resize((size, size), Image.LANCZOS)


def build(out_dir: str) -> dict[str, str]:
    """生成全部图标资源，返回 ``{文件名: 绝对路径}``。"""
    os.makedirs(out_dir, exist_ok=True)

    icon_path = os.path.join(out_dir, 'icon.png')
    shield(1024).save(icon_path, optimize=True)

    tray_path = os.path.join(out_dir, 'tray.png')
    shield(64).save(tray_path, optimize=True)

    ico_path = os.path.join(out_dir, 'favicon.ico')
    frames = [shield(s) for s in ICO_SIZES]
    # 以最大档为主图，其余通过 append_images 逐档写入。
    frames[-1].save(ico_path, format='ICO', sizes=[(s, s) for s in ICO_SIZES],
                    append_images=frames[:-1])

    return {'icon.png': icon_path, 'tray.png': tray_path, 'favicon.ico': ico_path}


def verify(ico_path: str) -> list[int]:
    """回读 ICO 校验档位齐全，并确认背景确为透明。

    Pillow 写 ICO 时会静默丢弃「与主图尺寸冲突」的档位，不校验就等于没做。

    :returns: 实际写入的尺寸列表（升序）。
    :raises RuntimeError: 缺档位，或最大档存在非透明背景。
    """
    with Image.open(ico_path) as im:
        sizes = sorted({int(w) for w, _h in im.info.get('sizes', set())})
        missing = [s for s in ICO_SIZES if s not in sizes]
        if missing:
            raise RuntimeError('ICO 缺少尺寸档位: %s（实际=%s）' % (missing, sizes))

        im.size = (ICO_SIZES[-1], ICO_SIZES[-1])
        im.load()
        corner_alpha = im.convert('RGBA').getpixel((0, 0))[3]
        if corner_alpha != 0:
            raise RuntimeError('ICO 背景不是透明：左上角 alpha=%d' % corner_alpha)

    return sizes


if __name__ == '__main__':
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target = os.path.join(here, 'renderer', 'assets')
    written = build(target)
    for name, path in written.items():
        print('written: %-12s %s (%d bytes)' % (name, path, os.path.getsize(path)))
    print('ICO 校验通过（档位 + 透明背景）:', verify(written['favicon.ico']))
