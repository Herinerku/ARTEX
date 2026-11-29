import math, sys
from PIL import Image, ImageDraw, ImageFilter

S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))

# --- rounded-rect background with a vertical gradient (near-black onyx) ---
grad = Image.new("RGB", (1, S))
top, bot = (16, 22, 30), (4, 6, 9)
for y in range(S):
    t = y / (S - 1)
    grad.putpixel((0, y), tuple(int(top[i] + (bot[i]-top[i])*t) for i in range(3)))
grad = grad.resize((S, S))

mask = Image.new("L", (S, S), 0)
md = ImageDraw.Draw(mask)
r = 230
md.rounded_rectangle([0, 0, S-1, S-1], radius=r, fill=255)
bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
bg.paste(grad, (0, 0), mask)

# soft teal glow behind the gem
glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
gd = ImageDraw.Draw(glow)
gd.ellipse([S*0.18, S*0.16, S*0.82, S*0.80], fill=(40, 150, 165, 120))
glow = glow.filter(ImageFilter.GaussianBlur(90))
bg = Image.alpha_composite(bg, Image.composite(glow, Image.new("RGBA",(S,S),(0,0,0,0)), mask))
img = Image.alpha_composite(img, bg)

draw = ImageDraw.Draw(img)

# --- faceted round-brilliant gem (top view) ---
cx, cy = S/2, S/2 + 10
R_out, R_tab = 300, 150
N = 8
off = math.radians(22.5)
light = math.radians(125)  # light from top-left

def ring(radius):
    return [(cx + radius*math.cos(off + 2*math.pi*k/N),
             cy + radius*math.sin(off + 2*math.pi*k/N)) for k in range(N)]

outer = ring(R_out)
table = ring(R_tab)

def shade(center_angle, base, amp, ramp):
    b = max(0.0, min(1.0, 0.5 + 0.5*math.cos(center_angle - light)))
    lo, hi = ramp
    mix = base + amp*b
    mix = max(0.0, min(1.0, mix))
    return tuple(int(lo[i] + (hi[i]-lo[i])*mix) for i in range(3))

ramp = ((20, 58, 66), (150, 226, 236))  # deep teal -> bright aqua
for k in range(N):
    a = off + 2*math.pi*(k+0.5)/N
    quad = [outer[k], outer[(k+1) % N], table[(k+1) % N], table[k]]
    draw.polygon(quad, fill=shade(a, 0.25, 0.75, ramp))

# table (top flat) — bright, with a highlight sweep
draw.polygon(table, fill=(176, 232, 240))
hi = [table[6], table[7], table[0], (cx, cy)]
draw.polygon(hi, fill=(214, 245, 249))

# girdle outline
draw.line(outer + [outer[0]], fill=(226, 248, 251, 220), width=6)
# star facets: table verts to outer verts (thin accent lines)
for k in range(N):
    draw.line([table[k], outer[k]], fill=(10, 24, 28, 180), width=3)

img.save(sys.argv[1])
print("wrote", sys.argv[1])
