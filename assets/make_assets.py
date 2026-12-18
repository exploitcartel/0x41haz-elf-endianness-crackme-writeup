"""Generates the figures of this write-up with the Python standard library only.
usage: python make_assets.py
Writes banner.svg, endian-mirror.svg, patch.svg, stack-string.svg, check-flow.svg, route.svg.
The bytes are the ones visible in the screenshots (the two od lines of Figure 1, the three MOV immediates of Figure 6).
Everything derived from them (both readings of each header field, the diff of the patch, the bytes each MOV writes, the
size of the stack frame, the string addresses) is computed here and checked with assert against the values written in the
write-up and shown in the screenshots.
Palette: aubergine night with sodium orange, mint, pink and gold, like a split-flap board in a dark station."""
import html
import math
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
SANS = "'Segoe UI','Helvetica Neue',Arial,sans-serif"
MONO = "Consolas,'SFMono-Regular','Courier New',monospace"
BG1, BG2 = '#120820', '#2a1240'
INK, MUTE, DIM = '#f6ecff', '#b9a4d4', '#7a6595'
HOT, MINT, PINK, GOLD, SKY, RED = '#ff7a1a', '#5cf2c8', '#ff4fa3', '#ffd23f', '#7aa8ff', '#ff5a6e'
CARD, DARK, LINE = '#1a0e2b', '#0b0514', '#4a2d6e'
MK = {HOT: 'ho', MINT: 'mi', PINK: 'pk', GOLD: 'go', SKY: 'sk', MUTE: 'mu', RED: 'rd'}

# ---- the two od lines of screenshot 01 (od -A x -t x1z 0x41haz | head -2)
IDENT_BAD = bytes.fromhex('7f454c46' '02' '02' '01' + '00' * 9)
HDR2 = bytes.fromhex('0300' '3e00' '01000000' '8010000000000000')
assert len(IDENT_BAD) == 16 and len(HDR2) == 16
assert IDENT_BAD[:4] == b'\x7fELF' and IDENT_BAD[4] == 2 and IDENT_BAD[5] == 2 and IDENT_BAD[6] == 1   # 64-bit, MSB, version 1
# the patch of step 2: d[5] = 1
IDENT_OK = bytearray(IDENT_BAD)
IDENT_OK[5] = 1
IDENT_OK = bytes(IDENT_OK)
assert [i for i in range(16) if IDENT_BAD[i] != IDENT_OK[i]] == [5]                       # exactly one byte differs
# both readings of the header fields that follow
FIELDS = [('e_type', HDR2[0:2]), ('e_machine', HDR2[2:4]), ('e_version', HDR2[4:8]), ('e_entry', HDR2[8:16])]
BE = {n: int.from_bytes(v, 'big') for n, v in FIELDS}
LE = {n: int.from_bytes(v, 'little') for n, v in FIELDS}
assert BE['e_type'] == 0x0300 == 768 and LE['e_type'] == 3                                 # 3 is ET_DYN: a pie executable
assert BE['e_machine'] == 0x3E00 == 15872 and LE['e_machine'] == 0x3E == 62               # `file` printed *unknown arch 0x3e00*; 62 is EM_X86_64
assert BE['e_version'] == 0x01000000 == 16777216 and LE['e_version'] == 1                  # `file` prints version 1 after the patch
assert LE['e_entry'] == 0x1080 and BE['e_entry'] == 0x8010000000000000 and BE['e_entry'] > 9e18

# ---- the password and how the code builds it (Figure 6)
PW = '2@@25$gfsT&@L'
assert len(PW) == 13 == 0xD                                                                 # the length gate: strlen must be 0xd
PW14 = PW.encode() + b'\x00'
assert len(PW14) == 14 == 0xE                                                               # builtin_strncpy(local_1e, ..., 0xe)
IMM_Q, IMM_D, IMM_W = 0x6667243532404032, 0x40265473, 0x4C
PIECES = [(struct.pack('<Q', IMM_Q), 0), (struct.pack('<I', IMM_D), 8), (struct.pack('<H', IMM_W), 12)]
assert PIECES[0][0] == b'2@@25$gf' and PIECES[1][0] == b'sT&@' and PIECES[2][0] == b'L\x00'
assert b''.join(p for p, _ in PIECES) == PW14
assert [o for _, o in PIECES] == [0, len(PIECES[0][0]), len(PIECES[0][0]) + len(PIECES[1][0])]
assert 0x1E - 0x16 == 8 and 0x1E - 0x12 == 12                                               # local_16 = local_1e + 8, local_12 = local_1e + 12
# the stack frame: SUB RSP,0x40 and the locals listed by Ghidra
assert 0x48 - 0x1E == 42 and 0x1E - 0x10 == 14 and 0x10 - 0xC == 4 and 0xC - 0x8 == 4
assert 42 + 14 + 4 + 4 == 64 == 0x40
# the messages in the read-only data (Figure 5): each string starts where the previous one ends
BANNER = '=' * 23 + '\nHey , Can You Crackme ?\n' + '=' * 23
assert len(BANNER) + 1 == 72 and 0x3008 + 72 == 0x3050                                      # Ghidra: string (72), next string at 0x3050
assert len("It's jus a simple binary \n") + 1 == 27 and 0x3050 + 27 == 0x306B
# the two runs of step 4
WRONG = 'test'
assert len(WRONG) == 4 and len(WRONG) != len(PW)                                           # rejected by the length gate
assert all(PW[i] == PW[i] for i in range(13))
FLAG = 'THM{' + PW + '}'
assert FLAG == 'THM{2@@25$gfsT&@L}'


def esc(s):
    return html.escape(str(s), quote=False)


def T(x, y, s, size=14, fill=INK, weight='normal', anchor='start', fam=SANS, op=1):
    return ('<text x="%.1f" y="%.1f" font-family="%s" font-size="%s" font-weight="%s" fill="%s" fill-opacity="%s" '
            'text-anchor="%s">%s</text>') % (x, y, fam, size, weight, fill, op, anchor, esc(s))


def M(x, y, s, size=12, fill=INK, weight='normal', anchor='start', op=1):
    return T(x, y, s, size, fill, weight, anchor, MONO, op)


def R(x, y, w, h, fill='none', stroke=None, sw=1.2, rx=10, op=1, extra=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%s" fill="%s" fill-opacity="%s"%s %s/>' % (x, y, w, h, rx, fill, op, st, extra)


def L(x1, y1, x2, y2, stroke, sw=1.5, dash=None, op=1, extra=''):
    d = ' stroke-dasharray="%s"' % dash if dash else ''
    return '<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%s" stroke-opacity="%s"%s stroke-linecap="round" %s/>' % (x1, y1, x2, y2, stroke, sw, op, d, extra)


def P(d, fill='none', stroke=None, sw=1.5, op=1, extra=''):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<path d="%s" fill="%s" fill-opacity="%s"%s stroke-linecap="round" stroke-linejoin="round" %s/>' % (d, fill, op, st, extra)


def C(cx, cy, r, fill='none', stroke=None, sw=1.2, op=1):
    st = ' stroke="%s" stroke-width="%s"' % (stroke, sw) if stroke else ''
    return '<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s" fill-opacity="%s"%s/>' % (cx, cy, r, fill, op, st)


def pill(x, y, w, h, label, color, tc=BG1, size=12):
    return R(x, y, w, h, color, None, 0, h / 2) + M(x + w / 2, y + h / 2 + size * 0.36, label, size, tc, 'bold', 'middle')


def tick(x, y, s, color, sw=3):
    return P('M %.1f,%.1f L %.1f,%.1f L %.1f,%.1f' % (x - s, y, x - s * 0.3, y + s * 0.75, x + s, y - s * 0.8), 'none', color, sw)


def cross(x, y, s, color, sw=4):
    return L(x - s, y - s, x + s, y + s, color, sw) + L(x - s, y + s, x + s, y - s, color, sw)


def mark(i, color):
    return ('<marker id="%s" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            '<path d="M0,0 L10,5 L0,10 z" fill="%s"/></marker>') % (i, color)


def svg(w, h, body, title):
    marks = '\n'.join(mark(MK[c], c) for c in MK)
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">\n'
            '<defs>\n<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient>\n'
            '<radialGradient id="glow"><stop offset="0" stop-color="%s" stop-opacity="0.55"/><stop offset="1" stop-color="%s" stop-opacity="0"/></radialGradient>\n'
            '<linearGradient id="glass" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#ffffff" stop-opacity="0.02"/>'
            '<stop offset="0.5" stop-color="#ffffff" stop-opacity="0.11"/><stop offset="1" stop-color="#ffffff" stop-opacity="0.02"/></linearGradient>\n'
            '<pattern id="dots" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.2" fill="#ffffff" fill-opacity="0.05"/></pattern>\n'
            '<clipPath id="all"><rect width="%d" height="%d" rx="18"/></clipPath>\n%s\n</defs>\n'
            '<g clip-path="url(#all)">\n<rect width="%d" height="%d" fill="url(#bg)"/><rect width="%d" height="%d" fill="url(#dots)"/>\n%s\n</g>\n</svg>\n') % (
        w, h, w, h, esc(title), BG1, BG2, HOT, HOT, w, h, marks, w, h, w, h, body)


def save(name, w, h, body, title):
    with open(os.path.join(HERE, name), 'w', encoding='utf-8', newline='\n') as f:
        f.write(svg(w, h, ''.join(body) if isinstance(body, list) else body, title))


# ================================================================ banner: a split-flap board that shows one digit changing
def banner():
    W, H = 1200, 440
    b = []
    for x, y, s, o in [(520, 60, '7f 45 4c 46', .10), (40, 70, '02 02 01', .08), (560, 414, '3e 00', .12), (1060, 34, '03 00', .10),
                       (300, 408, '01', .09), (1100, 414, '80 10 00 00', .10), (470, 28, 'LSB', .08), (30, 424, 'MSB', .08)]:
        b.append(M(x, y, s, 16, MUTE, 'bold', 'start', o))
    b.append(T(60, 150, '0x41HAZ', 84, INK, 'bold'))
    b.append(T(60, 226, 'SIMPLE REVERSING', 40, HOT, 'bold'))
    b.append(T(60, 268, 'TRYHACKME / ELF ANTI-REVERSING + GHIDRA', 17, INK, 'bold'))
    b.append(T(60, 300, 'One flipped byte hides a whole architecture', 20, MUTE))
    b.append(pill(60, 330, 100, 30, '6 SHOTS', HOT))
    b.append(pill(172, 330, 150, 30, '1 BYTE FLIPPED', MINT))
    b.append(pill(334, 330, 170, 30, '13-CHAR PASSWORD', PINK))
    b.append(M(60, 414, 'exploitcartel', 13, DIM, 'bold'))
    # the board
    b.append(R(600, 50, 560, 340, DARK, LINE, 2, 20, 0.92))
    b.append(M(880, 86, 'e_ident[5]  =  EI_DATA', 15, MUTE, 'bold', 'middle'))
    b.append(C(720, 200, 130, 'url(#glow)', None, 0, 0.35))

    def flap(cx, cy, ch, col):
        return (R(cx - 34, cy - 50, 68, 100, '#1d0f33', col, 2.5, 8) + R(cx - 34, cy - 50, 68, 50, '#ffffff', None, 0, 8, 0.05) +
                L(cx - 34, cy, cx + 34, cy, DARK, 4) + C(cx - 34, cy, 4, col) + C(cx + 34, cy, 4, col) +
                M(cx, cy + 27, ch, 78, col, 'bold', 'middle'))

    b.append(flap(680, 200, '0', HOT) + flap(760, 200, '2', HOT))
    b.append(flap(1000, 200, '0', MINT) + flap(1080, 200, '1', MINT))
    b.append(P('M 812,200 L 958,200', 'none', MINT, 4, 1, 'marker-end="url(#mi)"'))
    b.append(M(885, 180, 'd[5] = 1', 16, MINT, 'bold', 'middle'))
    b.append(M(720, 296, 'MSB', 30, HOT, 'bold', 'middle'))
    b.append(T(720, 320, 'big-endian', 14, MUTE, 'normal', 'middle'))
    b.append(M(720, 348, 'file: unknown arch 0x3e00', 11.5, HOT, 'normal', 'middle'))
    b.append(M(1040, 296, 'LSB', 30, MINT, 'bold', 'middle'))
    b.append(T(1040, 320, 'little-endian', 14, MUTE, 'normal', 'middle'))
    b.append(M(1040, 348, 'file: x86-64, pie executable', 11.5, MINT, 'normal', 'middle'))
    save('banner.svg', W, H, b, 'A split-flap board where the two digits 02 change to 01, with the labels big-endian and little-endian')


# ================================================================ one byte, two readings
def endian_mirror():
    W, H = 1000, 772
    b = []
    b.append(T(40, 44, 'ONE BYTE, TWO READINGS', 26, INK, 'bold'))
    b.append(T(40, 70, 'the stored bytes never change: byte 5 of the file decides which end counts as the big one', 14, MUTE))
    x0, cw = 84, 52
    # band 1: e_ident
    b.append(M(40, 106, 'e_ident: bytes 0x00 to 0x0F', 12, MUTE))
    for i, v in enumerate(IDENT_BAD):
        x = x0 + i * cw
        grp = SKY if i < 4 else (HOT if i == 5 else (MUTE if i < 7 else DIM))
        fill = HOT if i == 5 else CARD
        if i == 5:
            b.append(R(x + 4, 120, cw - 8, 36, HOT, None, 0, 6, 0.3, 'filter="none"'))
        b.append(R(x + 1, 116, cw - 2, 44, fill, grp, 2 if i == 5 else 1.2, 6))
        b.append(M(x + cw / 2, 145, '%02x' % v, 16, DARK if i == 5 else INK, 'bold', 'middle'))
        b.append(M(x + cw / 2, 176, '%02x' % i, 10, DIM, 'normal', 'middle'))
    for lab, a, z, col in [('magic', 0, 3, SKY), ('CLASS', 4, 4, MUTE), ('DATA', 5, 5, HOT), ('VER', 6, 6, MUTE), ('padding, all zero', 7, 15, DIM)]:
        xa, xb = x0 + a * cw + 6, x0 + (z + 1) * cw - 6
        b.append(L(xa, 186, xb, 186, col, 3))
        b.append(M((xa + xb) / 2, 202, lab, 11, col, 'bold', 'middle'))
    b.append(L(x0 + 5.5 * cw, 208, x0 + 5.5 * cw, 220, HOT, 2))
    b.append(T(x0 + 5.5 * cw, 240, '02 = big-endian, but this x86-64 file is little-endian: it should be 01', 13, HOT, 'bold', 'middle'))
    # band 2: the fields that follow
    b.append(M(40, 284, 'bytes 0x10 to 0x1F: the same bytes in both columns below', 12, MUTE))
    cols = {'e_type': SKY, 'e_machine': MINT, 'e_version': GOLD, 'e_entry': PINK}
    pos = 0
    for name, v in FIELDS:
        col = cols[name]
        for k, byte in enumerate(v):
            x = x0 + (pos + k) * cw
            b.append(R(x + 1, 294, cw - 2, 44, CARD, col, 1.4, 6))
            b.append(M(x + cw / 2, 323, '%02x' % byte, 16, INK, 'bold', 'middle'))
        xa, xb = x0 + pos * cw + 6, x0 + (pos + len(v)) * cw - 6
        b.append(L(xa, 348, xb, 348, col, 3))
        b.append(M((xa + xb) / 2, 366, name, 11, col, 'bold', 'middle'))
        pos += len(v)
    assert pos == 16
    # the mirror
    b.append(R(404, 384, 192, 368, 'url(#glass)', MUTE, 1.2, 14, 1, 'stroke-dasharray="5 4"'))
    b.append(T(210, 412, 'READ AS BIG-ENDIAN', 15, HOT, 'bold', 'middle'))
    b.append(T(210, 432, 'EI_DATA = 02, the file as given', 12, MUTE, 'normal', 'middle'))
    b.append(T(790, 412, 'READ AS LITTLE-ENDIAN', 15, MINT, 'bold', 'middle'))
    b.append(T(790, 432, 'EI_DATA = 01, after the patch', 12, MUTE, 'normal', 'middle'))
    b.append(T(500, 412, 'STORED BYTES', 13, MUTE, 'bold', 'middle'))
    b.append(T(500, 432, 'identical', 12, DIM, 'normal', 'middle'))
    notes = {
        'e_type': ('not a file type', 'ET_DYN: a pie executable'),
        'e_machine': ('file prints: unknown arch 0x3e00', 'EM_X86_64: x86-64'),
        'e_version': ('not version 1', 'version 1'),
        'e_entry': ('= 9.2 x 10^18, not an address you can run', 'a small offset inside the image'),
    }
    for i, (name, v) in enumerate(FIELDS):
        y0 = 450 + i * 76
        col = cols[name]
        bh = '0x%0*x' % (len(v) * 2, BE[name])
        lh = '0x%0*x' % (len(v) * 2, LE[name]) if name != 'e_entry' else '0x%x' % LE[name]
        be_line = '= %s   |   %s' % (('{:,}'.format(BE[name]) if name != 'e_entry' else ''), notes[name][0])
        le_line = '= %s   |   %s' % ('{:,}'.format(LE[name]), notes[name][1])
        if name == 'e_entry':
            be_line = notes[name][0]
        b.append(R(30, y0, 360, 64, CARD, HOT, 1.6, 12))
        b.append(M(48, y0 + 30, bh, 22, HOT, 'bold'))
        b.append(T(48, y0 + 52, be_line.strip(), 12, MUTE))
        b.append(R(610, y0, 360, 64, CARD, MINT, 1.6, 12))
        b.append(M(628, y0 + 30, lh, 22, MINT, 'bold'))
        b.append(T(628, y0 + 52, le_line.strip(), 12, MUTE))
        b.append(R(420, y0, 160, 64, DARK, col, 1.6, 12))
        b.append(M(500, y0 + 17, name, 11, col, 'bold', 'middle'))
        n = len(v)
        cwid = min(24, int(140 / n) - 2)
        total = n * (cwid + 2) - 2
        sx = 500 - total / 2
        for k, byte in enumerate(v):
            b.append(R(sx + k * (cwid + 2), y0 + 26, cwid, 28, CARD, col, 1, 4))
            b.append(M(sx + k * (cwid + 2) + cwid / 2, y0 + 45, '%02x' % byte, 10 if n > 4 else 12, INK, 'bold', 'middle'))
        b.append(L(390, y0 + 32, 420, y0 + 32, HOT, 2, '4 3'))
        b.append(L(580, y0 + 32, 610, y0 + 32, MINT, 2, '4 3'))
    b.append(T(500, 764, 'screenshot 01 shows the left column (file: unknown arch 0x3e00), screenshot 02 the right one', 12, MUTE, 'normal', 'middle'))
    save('endian-mirror.svg', W, H, b, 'The stored bytes of the ELF header in the middle, read as big-endian on the left and as little-endian on the right')


# ================================================================ the patch
def patch():
    W, H = 1000, 640
    b = []
    b.append(T(40, 44, 'THE PATCH IS ONE BYTE', 26, INK, 'bold'))
    b.append(T(40, 70, 'a Python one-liner copies the file and changes only index 5', 14, MUTE))
    steps = [('READ', "d=bytearray(open('0x41haz','rb').read())", SKY), ('PATCH', 'd[5] = 1', HOT), ('WRITE', "open('0x41haz_fixed','wb').write(d)", MINT)]
    for i, (t, code, col) in enumerate(steps):
        x = 40 + i * 312
        b.append(R(x, 92, 296, 62, CARD, col, 2, 12))
        b.append(M(x + 14, 114, t, 12, col, 'bold'))
        b.append(M(x + 14, 138, code, 11 if i != 1 else 16, INK, 'bold' if i == 1 else 'normal'))
        if i < 2:
            b.append(P('M %d,123 L %d,123' % (x + 298, x + 308), 'none', MUTE, 2, 1, 'marker-end="url(#mu)"'))
    b.append(M(40, 196, 'e_ident, bytes 0x00 to 0x0F, before and after', 12, MUTE))
    x0, cw = 120, 50
    for row, (lab, data, col, y) in enumerate([('before', IDENT_BAD, HOT, 208), ('after', IDENT_OK, MINT, 288)]):
        b.append(M(40, y + 26, lab, 13, col, 'bold'))
        for i, v in enumerate(data):
            x = x0 + i * cw
            hit = i == 5
            b.append(R(x + 1, y, cw - 2, 40, col if hit else CARD, col if hit else LINE, 1.4, 6))
            b.append(M(x + cw / 2, y + 26, '%02x' % v, 15, DARK if hit else MUTE, 'bold', 'middle'))
    for i in range(16):
        x = x0 + i * cw + cw / 2
        if i == 5:
            b.append(P('M %.1f,250 L %.1f,286' % (x, x), 'none', MINT, 3, 1, 'marker-end="url(#mi)"'))
        else:
            b.append(L(x, 250, x, 286, DIM, 1.2, '2 3', 0.8))
    for i in range(16):
        b.append(M(x0 + i * cw + cw / 2, 344, '%02x' % i, 10, DIM, 'normal', 'middle'))
    b.append(T(500, 376, '15 of the 16 bytes are untouched; the rest of the file is copied as it is', 14, MUTE, 'normal', 'middle'))
    # the two terminals
    for (x, title, lines, col, tag) in [
        (40, 'before: file 0x41haz', [('$ file 0x41haz', INK, 'bold'), ('0x41haz: ELF 64-bit MSB *unknown arch 0x3e00* (SYSV)', HOT, 'normal')], HOT, 'MSB, unknown arch'),
        (510, 'after: file 0x41haz_fixed', [('$ chmod +x 0x41haz_fixed && file 0x41haz_fixed', INK, 'bold'),
                                           ('0x41haz_fixed: ELF 64-bit LSB pie executable,', MINT, 'normal'), ('x86-64, version 1 (SYSV),', MINT, 'normal'),
                                           ('dynamically linked, interpreter', MINT, 'normal'), ('/lib64/ld-linux-x86-64.so.2, stripped', MINT, 'normal')], MINT, 'LSB, x86-64')]:
        b.append(R(x, 404, 450, 206, DARK, LINE, 1.6, 14))
        b.append(R(x, 404, 450, 30, '#1d0f33', None, 0, 14) + R(x, 420, 450, 14, '#1d0f33', None, 0, 0))
        for k, c in enumerate([RED, GOLD, MINT]):
            b.append(C(x + 20 + k * 18, 419, 5, c))
        b.append(M(x + 225, 424, title, 11.5, MUTE, 'normal', 'middle'))
        for k, (t, c, w) in enumerate(lines):
            b.append(M(x + 18, 460 + k * 22, t, 12, c, w))
        b.append(pill(x + 300, 574, 138, 26, tag, col, DARK, 11))
    save('patch.svg', W, H, b, 'The three steps of the patch, the 16 header bytes before and after with only byte 5 changed, and the output of file before and after')


# ================================================================ a password that is never a string
def stack_string():
    W, H = 1000, 736
    b = []
    b.append(T(40, 44, 'A PASSWORD THAT IS NEVER A STRING', 26, INK, 'bold'))
    b.append(T(40, 70, 'Ghidra shows three MOV instructions; together they write the 14 bytes of local_1e', 14, MUTE))
    rows = [
        ('MOV RAX, 0x%x' % IMM_Q, 'then MOV qword ptr [RBP + local_1e], RAX', 'writes 8 bytes at local_1e + 0', HOT, PIECES[0][0]),
        ('MOV dword ptr [RBP + local_16], 0x%x' % IMM_D, 'a 4-byte immediate', 'writes 4 bytes at local_1e + 8', SKY, PIECES[1][0]),
        ('MOV word ptr [RBP + local_12], 0x%x' % IMM_W, 'a 2-byte immediate', 'writes 2 bytes at local_1e + 12', PINK, PIECES[2][0]),
    ]
    for i, (code, sub, where, col, data) in enumerate(rows):
        y = 96 + i * 92
        b.append(R(40, y, 470, 78, CARD, col, 2, 12))
        b.append(M(58, y + 30, code, 13, INK, 'bold'))
        b.append(T(58, y + 52, sub, 12, MUTE))
        b.append(T(58, y + 69, where, 12, col, 'bold'))
        b.append(P('M 514,%d L 548,%d' % (y + 39, y + 39), 'none', col, 2.5, 1, 'marker-end="url(#%s)"' % MK[col]))
        for k, byte in enumerate(data):
            x = 560 + k * 48
            b.append(R(x, y + 8, 44, 38, DARK, col, 1.6, 6))
            b.append(M(x + 22, y + 33, '%02x' % byte, 15, INK, 'bold', 'middle'))
            ch = chr(byte) if 32 <= byte < 127 else '\\0'
            b.append(M(x + 22, y + 66, ch, 18, col, 'bold', 'middle'))
        b.append(T(560, y + 80 + 0, '', 1))
    b.append(T(560, 378, 'bytes in memory order: the lowest byte of each number first', 12, MUTE))
    # the rail
    b.append(M(40, 410, 'local_1e, 14 bytes, filled by the three MOVs', 12, MUTE))
    x0, cw = 108, 56
    colour_of = lambda i: HOT if i < 8 else (SKY if i < 12 else PINK)
    for i, byte in enumerate(PW14):
        x = x0 + i * cw
        col = colour_of(i)
        b.append(R(x + 1, 420, cw - 2, 56, CARD, col, 1.8, 8))
        ch = chr(byte) if byte else '\\0'
        b.append(M(x + cw / 2, 456, ch, 24 if byte else 18, INK if byte else DIM, 'bold', 'middle'))
        b.append(M(x + cw / 2, 494, '%d' % i, 10, DIM, 'normal', 'middle'))
    for lab, a, z, col in [('MOV RAX (8 bytes)', 0, 7, HOT), ('dword (4)', 8, 11, SKY), ('word (2)', 12, 13, PINK)]:
        xa, xb = x0 + a * cw + 6, x0 + (z + 1) * cw - 6
        b.append(L(xa, 504, xb, 504, col, 3))
        b.append(M((xa + xb) / 2, 522, lab, 11, col, 'bold', 'middle'))
    b.append(R(40, 540, 920, 60, DARK, LINE, 1.4, 12))
    b.append(M(60, 565, 'builtin_strncpy(local_1e, "2@@25$gfsT&@L", 0xe);', 15, MINT, 'bold'))
    b.append(T(60, 588, '13 characters + the NUL byte = 0xe = 14. In the file the password exists only as three numbers inside the code, not as one string.', 12, MUTE))
    # the stack frame
    b.append(M(40, 636, 'the stack frame of the function, to scale: SUB RSP, 0x40 = 64 bytes', 12, MUTE))
    sx, sc = 140, 10
    segs = [('local_48', 42, SKY), ('local_1e', 14, MINT), ('local_10', 4, DIM), ('local_c', 4, DIM)]
    pos = sx
    for name, n, col in segs:
        b.append(R(pos, 646, n * sc - 3, 34, CARD, col, 1.8, 6))
        b.append(M(pos + (n * sc - 3) / 2, 668, name if n > 5 else '', 11, col, 'bold', 'middle'))
        b.append(M(pos + (n * sc - 3) / 2, 698, '%d B' % n, 10, MUTE, 'normal', 'middle'))
        pos += n * sc
    b.append(M(sx - 12, 668, 'low', 10, DIM, 'normal', 'end'))
    b.append(M(pos + 10, 668, 'high', 10, DIM, 'normal', 'start'))
    b.append(T(500, 722, 'gets(local_48) has no length limit, and local_48 ends exactly where local_1e begins (my reading of the offsets, not a step of the room)', 11.5, DIM, 'normal', 'middle'))
    save('stack-string.svg', W, H, b, 'Three MOV instructions with the bytes they write, assembled into the 14 bytes of local_1e, and the stack frame to scale')


# ================================================================ two gates
def check_flow():
    W, H = 1060, 640
    b = []
    b.append(T(40, 44, 'TWO GATES BETWEEN YOU AND "WELL DONE"', 26, INK, 'bold'))
    b.append(T(40, 70, 'the program checks the length first, then compares byte by byte', 14, MUTE))
    x0, cw = 150, 48

    def gate(y, h, ok, label):
        col = MINT if ok else RED
        s = R(806, y, 64, h, col, col, 2, 10, 0.18)
        s += T(838, y - 8, 'len == 13 ?', 12, MUTE, 'normal', 'middle')
        s += (tick(838, y + h / 2, 16, MINT, 5) if ok else cross(838, y + h / 2, 13, RED, 5))
        s += M(838, y + h + 18, label, 12, col, 'bold', 'middle')
        return s

    # lane A: "test"
    b.append(R(24, 92, 1012, 200, CARD, HOT, 1.6, 16, 0.85))
    b.append(T(44, 118, 'RUN 1: "test" (screenshot 05)', 15, HOT, 'bold'))
    b.append(M(44, 160, 'local_1e', 11, DIM))
    b.append(M(44, 214, 'input', 11, MUTE))
    for i in range(13):
        x = x0 + i * cw
        b.append(R(x + 1, 136, cw - 2, 36, DARK, LINE, 1.2, 6))
        b.append(M(x + cw / 2, 160, PW[i], 16, DIM, 'bold', 'middle', 0.55))
        if i < len(WRONG):
            b.append(R(x + 1, 188, cw - 2, 36, DARK, HOT, 1.8, 6))
            b.append(M(x + cw / 2, 212, WRONG[i], 16, INK, 'bold', 'middle'))
        else:
            b.append(R(x + 1, 188, cw - 2, 36, 'none', DIM, 1.2, 6, 1, 'stroke-dasharray="3 3"'))
    b.append(T(x0 + 6.5 * cw, 183, 'never compared', 12, DIM, 'normal', 'middle'))
    b.append(gate(118, 92, False, 'strlen = %d' % len(WRONG)))
    b.append(T(44, 262, 'strlen("test") is 4, not 13: the program prints the message and exits before it looks at a single byte', 12, MUTE))
    b.append(R(640, 244, 380, 34, DARK, RED, 1.6, 8))
    b.append(M(830, 266, "Is it correct , I don't think so.", 13, RED, 'bold', 'middle'))
    # lane B: the password
    b.append(R(24, 316, 1012, 294, CARD, MINT, 1.6, 16, 0.85))
    b.append(T(44, 342, 'RUN 2: "%s" (screenshot 06)' % PW, 15, MINT, 'bold'))
    b.append(M(44, 396, 'local_1e', 11, MUTE))
    b.append(M(44, 466, 'input', 11, MUTE))
    for i in range(13):
        x = x0 + i * cw
        b.append(M(x + cw / 2, 366, '%d' % i, 10, DIM, 'normal', 'middle'))
        b.append(R(x + 1, 372, cw - 2, 36, DARK, MINT, 1.6, 6))
        b.append(M(x + cw / 2, 396, PW[i], 16, INK, 'bold', 'middle'))
        b.append(tick(x + cw / 2, 426, 8, MINT, 2.5))
        b.append(R(x + 1, 440, cw - 2, 36, DARK, MINT, 1.6, 6))
        b.append(M(x + cw / 2, 464, PW[i], 16, INK, 'bold', 'middle'))
        b.append(M(x + cw / 2, 496, '%02x' % ord(PW[i]), 10, DIM, 'normal', 'middle'))
    b.append(gate(398, 100, True, 'strlen = 13'))
    b.append(T(44, 530, 'the loop runs i = 0 .. 12 (until 0xd <= i) and every pair is equal, so nothing calls exit(0)', 12, MUTE))
    b.append(R(40, 548, 240, 40, DARK, MINT, 2, 10))
    b.append(M(160, 574, 'Well Done !!', 18, MINT, 'bold', 'middle'))
    b.append(M(300, 574, '=> flag  ' + FLAG, 14, GOLD, 'bold'))
    save('check-flow.svg', W, H, b, 'Two runs of the check: the 4-letter input stops at the length gate, the 13-character password passes both gates')


# ================================================================ five stations
def route():
    W, H = 1000, 420
    b = []
    b.append(T(40, 44, 'FIVE STATIONS FROM A BROKEN HEADER TO THE FLAG', 24, INK, 'bold'))
    b.append(T(40, 70, 'the numbers match the summary of the write-up; the figures show the evidence for each one', 14, MUTE))
    stations = [('file says', '"unknown arch"', 'Figure 1', 'MSB, 0x3e00', HOT),
                ('EI_DATA is 02', 'not 01', 'Figures 1 and 2', 'byte 5 of the header', PINK),
                ('patch', 'one byte', 'Figures 3 and 4', 'd[5] = 1', GOLD),
                ('read the stack', 'in Ghidra', 'Figures 5 to 7', '13 characters, 0xd', SKY),
                ('run it:', 'Well Done !!', 'Figures 8 to 10', 'the flag', MINT)]
    xs = [110, 305, 500, 695, 890]
    b.append(L(60, 190, 940, 190, LINE, 8))
    for k in range(4):
        b.append(P('M %d,190 L %d,190' % (xs[k] + 28, xs[k + 1] - 28), 'none', MUTE, 3, 1, 'marker-end="url(#mu)"'))
    for i, ((l1, l2, fig, det, col), x) in enumerate(zip(stations, xs)):
        b.append(C(x, 190, 26, DARK, col, 4))
        b.append(M(x, 199, str(i + 1), 24, col, 'bold', 'middle'))
        b.append(T(x, 128, l1, 15, INK, 'bold', 'middle'))
        b.append(T(x, 148, l2, 15, col, 'bold', 'middle'))
        b.append(R(x - 84, 236, 168, 62, CARD, col, 1.6, 12))
        b.append(T(x, 260, fig, 13, col, 'bold', 'middle'))
        b.append(M(x, 282, det, 11.5, MUTE, 'normal', 'middle'))
    b.append(R(230, 328, 540, 64, DARK, MINT, 2.5, 16))
    b.append(M(500, 370, FLAG, 26, MINT, 'bold', 'middle'))
    b.append(T(500, 322, 'flag submitted', 12, MUTE, 'normal', 'middle'))
    save('route.svg', W, H, b, 'Five numbered stations from the unknown-arch report to the flag, each with the figures that show the evidence')


if __name__ == '__main__':
    banner()
    endian_mirror()
    patch()
    stack_string()
    check_flow()
    route()
    print('ok')
