"""Map the exe_strings.tsv addresses of the Steam build to another build (GOG).

usage:
    python -I a2_map_build.py STEAM_EXE OTHER_EXE EXE_STRINGS_TSV OUT_MAP [EXTRA_TSV]

The other build has the same code, but its strings are laid out differently (some are
missing, some moved), so neither a fixed offset nor the string order works, and texts
such as "." occur many times. Each tsv string is therefore mapped through the code that
uses it: for every relocated reference to the string in the Steam .text, the bytes
around the instruction (with every relocated dword masked) are searched in the other
build's .text near the same place, and the dword at the same offset there is the
other build's address. The text must be equal at both addresses.

Strings without code references (pointer tables, in-place arrays) are mapped by
looking for the same text in the same section when it is unique there, or by the order
of equal texts.

OUT_MAP lines: "<steam va>\t<other va>" (hex). Rows that could not be mapped are
reported and left out (the DLL then searches by text, as before).
"""
import bisect
import collections
import re
import sys

import pefile

WIN = 14  # bytes of code before and after the reference


def load(path):
    pe = pefile.PE(path)
    img = pe.get_memory_mapped_image()
    base = pe.OPTIONAL_HEADER.ImageBase
    text = pe.sections[0]
    t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    relocs = []
    for blk in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in blk.entries:
            if e.type == 3:
                relocs.append(e.rva)
    relocs.sort()
    return pe, img, base, t0, t1, relocs


def cstr(img, rva):
    e = img.find(b'\0', rva, rva + 4000)
    return img[rva:e]


def main(argv):
    steam, other, tsv, out = argv[:4]
    extra = argv[4] if len(argv) > 4 else None
    _, simg, sbase, st0, st1, srel = load(steam)
    ope, oimg, obase, ot0, ot1, orel = load(other)
    orel_set = set(orel)
    # Steam code references: string rva -> [reloc rva in .text]
    refs = collections.defaultdict(list)
    for r in srel:
        if st0 <= r < st1:
            v = int.from_bytes(simg[r:r + 4], 'little') - sbase
            refs[v].append(r)
    srel_set = set(srel)
    otext = bytes(oimg[ot0:ot1])

    def pattern(r):
        # mask relocated dwords and the rel32 of call / jmp / jcc (they differ between builds)
        lo, hi = r - WIN, r + 4 + WIN
        mask = [False] * (hi - lo)
        for k in range(lo - 6, hi):
            if k in srel_set:
                for q in range(4):
                    if lo <= k + q < hi:
                        mask[k + q - lo] = True
            b = simg[k]
            if b in (0xE8, 0xE9) or (b == 0x0F and 0x80 <= simg[k + 1] <= 0x8F):
                start = k + (2 if b == 0x0F else 1)
                for q in range(4):
                    if lo <= start + q < hi and not (r <= start + q < r + 4):
                        mask[start + q - lo] = True
        for q in range(4):
            mask[WIN + q] = True
        parts = [b'.' if mask[k - lo] else re.escape(simg[k:k + 1]) for k in range(lo, hi)]
        return re.compile(b''.join(parts), re.S)

    rows = [l.split('\t') for l in open(tsv, encoding='utf-8').read().split('\n')[1:] if l.strip()]
    mapping, how = {}, collections.Counter()
    shift_samples = []
    for row in rows:
        va = int(row[0], 16)
        rva = va - sbase
        text = cstr(simg, rva)
        votes = collections.Counter()
        for r in refs.get(rva, []):
            rx = pattern(r)
            # search near the expected place first, then the whole .text
            exp = r - st0
            for lo, hi in ((max(0, exp - 0x6000), min(len(otext), exp + 0x2000)), (0, len(otext))):
                hits = [m.start() for m in rx.finditer(otext, lo, hi)]
                if hits:
                    break
            good = []
            for h in hits:
                orr = ot0 + h + WIN
                if orr not in orel_set:
                    continue
                ov = int.from_bytes(oimg[orr:orr + 4], 'little') - obase
                if cstr(oimg, ov) == text:
                    good.append((abs(orr - r), orr, ov))
            if good:
                _, orr, ov = min(good)
                votes[ov] += 1
                shift_samples.append(orr - r)
        if votes:
            best, n = votes.most_common(1)[0]
            mapping[va] = best + obase
            how['code'] += 1
    # Repeated code (e.g. one damage message per damage type) can send two rows to the same
    # string. For such texts, pair every occurrence in the two exes by address order when
    # both have the same number of them.
    def occurrences(img, base, sections, text):
        out = []
        for a, e in sections:
            for m in re.finditer(re.escape(text) + b'\0', img[a:e]):
                o = a + m.start()
                if o == a or img[o - 1] == 0:
                    out.append(o + base)
        return out

    def data_sections(pe):
        return [(s.VirtualAddress, s.VirtualAddress + min(s.Misc_VirtualSize, s.SizeOfRawData))
                for s in pe.sections if s.Name.rstrip(b'\0') in (b'.rdata', b'.data')]

    spe = pefile.PE(steam)
    by_target = collections.defaultdict(list)
    for va, to in mapping.items():
        by_target[to].append(va)
    fixed_texts = set()
    for to, vas in by_target.items():
        if len(vas) < 2:
            continue
        text = cstr(simg, vas[0] - sbase)
        if text in fixed_texts:
            continue
        fixed_texts.add(text)
        so = occurrences(simg, sbase, data_sections(spe), text)
        oo = occurrences(oimg, obase, data_sections(ope), text)
        if len(so) == len(oo):
            for a, b in zip(so, oo):
                if a in mapping:
                    mapping[a] = b
            how['repeated text by order'] += 1
        else:
            print('  WARNING: %r occurs %d times in Steam, %d in the other build' % (text, len(so), len(oo)))
    # rows without a code match: unique text in the other build's data sections
    data = [(s.VirtualAddress, s.VirtualAddress + min(s.Misc_VirtualSize, s.SizeOfRawData))
            for s in ope.sections if s.Name.rstrip(b'\0') in (b'.rdata', b'.data')]
    taken = set(mapping.values())
    for row in rows:
        va = int(row[0], 16)
        if va in mapping:
            continue
        text = cstr(simg, va - sbase)
        if not text:
            continue
        cands = []
        for a, e in data:
            for m in re.finditer(re.escape(text) + b'\0', oimg[a:e]):
                o = a + m.start()
                if o == a or oimg[o - 1] == 0:
                    cands.append(o + obase)
        cands = [c for c in cands if c not in taken]
        # same text in the same section kind as in Steam: pick by order among equals
        sec = '.data' if va - sbase >= 0x1d6000 else '.rdata'
        cands = [c for c in cands if (c - obase >= 0x1d5000) == (sec == '.data')]
        if len(cands) == 1:
            mapping[va] = cands[0]
            taken.add(cands[0])
            how['unique text'] += 1
    lines, missing = [], []
    for row in rows:
        va = int(row[0], 16)
        if va in mapping:
            lines.append('0x%06x\t0x%06x' % (va, mapping[va]))
        else:
            missing.append((row[0], row[1], row[3][:50], bool(row[4] if len(row) > 4 else '')))
    if extra:
        for l in open(extra, encoding='utf-8').read().split('\n')[1:]:
            c = l.split('\t')
            if len(c) == 4:
                lines = [x for x in lines if not x.startswith(c[0] + '\t')]
                lines.append(l)
                missing = [m for m in missing if m[0] != c[0]]
    with open(out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('steam_va\tother_va\n' + '\n'.join(lines) + '\n')
    print(f'{len(lines)} of {len(rows)} rows mapped ({dict(how)})')
    print('code shift samples:', collections.Counter(shift_samples).most_common(5))
    for m in missing:
        print('  not mapped:', m)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
