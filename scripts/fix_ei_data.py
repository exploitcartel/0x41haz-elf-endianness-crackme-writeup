"""Turn an ELF file whose EI_DATA byte says big-endian back into a little-endian one, and write a copy.
usage: python fix_ei_data.py <input> <output>
This is the one-liner of step 2 with a few checks: it refuses a file that is not ELF, tells what the header says before and
after, and changes nothing but byte 5 (EI_DATA, 2 = big-endian, 1 = little-endian). The input file is never modified."""
import sys

EI_DATA = 5
CLASS = {1: '32-bit', 2: '64-bit'}
DATA = {1: 'little-endian (LSB)', 2: 'big-endian (MSB)'}


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    src, dst = argv[1], argv[2]
    with open(src, 'rb') as f:
        d = bytearray(f.read())
    if len(d) < 16 or d[:4] != b'\x7fELF':
        print('not an ELF file: the first four bytes are not 7f 45 4c 46')
        return 1
    print('EI_CLASS = %02x (%s), EI_DATA = %02x (%s)' % (d[4], CLASS.get(d[4], '?'), d[EI_DATA], DATA.get(d[EI_DATA], '?')))
    if d[EI_DATA] != 2:
        print('EI_DATA is not 02, nothing to change')
        return 1
    d[EI_DATA] = 1
    with open(dst, 'wb') as f:
        f.write(d)
    print('wrote %s: EI_DATA is now 01 (%s), %d bytes, all other bytes copied as they were' % (dst, DATA[1], len(d)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
