<div align="center">

<img src="assets/banner.svg" alt="A split-flap board where the two digits 02 change to 01, with the labels big-endian and little-endian" width="100%"/>

# TryHackMe: 0x41haz (Simple Reversing Challenge): Write-up

**An ELF whose endianness byte was flipped, the one-byte patch that fixes it, and a 13-character password that Ghidra reads off the stack**

![room](https://img.shields.io/badge/room-0x41haz-ff7a1a?style=for-the-badge&labelColor=120820)
![category](https://img.shields.io/badge/category-Reverse%20Engineering-5cf2c8?style=for-the-badge&labelColor=120820)
![trick](https://img.shields.io/badge/trick-ELF%20EI__DATA%20flipped-ff4fa3?style=flat-square&labelColor=120820)
![tools](https://img.shields.io/badge/tools-file%20%7C%20od%20%7C%20Python%20%7C%20Ghidra-7aa8ff?style=flat-square&labelColor=120820)

</div>

**Duration:** 60 min
**Objective:** Analyze a provided binary and recover the hardcoded password, bypassing a basic anti-reversing trick embedded in the ELF header.

> [!IMPORTANT]
> **The whole challenge in one line:** the binary is a normal x86-64 ELF whose header byte 5 (`EI_DATA`) was changed from `01` to `02`, so `file` and every analysis tool read it as big-endian and found "unknown arch 0x3e00"; setting that single byte back to `01` makes it load, and Ghidra then shows that the password `2@@25$gfsT&@L` (13 characters) is built on the stack by three `MOV` instructions and compared byte by byte.

> [!NOTE]
> **About the images.** The 6 screenshots in `images/` are included as provided, in the order of the write-up, and each has a short "Figure N" note below it. The banner and Figures 2, 4, 7, 10 and 11 are drawings made by `assets/make_assets.py`: the header bytes in them are the ones of the `od` output in Figure 1, the `MOV` immediates are the ones read in Figure 6, and everything derived from them (both readings of each header field, the byte that differs after the patch, the bytes each `MOV` writes, the size of the stack frame) is computed by the script and checked with `assert`. The challenge binary itself is not part of this repository.

## Challenge

The room provides a single downloadable binary (`0x41haz`) with no further hints beyond "There may be anti-reversing measures in place!". The goal is to find the password the binary expects.

---

## Step 1: Initial Triage

Running `file` on the binary immediately shows something is wrong:

```bash
file 0x41haz
```

![file reports an unknown architecture](images/01_file_unknown_arch.png)

> **Figure 1.** A Kali terminal (`root@kali`). `file 0x41haz` answers `ELF 64-bit MSB *unknown arch 0x3e00* (SYSV)`, and `od -A x -t x1z 0x41haz | head -2` prints the first 32 bytes: the line at offset `000000` reads `7f 45 4c 46 02 02 01 00 ...` and its text column shows `.ELF`. The sixth byte, the one at offset 5, is the second `02`.

```
0x41haz: ELF 64-bit MSB *unknown arch 0x3e00* (SYSV)
```

A normal x86-64 Linux binary should report as **LSB** (little-endian) with machine type `x86-64`, not **MSB** (big-endian) with an unrecognized architecture code. This is the anti-reversing measure the room warned about.

Inspecting the raw ELF header bytes confirms it:

```bash
od -A x -t x1z 0x41haz | head -2
```

```
000000 7f 45 4c 46 02 02 01 00 00 00 00 00 00 00 00 00  >.ELF............<
000010 03 00 3e 00 01 00 00 00 80 10 00 00 00 00 00 00  >..>.............<
```

The ELF identification bytes (`e_ident`) are laid out as:

| Offset | Field | Value | Should be |
|---|---|---|---|
| 0x00–0x03 | Magic | `7f 45 4c 46` | `7f 45 4c 46` (correct) |
| 0x04 | EI_CLASS | `02` (ELFCLASS64) | correct |
| 0x05 | **EI_DATA** | `02` (ELFDATA2MSB) | **`01` (ELFDATA2LSB)** |
| 0x06 | EI_VERSION | `01` | correct |

Byte `0x05` (`EI_DATA`, the endianness flag) was flipped from `01` (little-endian) to `02` (big-endian). Every multi-byte field after the identification bytes — `e_type`, `e_machine`, offsets, sizes — is then misread as big-endian by any loader or analysis tool, which is exactly why `file` reported a nonsense architecture (`0x3e00` is simply `0x003e`, the real little-endian EM_X86_64 value, read backwards).

<div align="center">
<img src="assets/endian-mirror.svg" alt="The 16 bytes of e_ident with byte 5 highlighted, the next 16 header bytes coloured by field, and each field read as big-endian on the left and as little-endian on the right" width="100%"/>
</div>

> **Figure 2.** The same bytes read both ways, taken from the two `od` lines of Figure 1. Top: `e_ident`, with byte 5 (`02`) highlighted. Middle: the next 16 bytes, coloured by field. Bottom: each field as a big-endian reader sees it (left, `EI_DATA = 02`, the file as given) and as a little-endian reader sees it (right, `EI_DATA = 01`, after the patch), with the stored bytes in the mirror in the middle. `e_machine` is the row that matters for `file`: `3e 00` is `0x3e00` (15,872) read as big-endian, which is the `unknown arch 0x3e00` of Figure 1, and `0x003e` (62, `EM_X86_64`) read as little-endian. The other rows move with it: `e_type` `03 00` becomes `0x0003` (`ET_DYN`, a pie executable), `e_version` becomes 1, and `e_entry` becomes `0x1080`. The script computes every number in the figure.

## Step 2: Patching the Header

The fix is a single byte. The `EI_DATA` field was reset to `01`:

```bash
python3 -c "d=bytearray(open('0x41haz','rb').read()); d[5]=1; open('0x41haz_fixed','wb').write(d)"
chmod +x 0x41haz_fixed && file 0x41haz_fixed
```

![patching byte 5 and confirming the ELF is now recognized correctly](images/02_patch_and_confirm.png)

> **Figure 3.** The one-liner above, then `chmod +x 0x41haz_fixed && file 0x41haz_fixed`. The terminal wraps the answer on two lines: `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV),` and `dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped`. Compare the first words with Figure 1: `MSB` has become `LSB`, and `unknown arch 0x3e00` has become `x86-64`.

```
0x41haz_fixed: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped
```

The binary is now a properly recognized, loadable, analyzable x86-64 executable.

<div align="center">
<img src="assets/patch.svg" alt="The three steps of the patch (read, set index 5 to 1, write), the 16 header bytes before and after with only byte 5 changed, and the output of file before and after" width="100%"/>
</div>

> **Figure 4.** The three parts of the one-liner (read the file into a `bytearray`, set index 5 to 1, write the copy), the 16 `e_ident` bytes before and after, and the two `file` answers side by side. Only the cell at index 5 changes (`02` to `01`); the script confirms that exactly one of the 16 bytes differs. The rest of the file is copied as it is, because `d` holds the whole file and only `d[5]` is assigned. `scripts/fix_ei_data.py` in this repository does the same thing with a few checks (it refuses a file that is not ELF and does nothing if byte 5 is already `01`).

## Step 3: Static Analysis in Ghidra

With the header fixed, the binary was loaded into Ghidra for static analysis. `strings` alone does not reveal the password, because it is never stored as a plain string — it is built directly on the stack, byte by byte, at runtime.

The entry point and initial string references confirm the program's flow and its visible prompts:

![Ghidra CodeBrowser showing _DT_INIT and the "Tell Me the Password" / "Is it correct" strings](images/03_ghidra_dt_init_strings.png)

> **Figure 5.** Ghidra's CodeBrowser on a project named `test.0x41haz`. The left panel lists the sections (`.bss`, `.data`, `.got.plt`, `.got`, `.dynamic`, `.fini_array`), which only appear because the file now parses. The listing is at address `0x3008`, in the read-only data, and shows the program's messages one after another: the banner `Hey , Can You Crackme ?` (the status bar says `string (72)`, and `0x3008 + 72 = 0x3050`), `It's jus a simple binary` at `0x3050` (27 bytes, so the next one starts at `0x306b`), `Tell Me the Password :` and `Is it correct , I don't think so.` at `0x3088`. The password is not among the strings in this view. The right panel shows `_DT_INIT` with the warning `Control flow encountered bad instruction data` and `halt_baddata();`: Ghidra could not decode that function, which has nothing to do with the password routine.

Locating the real password-check routine and decompiling it shows exactly how the password is constructed and verified:

![Ghidra decompile of FUN_00101165 showing the hardcoded password built with builtin_strncpy](images/04_ghidra_decompile_password_check.png)

> **Figure 6.** The routine `FUN_00101165`, selected in the Symbol Tree. In the listing (left) it starts at `00101165` with `PUSH RBP`, `MOV RBP,RSP` and `SUB RSP,0x40`, followed by `MOV RAX,0x6667243532404032`, which is the first eight characters of the password written as one number. The stack variables Ghidra found are listed at the top: `local_12`, `local_16`, `local_1e`, `local_48`. In the decompiled code (right) the string `"2@@25$gfsT&@L"` is highlighted inside `builtin_strncpy`. This window is titled with the original download name (`0x41haz-1640335532346.0x41haz`), while Figure 5 shows a project named `test.0x41haz`, so they are two different Ghidra projects.

```c
undefined8 FUN_00101165(void)
{
  size_t sVar1;
  char local_48 [42];
  char local_1e [14];
  undefined local_10;
  int local_c;

  builtin_strncpy(local_1e,"2@@25$gfsT&@L",0xe);
  puts("=======================\nHey , Can You Crackme ?\n=======================");
  puts("It's jus a simple binary ");
  puts("Tell Me the Password :");
  gets(local_48);
  sVar1 = strlen(local_48);
  local_10 = (int)sVar1;
  if (0xd != local_10) {
    puts("Is it correct , I don't think so.");
    exit(0);
  }
  local_c = 0;
  while (true) {
    if (0xd <= local_c) {
      puts("Well Done !!");
      return 0;
    }
    if (local_1e[local_c] != local_48[local_c]) {
      puts("Is it correct , I don't think so.");
      exit(0);
    }
    local_c = local_c + 1;
  }
}
```

The decompiler shows the check in full: the program first requires the input to be exactly 13 (`0xd`) characters, then compares it byte by byte against the hardcoded value `2@@25$gfsT&@L`, built directly into the stack via `builtin_strncpy` — which is why a plain `strings` scan never surfaces it as readable text.

<div align="center">
<img src="assets/stack-string.svg" alt="Three MOV instructions with the bytes they write, assembled into the 14 bytes of local_1e, and the stack frame drawn to scale" width="100%"/>
</div>

> **Figure 7.** How `builtin_strncpy(local_1e, "2@@25$gfsT&@L", 0xe)` is actually carried out: three `MOV` instructions, each writing a number in memory order (lowest byte first). `MOV RAX, 0x6667243532404032` writes `32 40 40 32 35 24 67 66`, the characters `2@@25$gf`; a 4-byte `MOV` writes `73 54 26 40`, `sT&@`; a 2-byte `MOV` writes `4c 00`, the `L` and the NUL. They land at `local_1e + 0`, `+ 8` and `+ 12` (from the stack offsets in Figure 6: `local_16` is `local_1e + 8` and `local_12` is `local_1e + 12`), so 8 + 4 + 2 = 14 bytes, the `0xe` of the call. Only the first immediate is readable in Figure 6; the other two are derived here from the password bytes, because the listing is cut off on the right. At the bottom, the stack frame to scale: 42 + 14 + 4 + 4 = 64 bytes, which is the `SUB RSP, 0x40`. One observation of mine that is not a step of the room: `gets(local_48)` has no length limit and `local_48` ends exactly where `local_1e` begins.

## Step 4: Verifying the Password

First, confirming that an arbitrary input is rejected:

```bash
./0x41haz_fixed
```

![running with a wrong password](images/05_run_wrong_password.png)

> **Figure 8.** The patched binary runs. It prints the banner (`Hey , Can You Crackme ?` between two lines of `=`) and `It's jus a simple binary`, asks `Tell Me the Password :`, and the input `test` gets the answer `Is it correct , I don't think so.` in red. `test` has 4 characters, so by the decompiled code it is turned away by the length check, before any byte is compared.

```
Tell Me the Password :
test
Is it correct , I don't think so.
```

Then supplying the recovered password:

```bash
printf '2@@25$gfsT&@L\n' | ./0x41haz_fixed
```

![running with the correct password](images/06_run_correct_password.png)

> **Figure 9.** The password is sent with `printf`, so nothing is typed after the prompt and the answer comes straight after `Tell Me the Password :`: `Well Done !!` in green. The single quotes around the password matter, because `$g` would otherwise be expanded by the shell.

```
Tell Me the Password :
Well Done !!
```

The password is confirmed correct.

<div align="center">
<img src="assets/check-flow.svg" alt="Two runs of the check: the 4-letter input stops at the length gate, the 13-character password passes both gates and prints Well Done" width="100%"/>
</div>

> **Figure 10.** Both runs of Figures 8 and 9 through the two gates of the decompiled routine. With `test`, `strlen` is 4, the first gate (`len == 13`) stays shut, and the 13 password bytes are never compared. With `2@@25$gfsT&@L`, `strlen` is 13, the loop goes through `i = 0 .. 12` and every pair of bytes is equal, so `exit(0)` is never called and the program reaches `Well Done !!`. The hex codes under the second run are the ASCII codes of the password and the script checks them against the immediates of Figure 7.

---

## Summary

1. `file` reported the binary as an unrecognized architecture — a deliberate anti-reversing trick.
2. Inspecting the raw ELF header revealed the `EI_DATA` byte (offset `0x05`) had been flipped from `01` (little-endian) to `02` (big-endian), causing every analysis tool to misparse the file.
3. Patching that single byte back to `01` restored the binary to a normal, loadable x86-64 ELF executable.
4. Since the password is built directly on the stack at runtime (not stored as a readable string), static analysis in Ghidra was used to decompile the password-check routine, revealing both the length requirement (13 characters) and the hardcoded value it's compared against.
5. Running the patched binary with the recovered password confirmed success (`Well Done !!`).

<div align="center">
<img src="assets/route.svg" alt="Five numbered stations from the unknown-arch report to the flag, each with the figures that show the evidence" width="100%"/>
</div>

> **Figure 11.** The five points of the summary as five stations, each with the figures that show its evidence, ending at the flag.

## Final Answer

**Password:** `2@@25$gfsT&@L`

**Flag format submitted:** `THM{2@@25$gfsT&@L}`

## Tools Used

`file`, `od`, Python (header patching), Ghidra (disassembly + decompilation).

## Files

| Path | What it is |
|---|---|
| `images/` | the 6 screenshots, as provided |
| `assets/make_assets.py` | generates the SVG figures and checks every computed value with `assert` (`python make_assets.py`) |
| `scripts/fix_ei_data.py` | the patch of step 2 as a small script: `python fix_ei_data.py <input> <output>` |

> [!WARNING]
> 0x41haz is a TryHackMe training room. Use these techniques only on files and systems you are authorised to examine.

---

<div align="center">

**exploitcartel ⚡ the header lied, the stack told the truth**

</div>
