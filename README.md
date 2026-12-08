# mtools 4.0.50: stack buffer overflow in wchar_to_native()

`mdir -/` on a crafted FAT image writes one byte past the end of a 13-byte stack
buffer in `wchar_to_native()` (`charsetConv.c:397`).

## Root cause

`wchar_to_native()` hands `safe_iconv()` the caller's whole output buffer, then
writes the terminating NUL at whatever offset `safe_iconv()` returned:

```c
r = safe_iconv(to_native, wchar, native, len, out_len, &mangled);
native[r] = '\0';
```

`mdir` passes a 13-byte stack buffer (`char shortname[13]`, `mdir.c:185`) through
`vfat_lookup()` (`vfat.c:719`) from `print_volume_label()` (`mdir.c:196`). An
11-byte 8.3 name whose characters need 13 bytes in UTF-8 fills the buffer
completely, so the terminator lands at index 13.

Instrumented build of the failing call: `len=11 out_len=13 r=13`.

## Reproduction

```sh
python3 gen_wchar_poc.py poc-wchar.img
mdir -i poc-wchar.img -/ ::/
```

On a build of 4.0.50 with `-fsanitize=address`:

```
==...==ERROR: AddressSanitizer: stack-buffer-overflow
WRITE of size 1
    #0 wchar_to_native     charsetConv.c:397
    #1 vfat_lookup         vfat.c:719
    #2 print_volume_label  mdir.c:196
```

The image is 18432 bytes: boot sector, FAT12 geometry and two root directory
entries. `gen_wchar_poc.py` writes it in about twenty lines.

## Impact

A one-byte write past a stack buffer, reachable by listing a crafted image. The
byte written is always NUL, so no control over its value is claimed.

## Fix

`mtools-wchar.patch` keeps one byte of the caller's buffer for the terminator:

```c
-	r=safe_iconv(to_native, wchar, native, len, out_len, &mangled);
+	/* safe_iconv may fill out_len bytes; keep one byte for the terminator */
+	r=safe_iconv(to_native, wchar, native, len, out_len ? out_len - 1 : 0, &mangled);
 	native[r]='\0';
```

With the patch the crafted image lists normally instead of crashing, and `mdir`
output on ordinary FAT12 and FAT16 images is byte-for-byte identical to the
unpatched build.

## Status

Reported to info-mtools@gnu.org on 2026-12-08. No CVE found for this path at the
time of writing; the only mtools advisories I could find were CVE-2026-118384 and
CVE-2026-137327.
