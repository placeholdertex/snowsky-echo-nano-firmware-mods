# Echo Nano firmware patches

UI patches for the Snowsky (FiiO) Echo Nano, a Rockchip RKNanoD player with a
128x32 display. The repository holds only the tools and patches: you supply the
official firmware image yourself.

**Use at your own risk.** This is unofficial firmware. Read *Recovery* first.

## Branches

Each branch targets one official firmware release and is named after it
(`v3.0.0`, ...). Patch addresses only fit the exact build recorded in
`FIRMWARE` (version, file name, SHA-256). To port to a new release, branch from
the previous one (see *Porting*).

## Patches (v3.0.0)

| File | Change |
|---|---|
| `patches/10-browser_wide_text.patch` | Media Library browser (Artists, Albums, Genres, All Songs, Favorites): no large icon, no folder glyph on artist/album rows; text area 77 px -> 108 px (songs) / 120 px (artists, albums) |
| `patches/20-filebrowser_no_icon.patch` | File Browser: no large folder icon; small glyphs kept, text area +31 px |
| `patches/30-flip_screen.patch` | Settings: "Auto Rotate" renamed "Flip Screen" (English; it is a fixed 180° flip, there is no orientation sensor) and the screen is flipped by default after first boot or Factory Reset |

Patches are applied in file-name order. `20-` reuses the row-bar images that
`10-` adds.

## Build

Requirements: `python3` (standard library only) and `bash`.

The official firmware is available from FiiO:
<https://forum.fiio.com/note/showNoteContent.do?id=202605161533005115232>.
Unzip the download and copy the image named in `FIRMWARE` into this folder.

```sh
cp ~/Downloads/NANOV300.IMG .      # official image, see FIRMWARE
./build.sh                         # out/NANOV300.IMG + out/recovery/NANOV300.IMG
./build.sh -d 20261210             # set the build date explicitly
```

`build.sh` checks the stock image's SHA-256, applies every `patches/*.patch`,
fixes the header copy and checksum, and writes a recovery image too.

## Install

Copy `out/NANOV300.IMG` to the root of the player's internal storage, eject and
restart; it installs while booting.

The player boots whichever installed firmware has the **newest date**. Every
image you flash must be dated later than the one on the device. The default
date is today; build more than once a day with an increasing `-d`.

## Recovery

`out/recovery/NANOV300.IMG` is the unmodified official firmware dated one day
after the custom build, so it replaces it. Flash it the same way.

## Patch format

```
# comment
image:240:123x16@71          # image table entry 240 = 123x16, pixels of image 71
lang:125:en:Flip Screen      # UI string 0x125 in English (language code, index or *)
23:0307c8f0:d5f7ccfc>00bf00bf   # module 23, exec address, stock bytes > new bytes
```

Every code line names the stock bytes it replaces; the build stops if they
don't match, so a patch can't silently apply to the wrong firmware.

## Tools

- `tools/echonano_fw.py IMG OUTDIR`: extracts code segments (plus an ELF of
  the resident kernel), fonts (BDF and preview sheets), the UI strings of all 21
  languages (CSV) and the 240 images (PNG). The docstring documents the image
  format.
- `tools/EchoNanoLoadOverlays.java`: Ghidra script. Import
  `OUTDIR/code/seg00_main.elf`, run the script and pick `OUTDIR/code` to add
  every overlay module as an overlay block.

Module map (V3.0.0): mod00 resident kernel, mod22 Media Library menu, mod23
Media Library browser, mod31 File Browser, mod73-82 audio decoders (second core).

## Porting to a new firmware release

1. `git switch -c vX.Y.Z` from the latest branch, put the new image in place and
   update `FIRMWARE` (version, file name, `sha256sum`).
2. `./build.sh`: a patch line whose stock bytes moved fails with its address.
3. Extract the new image, find the same code (the patch comments describe what
   each site does), update the addresses and commit.

## Related work

[nanitecfw](https://github.com/maaraneasi/nanitecfw) by Marek Pleskac: media
library patches for the V1.7.0 firmware. Its notes on the build date and header
copy were used here.
