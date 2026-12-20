# Mi Smart Band 6 NFC — firmware research

Reverse-engineering notes and tooling for the **Mi Smart Band 6 NFC**
(firmware **1.0.6.20**), for interoperability and customization with
[Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) and forks.

This repository contains **documentation, analysis data, and scripts only.**
It intentionally ships **no firmware, no resource files, and no Ghidra
project database** — those are Xiaomi/Huami's copyrighted binaries. You run
the tools against files you obtain for your **own** device.

## What's here

```
docs/
  firmware-map.md      Ghidra function map: 6641 functions, subsystems,
                       verified memory layout, notable entry points.
  resource-editing.md  How to make a persistent, on-device change by editing
                       a resource string (same-length replacement). Includes
                       why firmware code is NOT modifiable (signed) but
                       resources ARE, and how to flash the edit back.
data/
  functions.csv        Every function: address, size, callers, category, strings.
  string_xrefs.csv     For each log string, the functions that use it.
  summary.txt          Category and log-tag counts.
scripts/
  patch_res_string.py  Same-length string patcher for a .res you supply.
  ghidra/              The Ghidra headless scripts that produced the map.
```

## Key findings (short version)

- **Firmware (`.fw`) is cryptographically signed** (`HMFWSIGN` + 64-byte
  signature). The band verifies it before writing, so a modified image is
  rejected, not flashed — it does not brick, but code cannot be changed.
- **Resources (`.res`) are not signed.** The update protocol only sends a
  length + a host-computed CRC32, so an edited resource is accepted and the
  change **persists** on the device.
- The safe, reversible edit is a **same-length string replacement**; this was
  verified on a real band (menu label `Meteo` → `Tempo`).

See [`docs/resource-editing.md`](docs/resource-editing.md) for the full method
and [`docs/firmware-map.md`](docs/firmware-map.md) for the code analysis.

## Reproducing the analysis

The map was produced with Ghidra (headless) from the stock `.fw` loaded at
address `0x0` after dropping its first `0x400`-byte header. The scripts in
`scripts/ghidra/` set up that memory layout, name functions from the log
strings they reference, and export the CSVs. Point them at your own copy of
the firmware.

## Legal

This is interoperability research on a device the author owns. It redistributes
no Xiaomi/Huami code or data — only independently produced documentation,
analysis, and tooling. The scripts operate on files the user provides. Mi, Mi
Band, and Xiaomi are trademarks of their respective owners; this project is not
affiliated with or endorsed by Xiaomi or Huami/Zepp.

## Related

- **Aurora** — a redesigned Gadgetbridge UI by the same author:
  https://github.com/St3fez/gadgetbridge-aurora

## License

See [`LICENSE`](LICENSE).
