# Editing Mi Band 6 resources (persistent, on-device)

This documents what can and cannot be changed on a Mi Smart Band 6 NFC
(firmware 1.0.6.20) by editing the files that are flashed to it, and the
one safe, reversible technique that is verified to work: a **same-length
string replacement** inside the resource file.

> No firmware binaries are distributed here. Everything below operates on a
> `.res` file you obtain for your **own** device. See the repository README
> for the legal note.

## The three flashable files

A Mi Band 6 update is made of three independent files:

| File   | What it is            | Can it be modified and kept on the band? |
|--------|-----------------------|------------------------------------------|
| `.fw`  | firmware (executable code, ARM Cortex-M Thumb-2) | **No** - cryptographically signed |
| `.res` | resources (strings, images, menu text) | **Yes** - not signed |
| `.ft`  | font                  | (not investigated here)                  |

### Why the firmware code cannot be modified

The `.fw` image ends with a 96-byte trailer: the ASCII magic `HMFWSIGN`
followed by a 64-byte signature (consistent with SM2). The band's DFU task
verifies this signature **before** writing anything - the device logs
`[DFU TOOL] signature verify ok` / `... failed` and runs a
`[DFU] validating...` -> `validate complete` -> `upgrading...` sequence.
A tampered image fails verification and is rejected at the validate stage,
so it is never written: a bad `.fw` does **not** brick the device, it is
simply refused. Because the verifier itself lives in signed code, you cannot
patch the verifier without already being able to flash unsigned code. Net
result: firmware code changes are not possible from the host side.

### Why resources can be modified

The `.res` file has **no** `HMFWSIGN` trailer. The host-side update
protocol (Huami/Xiaomi DFU as implemented by Gadgetbridge's
`UpdateFirmwareOperation2020`) sends the file size, a **CRC32 that the app
computes from the bytes it is about to send**, and a type byte - no
signature. The band accepts a `.res` whose CRC matches its bytes. So a
resource file edited on the host and re-flashed is accepted and the change
**persists** on the device across reboots, with no app needed afterwards.

The `.res` format starts with the ASCII marker `NERES` near the beginning
(offset 9 in the files seen). Strings live at fixed offsets inside it.

## The safe edit: same-length string replacement

Because strings sit at fixed offsets and the only integrity check is a
length + CRC32, the safe edit is to replace a string with another of the
**exact same byte length**. That keeps every other offset and the total
file size unchanged; the app recomputes the CRC32 when it flashes, so the
new file is self-consistent. A longer or shorter string would shift the
layout and is not safe.

`scripts/patch_res_string.py` does exactly this and refuses to run unless
the bytes at the target already match what you expect.

### Verified example

On firmware **1.0.6.20** (Italian band language), the main-menu label
`Meteo` ("Weather") sits at byte offset **2477972**. Replacing it with
`Tempo` (also 5 bytes, Italian for both "weather" and "time") produced a
`.res` identical in size to the stock file, differing in exactly 3 bytes.
Flashed to a real band, the menu entry changed to `Tempo` and stayed that
way - confirming resources are modifiable and the change is persistent.

```
# the file you pass in is your own device's resource file
python -I scripts/patch_res_string.py my.res my-edited.res --at 2477972 --old Meteo --new Tempo
```

Offsets are firmware-version specific. On another version, find the string
yourself (e.g. search the `.res` for the bytes, or use the search mode of
the script) rather than trusting the number above.

## Flashing the edited `.res` back (Gadgetbridge / a Gadgetbridge fork)

The app installs a resource file through its firmware installer
(`FileInstallerActivity` opens a `.res`/`.fw` via a `file://` VIEW intent).
On modern Android, **scoped storage** blocks the app from reading a file in
a shared location such as `Download/` through a raw `file://` path, which
shows up as *"no compatible device found"*. The way around it is to put the
file where the app is always allowed to read:

```
/storage/emulated/0/Android/data/<app-package>/files/
```

Copy the edited `.res` there, then open it with the installer pointing at
that path. The installer validates compatibility, you confirm, and the band
applies it.

> Keep the untouched stock `.res` as a recovery file. If anything looks
> wrong, re-flash the stock resource to return to the original state.

## What this is not

- It does not change firmware behaviour or add code - only resource bytes
  (text, and in principle images) that already exist.
- It is not a jailbreak and does not bypass the firmware signature.
- Everything here was derived on firmware 1.0.6.20; other versions differ.
