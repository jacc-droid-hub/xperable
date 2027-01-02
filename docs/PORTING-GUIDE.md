# Porting the xperable bootloader unlock to other Sony Xperia models

This guide describes how the Xperia 5 II (SOG02, SM8250 q51) port was built
and how to approach other Sony models such as:

- Xperia 1 II / Xperia Pro (SM8250, `pdx203` / `pdx204`)
- Xperia 10 / 10 Plus (SDM630 / SDM636)
- Xperia 5 III (SM8350)

It assumes the same broad vulnerability class (CVE-2021-1931-style fastboot
USB overflow into the LinuxLoader UEFI module) exists in the target
bootloader. The first job for any new model is to verify that assumption.

The key lesson from the SOG02 port: **do not assume upstream p114/p118
constants or ret-filled overflow payloads will work on a new LinuxLoader**.
Measure the layout, preserve untouched code, patch as little as possible.

---

## 1. What you need before starting

1. **The device in fastboot mode** with USB working.
2. **Matching stock firmware** for the exact model/region/firmware version.
3. **Bootloader image** (e.g. `bootloader_*.sin`) from that firmware.
4. A way to extract UEFI modules from the bootloader (j4nn's Makefile uses
   `uefi-firmware-parser`; any equivalent extractor works). Look for the
   LinuxLoader PE module (often `LinuxLoader-*.pe`, AArch64 PE, sections
   `.text`/`.data`/`.reloc`, strings like `"Download Finished"` and
   `"Handling Cmd"`).
5. The fork's `xperable` source and Python 3 with `capstone` for analysis.
6. **Root is not required** for the fastboot exploit itself. Locked/carrier
   devices are the target; standard unlock being blocked is expected.

Collect device info first:

```text
fastboot getvar version-bootloader
fastboot getvar product
fastboot getvar all
```

Record the bootloader version string because `xperable` selects targets by
substring match on `version-bootloader`.

---

## 2. Recon workflow on a new LinuxLoader PE

Use `tools/ll_analyze.py` (requires `pip install capstone`):

```powershell
python porting\ll_analyze.py info LinuxLoader-<name>.pe
python porting\ll_analyze.py findstr LinuxLoader-<name>.pe "Download Finished"
python porting\ll_analyze.py findstr LinuxLoader-<name>.pe "Handling Cmd"
python porting\ll_analyze.py findstr LinuxLoader-<name>.pe "DATA"
python porting\ll_analyze.py scanstruct LinuxLoader-<name>.pe <state_rva>
python porting\ll_analyze.py disasm LinuxLoader-<name>.pe 0x369b0 0x36b40
```

### 2.1 Locate the fastboot download handler

In q51 the useful anchors were:

- string `"DATA"` at `0x7baa5`; code references it before `bl 0x43bc` /
  `bl 0x37df8`, then calls the download-size parser helper with `x0 = x19`
  (`x19` = pointer to hex digits after `download:`).
- string `"Download Finished"` at `0x86a2d`, referenced from the USB receive
  completion path around `0x32eb0`.
- state struct at `0xb4f50`, with:
  - `+0x04` active flag
  - `+0x18` total download size
  - `+0x20` current offset
  - `+0x38` download destination buffer pointer
  - `+0x48` max-size check value

Find the equivalent in a new PE:

1. Find `"DATA"`/`"Handling Cmd"`/`"Download Finished"` xrefs.
2. Disassemble the download command handler. Look for:
   - a call whose argument is the string after `download:` (`x0 = x19`),
   - a helper call that parses the size and returns it,
   - the return address where the state is updated (`stage1_cont`),
   - `adrp/add` to the state struct and stores of the parsed size.
3. Use `scanstruct` on the state struct to identify field offsets.
4. Locate the USB receive completion routine (the one that prints
   `"Download Finished"` and checks the active flag) and the payload copy.
5. Locate the flash handler and the branch to the unknown-partition/fail path.

### 2.2 Locate the OEM unlock handler

Search for the function handling `oem unlock`/device state. In q51 and p118
the patch site is `0x59128` (same offset in both!). Look for:

- a function that reads a state/flag, checks for existing unlocked state,
  validates a 16/18-char unlock code, calls a state-commit helper, and sends
  fastboot OKAY/FAIL;
- the commit helper called with `(1, state_struct, 0x998)` in q51;
- the state byte (e.g. `0xad50d = base + 0xad500 + 0xd`) and success/fail
  tails.

The unlock patch replaces the validation path with:

```text
ldrb w2, [x19, #1]
sub  w2, w2, #0x58       ; 'X' -> 0, 'Y' -> 1
cmp  w2, #1
b.hi fail
adrp x1, state_page
add  x1, x1, state_off
strb w2, [x1, #flag_off]
mov  w2, commit_len
mov  w0, #1
bl   commit_fn
cbnz w0, fail
b    success_tail
```

Confirm `x19+1` is where `X`/`Y` sits for the model's command parser, and
that the success tail sends `OKAY`. The commit helper is what makes the
unlock persistent (RPMB/device state).

### 2.3 Locate cache clean and flash patch sites

The second phase needs:

1. a cache-clean/invalidate loop before executing the uploaded PE;
2. a flash-handler entry path that can be redirected to shellcode;
3. a code hole or unused `.text` area for shellcode;
4. a fail path that can return a `FAIL<base>/<usb>` string to the host.

In q51 these are:

- download-finished cache patch at `0x32e98`;
- flash check skip at `0x3468c` (`b 0x346bc`);
- branch at `0x34728` to shellcode at `0x9907c`;
- shellcode returns to fail path `0x34650`.

For a new model, find the equivalent cache maintenance instructions (or add
your own `dc civac`/`ic iallu`/`dsb sy`/`isb` sequence) and adjust the
shellcode's branch targets.

---

## 3. Determine the overflow layout (D)

The SOG02 discovery that unlocked everything: the USB buffer `U` and
LinuxLoader `L` are separated by a fixed gap `D = L - U = 0x100000` for that
firmware. Upstream notes had assumed ~0x366000 and failed.

For a new target, measure `D` empirically:

1. Build a target with `xperable` default scaffolding and a **test3** block
   similar to `q51_setup_test3()` in `target-q51.c`:
   - Place self-locating blocks every `0x100` bytes across the transfer.
   - Each block scans forward for a unique signature word at a known
     LinuxLoader RVA (q51 used the `bl fastboot_fail` word `0x97ffeebf` at
     RVA `0x36a70`).
   - Compute the LinuxLoader base and hit address and write them into a label
     string in the USB buffer, then jump into the `fastboot_fail` call path
     so the host receives them as `FAIL` data.
2. Start with a conservative size (e.g. `0x105000`) and offset (where block
   construction starts inside U, q51 used `0x80004`).
3. Parse the returned `distance`; `D = distance - hit_rva`.
   If the response is empty/crash, adjust size in steps and reboot between
   attempts.
4. Set `ll_offset = D` in the target, and `size` large enough to cover
   `D + low_code_range`. For q51, `size = D + 0x5000 = 0x105000` covers
   LinuxLoader RVAs `0x0..0x4fff`.

`test2` can also be used for a distance scan (blocks at `0x80` spacing with
the p114/p118 style return-offset probe), but the test3 scan method above
already produced a clean `distance` and `hit from` on SOG02.

### Verify the response path before patching it

Do not fill overwritten code with `ret` unless you have checked every helper
the stock response path calls! On q51 the response path and formatter call
several low helpers (`0x2800`, `0x282c`, `0x3cfc`, `0x4474`, `0x32c0`,
`0x297c`, `0x43bc`). Replacing them caused hangs.

Instead:

1. In `setup_test4()`, copy the original PE image bytes (`buff[0..low_size]`)
   to the overflow region (`buff[D..D+low_size]`).
   `load_pe()` has already placed the image at `buff[0..]`.
2. Patch only the single download-size helper entry (q51 `0x4904`).
3. Return normally to `stage1_cont` with `x0 = payloadsize`, so the stock
   handler, formatter and response path run unchanged.

This surgical approach is far more reliable and survives ASLR changes.

---

## 4. Build a target definition

Copy `target-q51.c` to `target-<name>.c` and adjust:

- bootloader version substring registered in `xperable.c` (e.g.
  `X_Boot_SM8250_LA1.0.1_Q_51`)
- `offset`, `size`
- `ll_offset` (= D)
- `stage1_cont` (return address after the helper `bl`)
- patched helper RVA (`0x4904` equivalent) and its handler literal
- state/helper offsets used by the handler (`state->buf`, etc.)
- test3 signature, hit adjustment and base adjustment (`test3_hitadj`,
  `test3_baseadj` in `xperable.c`)
- test4/test5 marker addends (`0x11111111` / `stage1_cont`)
- flash check skip, unknown-partition branch, shellcode hole, cache patch
- OEM unlock patch constants (state page/offset/flag byte, commit helper,
  fail/success tails)
- PE filename (`LinuxLoader-<name>.pe`)

Register the target in `xperable.c` with `XPERABLE_TARGET(...)`, add it to the
Makefile target defines, and add the PE file to the build directory.

Build a host-side test harness like `tests/test_q51.c` that calls the setup
functions and writes the generated transfer buffers to files, then verify:

- `test4` buffer differs from the original PE only at the intended handler
  RVAs;
- handler instructions decode to the intended AArch64 operations;
- the marker's length is 4 (zero high half at byte 4).

---

## 5. Device test sequence

Use a fresh fastboot boot for each attempt (i-cache/cache state), and monitor
serial console if available for boot/crash diagnostics.

```powershell
# 1. Identify bootloader and confirm target selected
.\xperable.exe -B -U

# 2. Probe layout (may need to adjust size/offset)
.\xperable.exe -B -U -3

# 3. Patch LinuxLoader in RAM
.\xperable.exe -v -v -v -V -V -B -U -4

# 4. Immediately unlock while RAM patch is live (explicit command, not automatic)
.\xperable.exe -c "oem unlock Y" -1 -c reboot -1
```

The target's defaults are used for offset/size; pass `-o <offset>` and/or
`-s <size>` if the model needs different values (same style as the upstream
XZ1/XZ2 workflow). Keep the two steps separate: `xperable` stays a generic
multi-device tool, and the explicit unlock/reboot command follows the patch
step immediately.

After reboot verify:

```powershell
.\xperable.exe -A
# expected: unlocked:yes, secure:no
```

Notes:

- The first response after the big transfer may time out (5 s); the host
  retries with the short command and gets the `DATA` marker. This is normal.
- `test4` is the primary flow. `test5` on q51 is the same preserved-PE flow
  with marker addend `stage1_cont` (`0x369e8`) and is useful as an alternate
  check.
- Never reboot between `test4` and `oem unlock Y`; the patch is RAM-only.
- If the handler hangs, hold Power until reset, then hold fastboot/Volume key
  to return to fastboot. Since the exploit never flashes storage, a reboot
  restores the stock bootloader.

---

## 6. Model-specific notes

### Xperia 5 II SOG02 / XQ-AS62 ? already verified

The q51 target was verified on:

- SOG02 on firmware `58.0.C.11.160`
- XQ-AS62 on firmware `58.0.A.28.51`

Both unlocked using the same `LinuxLoader-q51.pe` blob and the same memory
layout (`distance = 0x00100000`). This shows the target is portable across
Xperia 5 II regional firmware variants sharing the same bootloader/LinuxLoader
build. Still run `test3` first on a new firmware variant to confirm the
distance/layout before `test4`.

### Xperia 1 II (`pdx203`) / Xperia Pro (`pdx204`) — SM8250

These are the closest siblings of the Xperia 5 II: same Snapdragon 865
platform generation and Sony firmware family. Likely outcomes:

- If `fastboot getvar version-bootloader` also reports
  `1320-2827_X_Boot_SM8250_LA1.0.1_Q_51` (or a very close LA1.0.1_Q_51
  build), the LinuxLoader module may be identical or near-identical. Start
  from `target-q51.c` and run `test3` first to confirm:
  - if `distance = 0x104904` and `hit from = 0x0369e4`, the layout matches
    and `target-q51.c` likely works directly (verify OEM patch by checking
    the PE at `0x59128`/`0x1ecb0` before unlocking);
  - if the LinuxLoader PE hash differs, diff its bytes at the q51 anchor
    offsets and re-run the analysis in section 2.
- **Do not skip measuring `D`**: even with the same LinuxLoader PE, a
  different XFL/splash/module memory layout can change `D = L - U`. Run
  `test3` (with a safe size) to confirm distance before running `test4`.
- Both locked carrier variants and `unlocked allowed: no` units should be
  patchable with the same OEM unlock handler technique if the handler
  layout matches.
- What to collect if q51 doesn't work directly: bootloader `.sin`/firmware
  for the exact build, `version-bootloader` string, extracted
  `LinuxLoader-*.pe`, and `test2`/`test3` outputs.

**Status note (SO-51A / docomo, 58.0.B.8.107, `LA1.0_Q_44_A`):** a separate
target `target-q44a.c` (`TARGET_ABL_Q44A`, `LinuxLoader-q44a.pe`) was added
for the 1 MB-buffer Q-44-A LinuxLoader. **Verified on device (2026-12-29)**:
after a bootloader-only flash of 58.0.B.8.107 `boot/` onto a locked SO-51A
(58.2.B.0.520 / S_204), test3 reported `distance = 0x104904` (D = 0x100000),
test4 patched LinuxLoader successfully, and `oem unlock Y` unlocked the
phone. The constant table, the five patch sites, the validation results and
the device log are in `docs/q44a-port-static-notes.md`.

### Xperia XZ2 Compact / Tama p118 reliability

On an already-unlocked XZ2C (`1310-7079_X_Boot_SDM845_LA2.0_P_118`), the
unlocked layout randomized LinuxLoader about `0xb1d000..0xb2d000` from the
USB buffer (page-aligned), rather than the locked-layout `~0x3f7000`. The
p118 target now auto-selects `0xb40f90` as the default size when
`getvar:unlocked` is `yes`, and test5 provides working page-relative stubs for
overwritten low helpers (`0x6258` strlen, `0x4f2c` copy, `0x447c`/`0x44c0`
checks) instead of relying on stale i-cache. Always `fastboot
reboot-bootloader` to a fresh boot between attempts; a failed attempt can
leave cached original helper code so a same-boot retry misses. See
``docs/XZ2C-p118-reliability.md``.

### Xperia 10 / 10 Plus — SDM630 / SDM636

These are older mid-range Sony devices (2019 era, Android 9/10). Approach:

- SoC generation does not matter for this technique as long as the fastboot
  code is AArch64 and the same vulnerable USB buffer/download path exists.
- Extract the bootloader from stock firmware (`.sin` files), locate the
  LinuxLoader PE via `uefi-firmware-parser` (search for `LinuxLoader*.pe` or
  PEs containing `"Download Finished"` / `"Handling Cmd"`).
- Run the recon in section 2 to find:
  - download command handler + size parser helper,
  - state struct and its fields,
  - USB completion/"Download Finished" path,
  - flash handler and OEM unlock handler/commit helper.
- Determine `D` with test3 or test2, then patch only the helper and use the
  preserved-PE first phase.
- Expectations/cautions:
  - older UEFI/LinuxLoader code may have different structure, different
    string placement and different helper offsets; don't reuse q51 addresses;
  - the unlock commit path on older devices may use a different state
    layout/RPMB helper — find the function called by the OEM handler;
  - carrier-locked Japanese variants are the main reason to use this exploit;
    unlocked-allowed variants may simply use standard fastboot unlock.
- If the LinuxLoader PE has the same `"Handling Cmd"`/`"Download Finished"`
  flow as q51, the port should be mechanical: replace constants, validate on
  device.

### Xperia 5 III — SM8350

This is a newer (2021) Snapdragon 888 platform with a different bootloader
family. Feasibility is not guaranteed:

1. **First verify the overflow still exists.** Newer Sony/Qualcomm ABL builds
   may have added bounds checks on the fastboot download/USB buffer path.
   Extract the LinuxLoader PE and inspect the download command handler / USB
   receive path for size validation against the buffer capacity. A controlled
   `test0`/`test2` overflow attempt (with recovery via reboot) can confirm
   whether oversized transfers reach adjacent code.
2. If vulnerable, run the same recon to identify state struct offsets,
   download helper call site, flash handler, cache-maintenance path, and OEM
   unlock state commit.
3. Expect different memory layout: `D`, ASLR range, PE section sizes, and
   module placement can all differ. Measure `D` with a test3-style probe.
4. Potential mitigations to watch for on SM8350-era firmware:
   - bounded copy into the USB buffer (would block the overflow),
   - different/hardened fastboot command handling,
   - TrustZone-side unlock state checks / additional boot state validation.
   Even so, the ABL-side OEM handler patch only needs the bootloader's own
   state-commit call; if that call exists and accepts the state byte, the
   unlock can still persist via RPMB.
5. If the overflow is patched, fall back to another research direction (e.g.
   other fastboot parsing bugs, ABL module bugs, or vendor-specific flows).
   Do not flash modified bootloaders; RAM-only fastboot research is much
   safer to iterate on.

---

## 7. Data collection template for a new model

Fill this in before writing the target:

```text
Model / region:
Product getvar:
Firmware version:
Security patch:
Bootloader version string:
LinuxLoader PE filename / hash / size:
.text / .data / .reloc RVAs & sizes:

Fastboot download handler RVA:
"DATA" string RVA:
Download-size helper call RVA / helper RVA / return (stage1_cont):
State struct RVA:
  active flag offset:
  size offset:
  offset/counter field:
  buffer pointer field:
  max-size field:
USB receive / Download Finished path RVA:
Cache maintenance patch site / method:
Flash handler check-skip site:
Flash unknown-partition branch site:
Shellcode hole RVA:
OEM unlock handler RVA:
OEM unlock state flag RVA (page+offset+flag):
State commit helper RVA / argument size:
OEM success tail / fail tail RVAs:

test3 output distance / hit from / base:
Computed D:
ASLR samples:
test4 output:
Unlock result (unlocked:yes/no after reboot):
```

---

## 8. Tools in this workspace

- `porting/ll_analyze.py` — generic PE info/strings/xrefs/disasm/scanstruct
  helper for LinuxLoader analysis.
- `work/test_q51.c` — example host harness that builds test buffers and
  verifies the patched PE statically.
- `work/a64.py`, `work/a64enc.py` — AArch64 disassembly/encoding helpers
  used while developing the q51 handler.
- `docs/SOG02-unlock-writeup.md` — full SOG02 technical writeup.
- `j4nn/xperable-master/target-q51.c` — reference implementation of the
  working q51 target (use as the template for new models).
- `porting/pe_scan.py` — quick static-anchor scan for a LinuxLoader PE
  (command table, download handler helper/`stage1_cont`, fastboot RX/TX buffer
  sizes, RPMB commit helper candidates).
- `docs/STATIC-ANALYSIS-new-devices.md` — static feasibility analysis for
  XA2 (Oreo/Pie), Xperia 10 / 10 Plus, Xperia 1 III / 5 III (SM8350) and
  Xperia 1 IV (SM8450), including the 1 MB vs 16 MB fastboot RX-buffer split.
