# q44a xperable target — VERIFIED ON DEVICE (SO-51A, 2026-12-29)

Target: Sony Xperia 1 II docomo **SO-51A** (`pdx203`), firmware **58.0.B.8.107**
(Android 10), bootloader `X_Boot_SM8250_LA1.0_Q_44_A`.

- PE: `LinuxLoader-q44a.pe` = `section1.pe` extracted from
  `bootloader_X_BOOT_SM8250_LA1_0_Q_44_A_X-FLASH-ALL-A4E9.sin`
  (SHA-256 `57BF62243506531BC8681064A8B6655683D26234086E0DCCD98EDBA8C72515A0`,
  745472 bytes = `0xb6000`; `.text` 0x1000..0x99000, `.data` 0x99000..0xb5000,
  `.reloc` 0xb5000..0xb6000).
- Source: `target-q44a.c` (modeled on `target-q51.c`), registered in
  `xperable.c` for `Target_ABL_Q44A`, added to `Makefile`, harness
  `tests/test_q44a.c`.

## Device verification (2026-12-29)

Bootloader-only flash of `58.0.B.8.107` `boot/` (A4E9) on a locked SO-51A
running `58.2.B.0.520` succeeded. The device reported:

- `version-bootloader: 1320-2827_X_Boot_SM8250_LA1.0_Q_44-A`
  (mixed hyphen/underscore form; the registered substring
  `X_Boot_SM8250_LA1.0_Q_44-A` was added to `xperable.c` for this).
- test3: `distance = 0x104904, hit from 0x0368dc, base = 0x994c3000`
  (confirms `D = 0x100000`).
- test4 (fresh fastboot after `adb reboot bootloader`):
  `Got LinuxLoader base addr 0x994ba000 (0xaa5cb111)`,
  `LinuxLoader @ 0x994ba000 patched successfully (usb buff @ 0x993ba000,
  distance = 0x00100000)` — first try.
  A fresh boot is required: test3 fills the low LinuxLoader region
  (RVA 0x0..0x4fff) with probe blocks (plus the strlen stub at 0x43bc), and
  the block executed at 0x4904 writes `state+0x38` (`0xb3f88`) = module
  base before branching into the `bl fastboot_fail` site at 0x36968; that
  block stays in the i-cache. Running test4 in the same boot as test3 (or
  after a failed test4 attempt) makes the retry `download:` command return
  `FAIL` instead of the `DATA` marker; reboot into fastboot and run `-4`
  directly, without `-3`.
- `oem unlock Y` -> `OKAY`, `reboot` -> `OKAY`; after reboot the phone came
  up unlocked. (While still locked, the Q-44-A bootloader also booted the
  installed 58.2.B.0.520 Android 12 normally, verifiedbootstate green.)

All constants in the table below were confirmed by the run above.

## Constant derivation (q51 -> q44a)

| item | q51 (reference) | q44a (verified) | evidence in Q-44-A PE |
| --- | --- | --- | --- |
| stage1_cont (return after `bl 0x4904`) | 0x369e8 | **0x368e0** | `bl 0x4904` @ 0x368dc; handler stores size to `state+0x18` @ 0x368e0 |
| download-size helper RVA | 0x4904 | 0x4904 | same function, identical prologue |
| test3 signature word / RVA | 0x97ffeebf @ 0x36a70 | **0x97ffeebf @ 0x36968** | `bl fastboot_fail`; unique in image |
| test3 hitadj / baseadj | formulas at 0x36a70 | formulas at **0x36968** | computed |
| state struct base | 0xb4f50 | **0xb3f50** | `adrp x21,#0xb3000; add #0xf50` @ 0x32d5c, 0x368e0 |
| state +0x18 (download size) | 0xb4f68 | **0xb3f68** | str x0,[x23,#0x18] @ 0x368e8 |
| state +0x38 (buf ptr; first-phase slot) | 0xb4f88 | **0xb3f88** | handler patch / test3 block x6 |
| state +0x40 (restore slot; shellcode) | 0xb4f90 | **0xb3f90** | flash handler swaps +0x38/+0x40 @ 0x344ec..0x344f8 |
| state flag byte | 0xad50d | **0xac50d** | `adrp x1,#0xac000; add #0x500; strb w21,[x1,#0xd]` @ 0x27e80..0x27e98 |
| RPMB commit helper | 0x1ecb0 | **0x1eba8** | `UnlockBootloader` 0x3f230 -> 0x27e38 -> `bl 0x1eba8(1, 0xac500, 0x998)` @ 0x27ea0 |
| commit unit | 0x998 | 0x998 | `mov w2,#0x998` @ 0x27e94 |
| flash handler entry ("flash:" table) | 0x345bc | **0x344b4** | cmd table `0x88070` -> 0x344b4 |
| flash lock-check skip site | 0x3468c (`b 0x346bc`) | **0x34584** (`b 0x345b4`) | `bl 0x5ff0` / `bl 0x37d90` pattern |
| unknown-partition branch | 0x34728 -> 0x9907c | **0x34620** -> 0x98eec | "No such partition." 0x86d9e |
| shellcode hole (.text zero run) | 0x9907c (len 0xf84) | **0x98eec** (len 0x114 = 276 B; shellcode 0xbc) | zero run 0x98eec..0x99000 |
| shellcode fail path | 0x34650 (`bl 0x3256c`) | **0x34548** (`bl 0x32464`) | |
| "Download Finished" cache patch site | 0x32e98..0x32eb8 | **0x32d90..0x32db0** | `adrp x21,#0xb3000; add #0xf50` @ 0x32d5c; `ldp x8,x9,[x21,#0x18]` @ 0x32d6c |
| OEM unlock handler (OemUnlockCmd) | 0x590c4, patch @ 0x59128 | **0x58fc4**, patch @ **0x59028** | `cmp w0,#2; b.ne` @ 0x59024/0x59028 |
| unlock fail tail / success tail | 0x591a4 / 0x5919c | **0x590a4 / 0x5909c** | error string 0x91000+0x91e / `bl 0x59650` |
| strlen helper RVA (test3 stub page off) | 0x43bc (page off 0x3bc) | 0x43bc (same) | `bl 0x43bc` @ 0x368cc; identical code |
| RX/TX buffer size | 0x100000 | 0x100000 (vulnerable) | `mov w0,#0x100000` @ 0x31eb4 / 0x31ed0 |
| `offset` / `size` (transfer) | 0x80004 / 0x105000 | 0x80004 / 0x105000 | same D |
| test4_cmd | "flash:fb" | "flash:fb" | `fb` -> "No such partition." path |
| D = L - U (`ll_offset`) | 0x100000 (measured) | **0x100000 (measured)** | test3 on SO-51A: distance 0x104904 |
| payloadsize (end of .text) | 0x9a000 | **0x99000** | computed by `load_pe()` at runtime |

## Patches applied by `q44a_patch_abl()` (second phase, patched PE image)

| RVA | words | effect |
| --- | --- | --- |
| 0x32d90 | 9 | `ldr x0,[x21,#0x38]`.. `dc civac` loop over `[state->buf, +state->size)`, `dsb sy; ic iallu; isb` (replaces "Download Finished" log block) |
| 0x34584 | 1 | `b 0x345b4` — skip lock-state check in flash handler |
| 0x34620 | 1 | `b 0x98eec` — "No such partition." path -> shellcode |
| 0x98eec | 47 | shellcode: `dc civac`(base..0x9a000, 1 iter), `ic iallu`, `isb`; `[state+0x40] = [x19+0xb]`; format `base/usb` hex into `sp+0x30`; `b 0x34548` |
| 0x59028 | 12 | OEM unlock patch: `ldrb w2,[x19,#1]; sub #0x58; cmp #1; b.hi 0x590a4` -> `state[0xac50d]=w2` -> `mov w2,#0x998; mov w0,#1; bl 0x1eba8` -> `cbnz w0,0x59014` -> `b 0x5909c` |

All PC-relative instructions were re-encoded and round-tripped through capstone;
`tests/test_q44a.c` generates the test2/3/4/5 transfer buffers and the patched
PE for offline checking.

## Static validation performed

- `tests/test_q44a` (built and run with gcc) produced `q44a_t3.bin`,
  `q44a_t4.bin`, `q44a_t5.bin`, `q44a_t2.bin`, `q44a_patched.pe`.
- `q44a_patched.pe` differs from the stock PE **only** inside the 5 patch
  ranges above (0x32d90..0x32db4, 0x34584..0x34588, 0x34620..0x34624,
  0x59028..0x59058, 0x98eec..0x98fa8).
- Branch/ADRP targets decoded: 0x34620->0x98eec, 0x98fa4->0x34548,
  0x59038->0xac000, 0x5904c->0x1eba8, 0x59034->0x590a4, 0x59050->0x59014,
  0x59054->0x5909c, 0x34584->0x345b4, 0x98f14->0xb3000,
  0x98eec/0x98f20 -> module base at runtime.
- t4 first-phase handler: adds `0x11111111`; t5: adds `0x368e0`; literal
  `payloadsize` at 0x494c = 0x99000; LR low-12 check = 0x8e0.
- t3: blocks at 0x104904 with `x5 = 0x36968`, `x6 = 0xb3f88`; strlen stub at
  0x1043bc; label arithmetic verified.
- `xperable.exe` built (mingw64, static) with `TARGET_ABL_Q51` +
  `TARGET_ABL_Q44A`; registered match strings are
  `X_Boot_SM8250_LA1.0_Q_44-A` (actual device spelling) plus the
  `X_Boot_SM8250_LA1.0_Q_44_A` and `X_Boot_SM8250_LA1.0-Q-44-A` fallbacks.

## Device test sequence (executed 2026-12-29 — see "Device verification" above)

1. Boot Q-44-A bootloader, confirm `fastboot getvar version-bootloader`
   matches one of the registered substrings, and
   `fastboot getvar all` shows product SO-51A.
2. `xperable.exe -B -U -3` (fresh fastboot boot). Expect:
   `test3 succeeded: distance = 0x104904, hit from 0x0368dc, base = ...`.
   - `D = distance - 0x4904`. Only if `distance == 0x104904` (D = 0x100000)
     is the current `q44a_ll_offset`/`q44a_size` correct. If not, update
     `q44a_ll_offset = distance - 0x4904`, `q44a_size = ll_offset + 0x5000`.
3. `xperable.exe -v -v -v -V -V -B -U -4`. Expect
   `LinuxLoader @ 0x........ patched successfully (usb buff @ 0x........, distance = 0x00100000)`.
4. Without rebooting: `xperable.exe -c "oem unlock Y" -1 -c reboot -1`
   (both should return OKAY), then `xperable.exe -A` -> `unlocked:yes`.

## Caveats / not verified

- `q44a_setup_test2` is the legacy q51 block (signature updated only by the
  shared word; return-offset constant 0x44dc is q51-specific) and is unused.
  Do not rely on test2.
- Always run test4 on a fresh fastboot boot (reboot after test3, and after
  any failed test4 attempt). The first 5-second timeout after the first big
  transfer is normal; the following retry must answer `DATA` + marker, not
  `FAIL` (see the device verification note above).
- test5 shares the verified first-phase handler but was not run on SO-51A;
  test6-9 (`-x`, VerifiedBootDxe patches) are stubs.
- Relock (`oem unlock X`) and any re-run of the exploit on the unlocked
  memory layout are untested for q44a.
- Flashing the Q-44-A bootloader itself (from 58.2.B.0.520 / S_204) is a
  separate high-risk step done outside the tool (Newflasher, `boot/` only).
  Do not relock after downgrading: rollback protection applies.
- The exploit skips Sony's userdata erase; erase metadata/userdata or
  reflash full stock firmware if Android cannot decrypt old data.
