# FirmwareStudio

A Windows tool for reading an optical drive's **own firmware** (the microcode/RAM/flash inside a
CD/DVD/Blu-ray drive) over SCSI pass-through. For firmware backup, analysis, drive modding, and
reverse engineering. C#/.NET 10 + WPF, themed to match DisasmStudio / StatStudio.

> **Read-only by design.** FirmwareStudio never writes to or flashes a drive. There is no WRITE BUFFER
> and no flash-write command anywhere in the code.

## Honest limitations (read this first)

There is **no universal "read the firmware flash" SCSI command.** What you can extract depends entirely
on the drive's chipset, and many drives expose nothing useful over software:

- **INQUIRY** gives only the firmware *revision string*, never the image.
- **READ BUFFER (0x3C)** in the plain "data" mode (mode 2) exposes only the controller's scratch buffer — often
  nothing. In **mode 6** (download-microcode-with-offsets) it instead addresses the firmware **flash** on
  MediaTek/Lite-On drives — the same region the official firmware updater reads — which is the strongest
  software route to a real firmware image on Lite-On iHAS/iHBS drives. Still read-only: `0x3C` is data-in.
- **MediaTek "read cache" (0xF1)** reads the controller's internal DRAM buffer. On many MediaTek drives
  this is the **disc-data cache**, which reads back empty when idle with no media — it is *not* the
  firmware ROM. On some generations it may contain resident firmware code. Either way it is never a
  guaranteed byte-exact ROM.
- **Renesas/NEC drives** (NEC ND-*, Optiarc AD-*, and NEC-based Lite-On iHAS revisions) expose their flash
  through the vendor commands **`0xCC` ReadRAM / `0xCD` ReadBoot** with no unlock — the binflash approach,
  which this tool ports. This is the reliable software route for that whole family.
- **MediaTek MT18xx Lite-On drives** (e.g. older iHAS revisions, the Xbox-360 Lite-On drives) gate firmware
  behind a controller **"Vendor Mode"** (status `0x70`) entered via a **timed physical power-cycle** plus
  **PortIO / raw ATA register** access (a kernel driver, often on VIA-6421-class hardware — normal AHCI
  freezes). FirmwareStudio can drive raw ATA where the OS allows it (`IOCTL_ATA_PASS_THROUGH_DIRECT`, see
  the smoke's *ATA pass-through* line), but many optical drives' drivers **refuse raw ATA** entirely
  (`ERROR_NOT_SUPPORTED`), and the vendor-mode dance can't be reproduced by a clean pass-through tool anyway.
  For these drives use MtkWinFlash / JungleFlasher / DosFlash (they ship the PortIO driver), or a programmer.
- **UHD Blu-ray drives** expose firmware via a service ("svc") mode on specific supported models
  (LibreDrive/MakeMKV territory). Detect-only in v1.

Bottom line: a true, byte-exact firmware-ROM backup often requires a **hardware SPI/flash programmer**.
FirmwareStudio surfaces this instead of pretending otherwise, and labels every dump honestly.

## Extraction methods

**Software (SCSI) — the "Optical drive" tab:**

| Method | Command | Applies to | Notes |
|--------|---------|-----------|-------|
| Universal READ BUFFER probe | `0x3C` mode 2 | any drive | Always safe. Reads whatever the controller's scratch buffer exposes. |
| **MediaTek/Lite-On flash read** | `0x3C` mode 6 | MediaTek (Lite-On iHAS/iHBS) | Reads the firmware **flash** via the download-microcode-with-offsets addressing the official Lite-On/MediaTek updater uses (same read redumper's MT1959 flasher issues). The best software path for a real firmware image. Read-only — `0x3C` is data-in; the write/save microcode modes are `0x3B` WRITE BUFFER, never issued. |
| MediaTek internal cache read | `0xF1` | MediaTek chipsets | Reads the raw controller DRAM/cache address window up to 8 MiB. Repeated, zero-filled, and sparse regions are preserved. Exact repetition is reported as an observation; bytes are never removed by a similarity heuristic. |
| PLDS/Lite-On vendor read | `0xDF` | PLDS/Plextor/Lite-On | The Plextor/PLDS updater's vendor command; walks drive-state/RAM buffers. |
| **NEC/Renesas RAM read** | `0xCC` / `0xCD` | Renesas/NEC (NEC ND-*, Optiarc AD-*, NEC-based Lite-On iHAS) | Ported from **binflash**. Identifies the drive from its firmware signatures, then dumps the model's flash range(s) — no unlock needed. Read-only: only the data-in `ReadRAM`/`ReadBoot` opcodes, never the `0xCC` erase/safe-mode sub-modes or `0xCB` WriteRAM. Some newer drives gate the full flash behind a "safe mode" state change this tool does not issue; those dump partially and are labelled as such. |
| UHD Blu-ray service mode | — | supported UHD models | Detection only in v1. |

**Hardware (SPI flash) — the "Hardware" tab:** reads the drive's flash chip *directly*, bypassing the
controller, when the software methods can't. Self-contained (no external tools) via a **CH341A** USB
adapter + a SOIC-8 test clip:

- **Detect adapter** → opens the CH341A (needs the WCH CH341PAR driver / `CH341DLLA64.dll`).
- **Identify chip** → JEDEC `RDID (0x9F)` → manufacturer + size (capacity byte = log2(size)).
- **Read flash** → revalidate JEDEC ID on the reopened adapter → `READ (0x03)` in 4 KB blocks over SPI → full ROM to `.bin` + JSON sidecar.

Only works if the firmware is in an *external* SPI NOR flash (not inside the controller MCU). **Voltage
warning:** identify the chip marking and check its datasheet before applying power. Match both supply and logic levels to the part, including 1.8 V variants. This path requires the physical adapter, so it is untested in CI; it degrades gracefully (a clear
"install the driver / no adapter" message) when no adapter is present.

## Firmware update-image analysis (`.1KN` / `.1JN`)

The vendor's own **firmware update file** (the payload the official updater extracts from its
password-protected ZIP — password `Vinpower13059881` — and flashes) *is* the byte-exact flashable ROM. FirmwareStudio can open and
characterise one without any drive — **"Analyze firmware file…"** on the Optical-drive tab, or headless:

```
dotnet run --project tools/FirmwareStudio.Smoke -- fwfile <image.1KN>
```

`FirmwareImage.Parse` reads the PLDS/Lite-On **VPD wrapper** at the exact offsets the vendor updater uses
(magic @0, `VPD_update_file` @0x400, model @0x414, build-date @0xE25A4, version @end−4), then classifies the
image into regions by Shannon entropy (header / encrypted body / config-tables / padding), extracts strings,
and — for the high-entropy body — reports repeated 16-byte blocks as a possible structural clue, without treating entropy or repetition as proof of encryption, provenance, or flashability. For the independently studied vendor image, on the Plextor PX-891SAF PLUS (MediaTek MT62SA) the ~700 KB body is
reported by the vendor-protocol investigation as protected inside the controller — the PC updater flashes it verbatim and the drive
decrypts internally, so this is *not* a plaintext ROM, and there is no PC-side decryptor to make it one.

> **Why there's no software "read the ROM back" for this drive:** decompiling the official
> `891SAFPLUSPCDriveUpdater` confirms it issues **no full-flash read** — every read is ≤12 bytes of
> drive-state/status via `0xDF` (register banks), plus 4-byte `0x3C` status polls during flashing.
> Independently, reverse-engineering Vinpower's `vpscan`/QPxTool scanner and hardware-testing the full
> `0xDF` sub-command surface on the PX-891SAF PLUS shows the command's `byte[1]` is a **function selector**,
> and *every* function is quality-scan or servo, **none read firmware**: `82`=C1/C2/CU error counters,
> `1B`=jitter/beta, `08`=focus/tracking-error, `02`=head position, `A0`/`A3`=measurement start/stop,
> `97`=interval reset, `00`=register/state bank (the only one this tool uses). So `0xDF` genuinely exposes
> no firmware-read path. A byte-exact on-drive dump would need a read command the firmware doesn't expose, or
> hardware SoC access. The `0xF1` cache read still surfaces *decrypted-but-sparse* firmware as loaded in RAM.

### Pioneer firmware updaters (`.exe` / `Updater.exe` / `.bin`)

The same **"Analyze firmware file…"** button (and `fwfile`) also inspects **Pioneer** optical-drive
firmware updaters (BDR-S13 family). Point it at the vendor `.exe` (a WinRAR ZIP-SFX → inner
`Updater.exe` → custom `BINARY` resources **131** = kernel / **132** = normal), the inner
`Updater.exe`, or an already-extracted `.bin`. `PioneerFirmwareImage.Parse` reads each image's
512-byte plaintext header (model / revision / `Kernel`|`Normal` / hardware version / build date /
part label `S920143{n}.105`) and reports each part's body offset, Shannon entropy, and SHA-256. As
with the PLDS images the body is decoded **inside the drive** — the updater flashes it verbatim via
`WRITE BUFFER 0x3B` mode 7, so there is no PC-side decryptor. See
[docs/pioneer-firmware-update-protocol.md](docs/pioneer-firmware-update-protocol.md) for the full
packaging + flash-protocol reverse engineering; FirmwareStudio implements only the read-only parsing
(not the write/flash or kernel-mode-switch paths).

## Project layout

```
src/FirmwareStudio.Core   — logic + SCSI interop (net10.0, x64)
  Scsi/        Native.cs, ScsiDevice.cs, ScsiCommand.cs, SenseData.cs, ScsiResult.cs
  Drives/      DriveEnumerator.cs, DriveIdentifier.cs, ChipsetDetector.cs
  Extraction/  IFirmwareExtractionMethod + 6 methods (incl. NecRenesasReadMethod + NecDriveTable), ExtractionOrchestrator, DumpWriter
  Analysis/    DumpAnalyzer.cs (dump region-map + mirror/alias detection + string extraction)
  Firmware/    FirmwareImage.cs (.1KN/.1JN VPD-wrapper parser + entropy/ECB classification),
               PioneerFirmwareImage.cs (Pioneer updater .exe/.bin parser + PE-resource/SFX unwrap)
  Models/      DriveIdentity, ChipsetInfo, ExtractionResult, …
  Logging/     IScsiLogger, CommandLogEntry, FileAndMemoryLogger
src/FirmwareStudio.Wpf    — GUI (net10.0-windows, WinExe, requires admin)
tools/FirmwareStudio.Smoke — headless self-test console
tests/FirmwareStudio.Core.Tests — xUnit regression tests for parsing, extraction, and dump output
installer/                — Inno Setup definition for the self-contained Windows installer
```

The SCSI layer is a C# P/Invoke port of the pass-through code in the native OptiScan project.

## Requirements

- 64-bit Windows. Live extraction also requires an optical drive accessible through Windows SCSI
  pass-through; firmware-file analysis can be used without a drive.
- Administrator privileges for drive identification and extraction. Firmware-file analysis does not
  require a connected drive.
- The .NET 10 SDK when building from source. The packaged installer is self-contained and does not
  require a separate .NET runtime.
- For direct SPI reads, a CH341A adapter, a voltage-matched connection, and the 64-bit WCH CH341PAR DLL and
  driver described in [`src/FirmwareStudio.Wpf/third_party/README.md`](src/FirmwareStudio.Wpf/third_party/README.md).

## Capture integrity and file analysis

- MTK flash and cache capture retain their raw address spaces (up to 4 MiB and 8 MiB respectively), including erased/blank gaps and repeated data. Full raw reads can take longer than the former early-exit heuristics.
- Results distinguish **Complete**, **Partial**, **Unsupported**, and **Failed**. Complete means the requested range was read; it does not certify a flashable or full-ROM backup. Partial bytes remain available to save, with a termination reason in the UI and JSON.
- Auto keeps the first informative capture in priority order, explicitly identifying a partial result. It does not silently replace a preferred partial flash capture with a lower-priority cache capture; individual methods remain available for follow-up. All unsuccessful attempts are summarized if no capture is available.
- PLDS captures preserve the best successful response for each discovered slot, including short probes when larger reads fail.
- Existing FirmwareStudio composite files are decoded into separate payloads before analysis. The 8051 export uses the decoded primary RAM payload; text headers and other regions never become code bytes.
- Exact VPD/Pioneer/container recognition precedes loose RAM-content heuristics. Unrecognized files remain **Unknown**, and entropy alone never establishes flashability.
- File analysis is cancellable and limited to 128 MiB inputs. ZIP-SFX parsing validates entry boundaries, decoded sizes and CRC32, and searches executable candidates for actual firmware. PE parsing bounds directory traversal and aggregate extracted payload bytes.
- Optical identity and SPI JEDEC identity are checked again on the session used for capture. A changed identity requires fresh identification.

## Build & run

Clone the repository, then build the solution:

```powershell
git clone https://github.com/dhucul/FirmwareStudio.git
cd FirmwareStudio
dotnet build FirmwareStudio.slnx -c Debug
```

Run the GUI **as administrator** (SCSI pass-through needs elevation; the manifest forces the UAC prompt):

```powershell
src/FirmwareStudio.Wpf/bin/Debug/net10.0-windows/FirmwareStudio.exe
```

In the app: pick a drive → **Identify** (shows vendor/model/firmware/serial/bus + detected chipset and
which methods apply) → choose a method (or Auto) → **Extract firmware** → **Save dump…**. Every SCSI
command is shown in the command-log pane; the hex pane previews the dump. Saving writes `<stem>.bin`,
a `<stem>.json` metadata sidecar, and a `<stem>.log` command log. Files are staged before promotion with best-effort rollback; recovery backups are retained and reported if restoration fails. This is not a crash-atomic multi-file transaction.

### Build the installer

The helper script publishes a self-contained `win-x64` build and invokes Inno Setup 6. Keep the version
in `src/FirmwareStudio.Wpf/FirmwareStudio.Wpf.csproj` and `installer/FirmwareStudio.iss` in sync.

```powershell
.\build-installer.ps1
```

The installer is written to `installer/Output/`.

## Verification

```powershell
# Unit tests; no optical drive or administrator privileges required.
dotnet test tests/FirmwareStudio.Core.Tests -c Debug

# Elevated console self-test: struct-layout ABI, enumeration, INQUIRY, chipset, READ BUFFER walk,
# MediaTek cache sample, orchestrator + DumpWriter round-trip.
dotnet run --project tools/FirmwareStudio.Smoke

# Headless GUI executable check for native layout and drive enumeration:
FirmwareStudio.exe --smoke-scsi
```

A successful run enumerates drives, identifies them, detects the chipset, and either produces a dump or
clearly reports why the drive is unsupported (e.g. "needs a hardware programmer").

## Safety

- Strictly read-only: no `0x3B` WRITE BUFFER, no flash-write opcodes.
- Auto tries vendor methods through bounded, read-only support probes and proceeds only when the command
  returns data or explicitly reports a recognized-but-invalid field; transient drive states do not trigger
  broad follow-up sweeps. Chipset detection informs the UI but is not treated as proof of command support.
- Bounded capture windows and command timeouts. Cancellation is checked before and after each SCSI/SPI transfer; an in-flight native call may still need to finish. Closing the window cancels and waits for active work. Each SCSI CDB is announced before issue and logged with transport status on completion.
- Requires administrator (enforced by the app manifest).
