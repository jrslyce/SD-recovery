# SD Recovery

Read-only GoPro / microSD recovery helper for macOS.

This tool is for cards that macOS can see as a disk but cannot mount normally, including cases where macOS says the card needs to be initialized. Do **not** initialize, erase, repair, or reuse the card before recovery.

## What It Does

- Lists external physical disks.
- Makes a raw disk image when you have enough destination space.
- Scans a raw image or raw disk device read-only.
- Carves recoverable `.jpg`, `.png`, `.mp4`, `.mov`, `.heic`, `.avif`, and optional TIFF/DNG/GPR-style RAW candidates.
- Writes recovered files to extension folders.
- Resumes without overwriting existing `recovered_*_offset_...` files.
- Refuses stale `/Volumes/...` paths when the external drive is not actually mounted.
- Supports memory guards for long scans on 16 GB Macs.

## Find the Card

```bash
python3 recover_sd.py list-disks
```

Use the whole disk, such as `/dev/disk4`, not a partition like `/dev/disk4s1`.

## Safest Workflow: Image First

If you have enough free space on a healthy drive:

```bash
sudo python3 recover_sd.py image \
  --disk /dev/disk4 \
  --output "/Volumes/RecoveryDrive/gopro_sd.img" \
  --yes
```

Then recover from the image:

```bash
python3 recover_sd.py scan \
  --image "/Volumes/RecoveryDrive/gopro_sd.img" \
  --out "/Volumes/RecoveryDrive/gopro_recovered"
```

## Direct Read-Only Recovery

If you do not have enough space for a full image, scan the raw device and write recovered files to an external drive:

```bash
caffeinate -dimsu sudo python3 recover_sd.py scan \
  --image /dev/rdisk4 \
  --out "/Volumes/RecoveryDrive/gopro_recovered" \
  --chunk-mb 1 \
  --gc-every 1 \
  --restart-every-gb 1 \
  --max-rss-mb 1500
```

For GoPro videos/photos, start without `--include-raw`. After videos and photos are recovered, you can do a separate RAW/GPR pass:

```bash
caffeinate -dimsu sudo python3 recover_sd.py scan \
  --image /dev/rdisk4 \
  --out "/Volumes/RecoveryDrive/gopro_recovered_raw" \
  --include-raw \
  --chunk-mb 1 \
  --gc-every 1 \
  --restart-every-gb 1 \
  --max-rss-mb 1500
```

## Resume From an Offset

If a scan stopped around 60 GiB:

```bash
caffeinate -dimsu sudo python3 recover_sd.py scan \
  --image /dev/rdisk4 \
  --out "/Volumes/RecoveryDrive/gopro_recovered" \
  --start-offset 64424509440 \
  --chunk-mb 1 \
  --gc-every 1 \
  --restart-every-gb 1 \
  --max-rss-mb 1500
```

The scanner skips already recovered files whose filenames include the same byte offset.

## Reports

The scanner writes:

- `recovery-report.json`: summary of the latest run.
- `recovery-results.jsonl`: append-only per-file records written as files are recovered.

## Notes

- The tool is read-only with respect to the source card/device.
- Never target `/dev/disk0` or `/dev/rdisk0`; that is usually the Mac internal drive.
- If an external destination disconnects, remount it and use the current `/Volumes/...` name before resuming.
- If macOS memory pressure rises, lower `--max-rss-mb` or restart from a recent offset.
