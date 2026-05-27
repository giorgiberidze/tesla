# Tesla Map Georgia Patch

Add Georgia (country) routing to Tesla's EU and NA map files.

## Overview

Tesla uses [Valhalla](https://github.com/valhalla/valhalla) as its routing engine (`VE-3.0.0`). Map tiles are stored in a squashfs filesystem on the car's eMMC (LVM volume `amap`). This project patches Valhalla `.gph` tiles built from OpenStreetMap data and injects them into Tesla's map squashfs.

## Map formats

| Region | Version string | Dataset ID |
|--------|---------------|------------|
| EU | `EU-25.2-15162\x00\x00\x00` | `0x0008fe770000000f` |
| NA | `NA-24.8-14924\x00\x00\x00` | `0x0008ff7f0000000d` |

Tile format (Valhalla `.gph`):
- Bytes 0–7: `graphid` (tile ID + level)
- Bytes 8–23: version string (16 bytes, null-padded)
- Bytes 24–31: dataset ID (uint64 little-endian)

## Structure

```
georgia-map/
  patch_tiles.py          # Patch tiles with EU header
  patch_tiles_na.py       # Patch tiles with NA header
  inject_into_map.py      # Inject tiles into EU .map squashfs file
  inject_into_na_amap.py  # Inject tiles directly into NA amap LVM volume
  valhalla.json           # Valhalla build config for Georgia

server.js                 # Simple HTTP server for serving map to car
patch_s19.py              # S19 record patcher utility
s19_to_ascii.py           # S19 to ASCII converter
```

## Requirements

```bash
pip install zstandard
sudo apt install squashfs-tools valhalla-bin
```

## Usage

### EU map (.map file)

```bash
# 1. Build Georgia tiles with Valhalla
valhalla_build_tiles -c georgia-map/valhalla.json georgia.osm.pbf

# 2. Patch tile headers to match Tesla EU format
python3 georgia-map/patch_tiles.py

# 3. Inject into EU map squashfs
python3 georgia-map/inject_into_map.py
# Output: EU-2025.2-15162-GE.map
```

### NA map (direct eMMC LVM)

```bash
# 1. Build Georgia tiles with Valhalla
valhalla_build_tiles -c georgia-map/valhalla.json georgia.osm.pbf

# 2. Patch tile headers to match Tesla NA format
python3 georgia-map/patch_tiles_na.py

# 3. Inject into amap LVM volume (requires root, LVM activated from eMMC image)
sudo python3 georgia-map/inject_into_na_amap.py
```

## Map squashfs format

Tesla's `.map` files are squashfs images with these settings:
```
mksquashfs <dir> output.map -comp gzip -noDataCompression -mkfs-time <original_timestamp> -noappend
```

Internal structure:
```
COUNTRIES        # Two-letter country codes, one per line
VERSION          # Map version string
NAVENGINE        # Always "TeslaMaps"
FILESYNC.VERSION # Same as VERSION
MD5SUM-ALL       # MD5 hash of every file (verified by car at runtime)
tm/EU/valhalla/  # Tile directory: 0/, 1/, 2/ (hierarchy levels)
```

## Notes

- The car verifies `MD5SUM-ALL` at runtime — must be regenerated after adding tiles
- Map files have a 64-byte ECDSA/Ed25519 signature appended after the squashfs
- The `compatibility-check` script has been disabled since firmware 2022.28
- NA map is stored as raw squashfs on `/dev/ivg/amap` (LVM logical volume)
- EU map is delivered as a `.map` file via USB or OTA
