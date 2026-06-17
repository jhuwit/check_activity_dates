from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta
from gzip import BadGzipFile, decompress
from math import ceil
from urllib.parse import parse_qsl, unquote_plus
from struct import unpack_from
from zipfile import BadZipFile, ZipFile
from io import BytesIO


SECTOR_SIZE = 512


def _clean_text(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    text = "".join(ch if ch == "\n" or ch == "\t" or 32 <= ord(ch) < 127 else "." for ch in text)
    return text.strip(".\x00 ")


def _printable_tail(raw: bytes) -> str:
    start = 0
    while start < len(raw) and not (32 <= raw[start] < 127):
        start += 1
    return _clean_text(raw[start:]).strip()


def _hex_ascii(raw: bytes, width: int = 16) -> str:
    lines = []
    for offset in range(0, len(raw), width):
        chunk = raw[offset : offset + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset:04x}  {hex_part:<{width * 3}}  {ascii_part}")
    return "\n".join(lines)


def _decode_om_datetime(value: int) -> datetime | None:
    if value in (0, 0xFFFFFFFF):
        return None

    try:
        year = 2000 + ((value >> 26) & 0x3F)
        month = (value >> 22) & 0x0F
        day = (value >> 17) & 0x1F
        hour = (value >> 12) & 0x1F
        minute = (value >> 6) & 0x3F
        second = value & 0x3F
        if not 2000 <= year <= 2063:
            return None
        return datetime(year, month, day, hour, minute, second)
    except ValueError:
        return None


def _duration_label(start: datetime | None, end: datetime | None) -> str | None:
    if not start or not end or end < start:
        return None

    delta = end - start
    days = delta.days
    hours, remainder = divmod(delta.seconds, 3600)
    minutes, _ = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _format_hz(value: float) -> str:
    if value.is_integer():
        return f"{int(value)} Hz"
    return f"{value:.2f} Hz"


def _infer_rate(sample_rate: int) -> float | None:
    """Best-effort Axivity CWA rate hint from the AX sample-rate field."""
    if sample_rate == 0:
        return None
    if 1 <= sample_rate <= 4000:
        return float(sample_rate)
    if sample_rate <= 15:
        return float(3200 >> (15 - sample_rate))
    if 16 <= sample_rate <= 31:
        return round(3200 / (1 << (31 - sample_rate)), 3)
    return None


def _parse_cwa_metadata(block: bytes, metadata_block_count: int) -> tuple[list[dict], str]:
    fields = [
        {"section": "CWA metadata", "label": "Block ID", "value": block[:2].decode("latin-1", errors="replace")},
        {"section": "CWA metadata", "label": "Metadata packet length", "value": str(unpack_from("<H", block, 2)[0])},
        {"section": "CWA metadata", "label": "Metadata sectors", "value": str(metadata_block_count)},
        {"section": "CWA metadata", "label": "Device ID", "value": str(unpack_from("<H", block, 4)[0])},
        {"section": "CWA metadata", "label": "Session ID", "value": str(unpack_from("<I", block, 6)[0])},
    ]

    annotation = _printable_tail(block[64:])
    if annotation:
        fields.append({"section": "CWA annotation", "label": "Raw annotation", "value": annotation})
        for key, value in parse_qsl(annotation, keep_blank_values=True):
            fields.append({
                "section": "CWA annotation",
                "label": unquote_plus(key),
                "value": unquote_plus(value),
            })

    return fields, annotation


def _net_ticks_to_datetime(value: str) -> datetime | None:
    try:
        ticks = int(value)
    except ValueError:
        return None
    if ticks <= 0:
        return None
    try:
        return datetime(1, 1, 1) + timedelta(microseconds=ticks / 10)
    except OverflowError:
        return None


def _samples_by_day_from_range(start: datetime | None, end: datetime | None, sample_rate: float | None) -> list[dict]:
    if not start or not end or not sample_rate or end <= start:
        return []

    rows = []
    current = start
    while current < end:
        next_midnight = datetime.combine(current.date() + timedelta(days=1), datetime.min.time())
        segment_end = min(end, next_midnight)
        seconds = (segment_end - current).total_seconds()
        rows.append({
            "date": current.date().isoformat(),
            "samples": round(seconds * sample_rate),
            "blocks": "estimated",
        })
        current = segment_end
    return rows


def _parse_gt3x_info(text: str) -> tuple[list[dict], dict[str, datetime]]:
    fields = []
    datetimes = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        converted = _net_ticks_to_datetime(value)
        if converted and ("date" in key.lower() or "time" in key.lower()):
            datetimes[key] = converted
            value = f"{converted.isoformat(sep=' ')} ({value} ticks)"
        elif value == "0" and ("date" in key.lower() or "time" in key.lower()):
            value = "Not set (0 ticks)"
        fields.append({"section": "GT3X info.txt", "label": key, "value": value})
    return fields, datetimes


def _analyze_cwa(file_name: str, data: bytes) -> dict:
    warnings = []
    header_blocks = []
    times = []
    samples_by_day: Counter[str] = Counter()
    blocks_by_day: Counter[str] = Counter()
    estimated_samples = 0
    data_blocks = 0
    unknown_blocks = Counter()
    metadata_sector_count = 0
    header_fields = []

    if len(data) < SECTOR_SIZE:
        warnings.append("File is smaller than one 512-byte CWA sector.")

    block_count = len(data) // SECTOR_SIZE
    remainder = len(data) % SECTOR_SIZE
    if remainder:
        warnings.append(f"File has {remainder} trailing bytes after complete 512-byte sectors.")

    block_index = 0
    while block_index < block_count:
        offset = block_index * SECTOR_SIZE
        block = data[offset : offset + SECTOR_SIZE]
        block_id = block[:2].decode("latin-1", errors="replace")

        if block_id == "MD":
            header_blocks.append(block)
            packet_length = unpack_from("<H", block, 2)[0]
            metadata_sectors = max(1, ceil((packet_length + 4) / SECTOR_SIZE))
            metadata_sector_count += metadata_sectors
            header_fields, _ = _parse_cwa_metadata(block, metadata_sectors)
            block_index += metadata_sectors
            continue

        if block_id != "AX":
            unknown_blocks[block_id] += 1
            block_index += 1
            continue

        data_blocks += 1
        try:
            timestamp_raw = unpack_from("<I", block, 14)[0]
            timestamp = _decode_om_datetime(timestamp_raw)
            sample_count = unpack_from("<H", block, 28)[0]
        except Exception:
            warnings.append(f"Could not decode AX block at sector {block_index}.")
            block_index += 1
            continue

        if sample_count:
            estimated_samples += sample_count
        if timestamp:
            times.append(timestamp)
            day = timestamp.date().isoformat()
            samples_by_day[day] += sample_count
            blocks_by_day[day] += 1
        block_index += 1

    if not header_blocks:
        warnings.append("No CWA metadata block with ID 'MD' was found.")
        first_block = data[: min(len(data), SECTOR_SIZE)]
    else:
        first_block = header_blocks[0]

    if not data_blocks:
        warnings.append("No CWA data blocks with ID 'AX' were found.")
    if unknown_blocks:
        common = ", ".join(f"{key!r}: {count}" for key, count in unknown_blocks.most_common(5))
        warnings.append(f"Non-AX/MD block IDs were seen: {common}.")

    min_time = min(times) if times else None
    max_time = max(times) if times else None
    if min_time and max_time and max_time < min_time:
        warnings.append("Decoded end time is before decoded start time.")
    sample_rate_hints = []
    if min_time and max_time and estimated_samples:
        seconds = (max_time - min_time).total_seconds()
        if seconds > 0:
            estimated_rate = estimated_samples / seconds
            sample_rate_hints.append(f"{_format_hz(estimated_rate)} estimated from samples/time span")
        else:
            estimated_rate = None
    else:
        estimated_rate = None

    sample_rows = [
        {
            "date": day,
            "samples": samples_by_day[day],
            "blocks": blocks_by_day[day],
        }
        for day in sorted(samples_by_day)
    ]

    header_text_parts = []
    if header_blocks:
        header_text_parts.append("CWA metadata fields:")
        for field in header_fields:
            header_text_parts.append(f"{field['label']}: {field['value']}")
        header_text_parts.append("")
    header_text_parts.append("First 512-byte sector hex/ascii preview:")
    header_text_parts.append(_hex_ascii(first_block))

    return {
        "summary": {
            "file_name": file_name,
            "file_type": "Axivity CWA",
            "file_size": len(data),
            "blocks_scanned": block_count,
            "metadata_sectors": metadata_sector_count,
            "data_blocks": data_blocks,
            "estimated_samples": estimated_samples,
            "sample_rate": _format_hz(estimated_rate) if estimated_rate else None,
            "sample_rate_hints": sample_rate_hints,
            "min_time": min_time.isoformat(sep=" ") if min_time else None,
            "max_time": max_time.isoformat(sep=" ") if max_time else None,
            "duration": _duration_label(min_time, max_time),
        },
        "samples_by_day": sample_rows,
        "header_fields": header_fields,
        "header_text": "\n".join(header_text_parts),
        "warnings": warnings,
    }


def _analyze_gt3x(file_name: str, data: bytes) -> dict:
    warnings = [
        "GT3X sample counts are estimated from header times and sample rate; log.bin is not decoded in this browser build."
    ]
    header_text = "No GT3X archive contents could be read."
    header_fields = []
    header_datetimes = {}
    try:
        with ZipFile(BytesIO(data)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            rows = [
                f"{info.filename}\t{info.file_size} bytes"
                for info in sorted(infos, key=lambda item: item.filename)
            ]
            likely_metadata = [
                name for name in names
                if name.lower().endswith((".txt", ".csv", ".json", ".info"))
                or "info" in name.lower()
                or "log" in name.lower()
            ]
            header_text = "GT3X archive contents:\n" + "\n".join(rows)
            if likely_metadata:
                header_text += "\n\nLikely metadata files:\n" + "\n".join(likely_metadata)
            if "info.txt" in names:
                info_text = archive.read("info.txt").decode("utf-8", errors="replace")
                header_fields, header_datetimes = _parse_gt3x_info(info_text)
                header_text += "\n\nParsed info.txt:\n"
                header_text += "\n".join(f"{field['label']}: {field['value']}" for field in header_fields)
    except BadZipFile:
        warnings.append("The file extension suggests GT3X, but the file is not a readable ZIP archive.")

    header_lookup = {field["label"]: field["value"] for field in header_fields}
    start_time = header_datetimes.get("Start Date")
    end_label = header_lookup.get("Stop Date")
    if not header_datetimes.get("Stop Date"):
        end_label = header_lookup.get("Last Sample Time")
    end_time = header_datetimes.get("Stop Date") or header_datetimes.get("Last Sample Time")
    sample_rate_value = None
    try:
        sample_rate_value = float(header_lookup["Sample Rate"])
    except (KeyError, TypeError, ValueError):
        sample_rate_value = None
    sample_rate = _format_hz(sample_rate_value) if sample_rate_value else None
    sample_rows = _samples_by_day_from_range(start_time, end_time, sample_rate_value)
    estimated_samples = sum(row["samples"] for row in sample_rows) if sample_rows else None
    return {
        "summary": {
            "file_name": file_name,
            "file_type": "ActiGraph GT3X",
            "file_size": len(data),
            "blocks_scanned": None,
            "data_blocks": None,
            "estimated_samples": estimated_samples,
            "sample_rate": sample_rate,
            "sample_rate_hints": [sample_rate] if sample_rate else [],
            "min_time": header_lookup.get("Start Date"),
            "max_time": end_label,
            "duration": _duration_label(start_time, end_time),
        },
        "samples_by_day": sample_rows,
        "header_fields": header_fields,
        "header_text": header_text,
        "warnings": warnings,
    }


def _strip_gz_suffix(file_name: str) -> str:
    if file_name.lower().endswith(".gz"):
        return file_name[:-3]
    return file_name


def _add_upload_metadata(result: dict, uploaded_size: int, was_gzip: bool) -> dict:
    result["summary"]["uploaded_file_size"] = uploaded_size
    result["summary"]["compression"] = "gzip" if was_gzip else "none"
    if was_gzip:
        result["warnings"].insert(0, "Input was gzip-compressed and decompressed locally in the browser.")
    return result


def analyze_file(file_name: str, data) -> dict:
    raw = bytes(data)
    uploaded_size = len(raw)
    lower_name = file_name.lower()
    was_gzip = lower_name.endswith(".gz") or raw.startswith(b"\x1f\x8b")

    if was_gzip:
        try:
            raw = decompress(raw)
        except (BadGzipFile, EOFError, OSError) as error:
            return {
                "summary": {
                    "file_name": file_name,
                    "file_type": "gzip-compressed activity file",
                    "file_size": len(raw),
                    "uploaded_file_size": uploaded_size,
                    "compression": "gzip",
                    "blocks_scanned": None,
                    "data_blocks": None,
                    "estimated_samples": None,
                    "sample_rate": None,
                    "sample_rate_hints": [],
                    "min_time": None,
                    "max_time": None,
                    "duration": None,
                },
                "samples_by_day": [],
                "header_fields": [],
                "header_text": "The uploaded file looked gzip-compressed, but it could not be decompressed.",
                "warnings": [f"Gzip decompression failed: {error}"],
            }
        lower_name = _strip_gz_suffix(lower_name)

    if lower_name.endswith((".gt3x", ".zip")):
        return _add_upload_metadata(_analyze_gt3x(file_name, raw), uploaded_size, was_gzip)
    return _add_upload_metadata(_analyze_cwa(file_name, raw), uploaded_size, was_gzip)
