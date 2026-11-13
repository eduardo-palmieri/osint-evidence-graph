"""
EXIF metadata extraction tool.

Downloads an image from a URL and extracts EXIF metadata including:
  - GPS coordinates (latitude, longitude, altitude)
  - Camera make/model
  - Capture timestamp
  - Software used
  - Image dimensions

OSINT use cases:
  - Geolocating photos from social media or dark web
  - Identifying device used to take a photo (attribution)
  - Verifying claimed timestamps in evidence

No API key required. Uses Pillow (already installed).
Target: a URL pointing to an image (JPEG, TIFF, PNG, etc.)
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx
from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_MAX_IMAGE_BYTES = 10 * 1024 * 1024   # 10 MB safety limit


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _decode_exif(raw_exif: dict) -> dict[str, Any]:
    """Convert raw EXIF tag IDs to human-readable names."""
    decoded: dict[str, Any] = {}
    for tag_id, value in raw_exif.items():
        tag = TAGS.get(tag_id, str(tag_id))
        if isinstance(value, bytes):
            try:
                value = value.decode("utf-8", errors="ignore").strip()
            except Exception:
                value = value.hex()
        decoded[tag] = value
    return decoded


def _parse_gps(gps_info: dict) -> dict[str, float] | None:
    """Convert GPS IFD to decimal degrees latitude/longitude."""
    def to_decimal(dms, ref: str) -> float:
        deg, mins, secs = dms
        decimal = float(deg) + float(mins) / 60 + float(secs) / 3600
        if ref in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)

    try:
        gps_tags = {GPSTAGS.get(k, k): v for k, v in gps_info.items()}
        lat = to_decimal(gps_tags["GPSLatitude"], gps_tags["GPSLatitudeRef"])
        lon = to_decimal(gps_tags["GPSLongitude"], gps_tags["GPSLongitudeRef"])
        result = {"latitude": lat, "longitude": lon}
        if "GPSAltitude" in gps_tags:
            result["altitude_m"] = round(float(gps_tags["GPSAltitude"]), 1)
        return result
    except (KeyError, TypeError, ZeroDivisionError):
        return None


class EXIFTool(BaseTool):
    info = ToolInfo(
        name="exif",
        description=(
            "Downloads an image from a URL and extracts EXIF metadata: "
            "GPS coordinates, camera make/model, capture timestamp, and software. "
            "No API key required. Target must be a direct image URL."
        ),
        supported_target_types=["query"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        # Validate that target looks like a URL
        if not target.startswith(("http://", "https://")):
            return ToolResult(
                source="exif", query=target, success=False,
                errors=["Target must be a direct image URL (http:// or https://)."],
            )

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(target)
                resp.raise_for_status()
                if len(resp.content) > _MAX_IMAGE_BYTES:
                    return ToolResult(
                        source="exif", query=target, success=False,
                        errors=[f"Image too large (>{_MAX_IMAGE_BYTES//1024//1024} MB)."],
                    )
                content = resp.content
            except httpx.HTTPStatusError as exc:
                return ToolResult(
                    source="exif", query=target, success=False,
                    errors=[f"Could not fetch image: {exc.response.status_code}"],
                )
            except Exception as exc:
                return ToolResult(source="exif", query=target, success=False, errors=[str(exc)])

        try:
            import io
            img = Image.open(io.BytesIO(content))
            raw_exif = img._getexif()  # returns None if no EXIF
        except Exception as exc:
            return ToolResult(
                source="exif", query=target, success=False,
                errors=[f"Could not parse image EXIF: {exc}"],
            )

        if not raw_exif:
            return ToolResult(
                source="exif", query=target, success=True,
                hits=[],
                metadata={"note": "No EXIF data found in this image."},
            )

        decoded = _decode_exif(raw_exif)
        gps_info_raw = decoded.pop("GPSInfo", None)
        gps = _parse_gps(gps_info_raw) if gps_info_raw else None

        # Key fields
        make = decoded.get("Make", "")
        model = decoded.get("Model", "")
        software = decoded.get("Software", "")
        datetime_original = decoded.get("DateTimeOriginal", "") or decoded.get("DateTime", "")
        width = decoded.get("ExifImageWidth") or img.width
        height = decoded.get("ExifImageHeight") or img.height

        summary_parts = [
            f"EXIF data extracted from image at {target}.",
            f"Camera: {make} {model}." if make or model else None,
            f"Software: {software}." if software else None,
            f"Captured: {datetime_original}." if datetime_original else None,
            f"Dimensions: {width}x{height}." if width and height else None,
        ]

        if gps:
            lat, lon = gps["latitude"], gps["longitude"]
            alt = gps.get("altitude_m")
            maps_url = f"https://www.google.com/maps?q={lat},{lon}"
            summary_parts.append(
                f"GPS: {lat}, {lon}" + (f" alt {alt}m" if alt else "") + f". Maps: {maps_url}"
            )
        else:
            summary_parts.append("No GPS data embedded.")

        summary = " ".join(p for p in summary_parts if p)

        hit = EvidenceHit(
            entity=target,
            entity_type="image_metadata",
            title=f"EXIF: {make} {model}".strip() or "EXIF data",
            summary=summary,
            confidence=0.95,
            source_url=f"https://www.google.com/maps?q={gps['latitude']},{gps['longitude']}"
                       if gps else None,
            timestamp=datetime_original or _utc_now(),
            raw={**decoded, "gps_parsed": gps},
        )

        return ToolResult(
            source="exif",
            query=target,
            success=True,
            hits=[hit],
            metadata={
                "has_gps": gps is not None,
                "gps": gps,
                "camera": f"{make} {model}".strip(),
                "datetime_original": datetime_original,
            },
        )
