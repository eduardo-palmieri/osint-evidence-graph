"""
Phone number investigation tool.

Uses the `phonenumbers` library (local processing, no API key, no network calls)
to parse and enrich any phone number:

  - Country and region
  - Carrier / network operator
  - Line type (mobile, fixed, VoIP, toll-free, etc.)
  - Number validity and formatting
  - Timezone(s) associated with the number

Also generates OSINT search dorks to find more information about the number online.

Input format: international E.164 (+1-555-867-5309) or local with context.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import phonenumbers
from phonenumbers import carrier, geocoder, timezone as pn_timezone
from phonenumbers.phonenumberutil import NumberParseException

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_LINE_TYPES = {
    phonenumbers.PhoneNumberType.MOBILE:          "Mobile",
    phonenumbers.PhoneNumberType.FIXED_LINE:       "Fixed Line",
    phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed or Mobile",
    phonenumbers.PhoneNumberType.TOLL_FREE:        "Toll-Free",
    phonenumbers.PhoneNumberType.PREMIUM_RATE:     "Premium Rate",
    phonenumbers.PhoneNumberType.SHARED_COST:      "Shared Cost",
    phonenumbers.PhoneNumberType.VOIP:             "VoIP",
    phonenumbers.PhoneNumberType.PERSONAL_NUMBER:  "Personal",
    phonenumbers.PhoneNumberType.PAGER:            "Pager",
    phonenumbers.PhoneNumberType.UAN:              "UAN",
    phonenumbers.PhoneNumberType.UNKNOWN:          "Unknown",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _search_dorks(e164: str, local: str) -> list[str]:
    """Return useful search queries to find the number online."""
    clean = e164.replace("+", "").replace(" ", "")
    return [
        f'"{e164}"',
        f'"{local}"',
        f'site:truecaller.com "{e164}"',
        f'site:whitepages.com "{local}"',
        f'site:spokeo.com "{local}"',
        f'"{clean}" -site:phonebook.com',
    ]


class PhoneTool(BaseTool):
    info = ToolInfo(
        name="phone",
        description=(
            "Parses and investigates a phone number using local processing (no API key). "
            "Returns country, carrier, line type, timezone, and OSINT search dorks. "
            "Input: any phone number format, ideally with country code (+1...)."
        ),
        supported_target_types=["phone", "query"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "phone",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        # Try to parse; if no country code provided, attempt with US as default
        parsed = None
        for default_region in (None, "US", "GB"):
            try:
                parsed = phonenumbers.parse(target, default_region)
                break
            except NumberParseException:
                continue

        if parsed is None:
            return ToolResult(
                source="phone", query=target, success=False,
                errors=[
                    f"Could not parse {target!r} as a phone number. "
                    "Include the country code, e.g. +1-555-867-5309."
                ],
            )

        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)

        if not is_possible:
            return ToolResult(
                source="phone", query=target, success=False,
                errors=[f"{target!r} is not a possible phone number."],
            )

        # Format
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)

        # Enrichment
        country_code = parsed.country_code
        region = phonenumbers.region_code_for_number(parsed)
        geo = geocoder.description_for_number(parsed, "en")
        carrier_name = carrier.name_for_number(parsed, "en")
        timezones = list(pn_timezone.time_zones_for_number(parsed))
        line_type = _LINE_TYPES.get(phonenumbers.number_type(parsed), "Unknown")

        dorks = _search_dorks(e164, national)

        summary_parts = [
            f"Phone number: {international}.",
            f"Valid: {'yes' if is_valid else 'possible but unverified'}.",
            f"Country: {geo} (region code: {region}, dial code: +{country_code})." if geo else
            f"Country code: +{country_code} ({region}).",
            f"Line type: {line_type}.",
            f"Carrier: {carrier_name}." if carrier_name else None,
            f"Timezone(s): {', '.join(timezones)}." if timezones else None,
            f"OSINT dorks: {'; '.join(dorks[:3])}.",
        ]
        summary = " ".join(p for p in summary_parts if p)

        hit = EvidenceHit(
            entity=e164,
            entity_type="phone_number",
            title=international,
            summary=summary,
            confidence=0.95 if is_valid else 0.60,
            source_url=f"https://www.truecaller.com/search/{region}/{national.replace(' ', '')}",
            timestamp=_utc_now(),
            raw={
                "e164": e164,
                "international": international,
                "national": national,
                "country_code": country_code,
                "region": region,
                "location": geo,
                "carrier": carrier_name,
                "line_type": line_type,
                "timezones": timezones,
                "is_valid": is_valid,
                "search_dorks": dorks,
            },
        )

        return ToolResult(
            source="phone",
            query=target,
            success=True,
            hits=[hit],
            metadata={
                "e164": e164,
                "country": geo,
                "carrier": carrier_name,
                "line_type": line_type,
                "is_valid": is_valid,
            },
        )
