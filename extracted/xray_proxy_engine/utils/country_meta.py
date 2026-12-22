from __future__ import annotations

import base64
import re
from urllib.parse import urlsplit, urlunsplit

from utils import json_compat as orjson

from parsers.normalizer import safe_b64decode_text

# جدول کامل کدهای دوحرفی ISO 3166-1 alpha-2 به نام کامل انگلیسی کشور (بدون وابستگی خارجی)
COUNTRY_NAMES: dict[str, str] = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan",
    "AG": "Antigua and Barbuda", "AI": "Anguilla", "AL": "Albania",
    "AM": "Armenia", "AO": "Angola", "AQ": "Antarctica", "AR": "Argentina",
    "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba",
    "AX": "Aland Islands", "AZ": "Azerbaijan", "BA": "Bosnia and Herzegovina",
    "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso",
    "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi", "BJ": "Benin",
    "BL": "Saint Barthelemy", "BM": "Bermuda", "BN": "Brunei", "BO": "Bolivia",
    "BQ": "Caribbean Netherlands", "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan",
    "BV": "Bouvet Island", "BW": "Botswana", "BY": "Belarus", "BZ": "Belize",
    "CA": "Canada", "CC": "Cocos Islands", "CD": "DR Congo",
    "CF": "Central African Republic", "CG": "Republic of the Congo",
    "CH": "Switzerland", "CI": "Ivory Coast", "CK": "Cook Islands", "CL": "Chile",
    "CM": "Cameroon", "CN": "China", "CO": "Colombia", "CR": "Costa Rica",
    "CU": "Cuba", "CV": "Cape Verde", "CW": "Curacao", "CX": "Christmas Island",
    "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria",
    "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "EH": "Western Sahara",
    "ER": "Eritrea", "ES": "Spain", "ET": "Ethiopia", "EU": "Europe",
    "FI": "Finland", "FJ": "Fiji", "FK": "Falkland Islands", "FM": "Micronesia",
    "FO": "Faroe Islands", "FR": "France", "GA": "Gabon", "GB": "United Kingdom",
    "GD": "Grenada", "GE": "Georgia", "GF": "French Guiana", "GG": "Guernsey",
    "GH": "Ghana", "GI": "Gibraltar", "GL": "Greenland", "GM": "Gambia",
    "GN": "Guinea", "GP": "Guadeloupe", "GQ": "Equatorial Guinea", "GR": "Greece",
    "GS": "South Georgia", "GT": "Guatemala", "GU": "Guam", "GW": "Guinea-Bissau",
    "GY": "Guyana", "HK": "Hong Kong", "HM": "Heard Island", "HN": "Honduras",
    "HR": "Croatia", "HT": "Haiti", "HU": "Hungary", "ID": "Indonesia",
    "IE": "Ireland", "IL": "Israel", "IM": "Isle of Man", "IN": "India",
    "IO": "British Indian Ocean Territory", "IQ": "Iraq", "IR": "Iran",
    "IS": "Iceland", "IT": "Italy", "JE": "Jersey", "JM": "Jamaica",
    "JO": "Jordan", "JP": "Japan", "KE": "Kenya", "KG": "Kyrgyzstan",
    "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KY": "Cayman Islands", "KZ": "Kazakhstan", "LA": "Laos",
    "LB": "Lebanon", "LC": "Saint Lucia", "LI": "Liechtenstein", "LK": "Sri Lanka",
    "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania", "LU": "Luxembourg",
    "LV": "Latvia", "LY": "Libya", "MA": "Morocco", "MC": "Monaco",
    "MD": "Moldova", "ME": "Montenegro", "MF": "Saint Martin", "MG": "Madagascar",
    "MH": "Marshall Islands", "MK": "North Macedonia", "ML": "Mali",
    "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao",
    "MP": "Northern Mariana Islands", "MQ": "Martinique", "MR": "Mauritania",
    "MS": "Montserrat", "MT": "Malta", "MU": "Mauritius", "MV": "Maldives",
    "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique",
    "NA": "Namibia", "NC": "New Caledonia", "NE": "Niger", "NF": "Norfolk Island",
    "NG": "Nigeria", "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway",
    "NP": "Nepal", "NR": "Nauru", "NU": "Niue", "NZ": "New Zealand",
    "OM": "Oman", "PA": "Panama", "PE": "Peru", "PF": "French Polynesia",
    "PG": "Papua New Guinea", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn", "PR": "Puerto Rico",
    "PS": "Palestine", "PT": "Portugal", "PW": "Palau", "PY": "Paraguay",
    "QA": "Qatar", "RE": "Reunion", "RO": "Romania", "RS": "Serbia",
    "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands",
    "SC": "Seychelles", "SD": "Sudan", "SE": "Sweden", "SG": "Singapore",
    "SH": "Saint Helena", "SI": "Slovenia", "SJ": "Svalbard and Jan Mayen",
    "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino", "SN": "Senegal",
    "SO": "Somalia", "SR": "Suriname", "SS": "South Sudan",
    "ST": "Sao Tome and Principe", "SV": "El Salvador", "SX": "Sint Maarten",
    "SY": "Syria", "SZ": "Eswatini", "T1": "Tor Network",
    "TC": "Turks and Caicos Islands", "TD": "Chad",
    "TF": "French Southern Territories", "TG": "Togo", "TH": "Thailand",
    "TJ": "Tajikistan", "TK": "Tokelau", "TL": "Timor-Leste", "TM": "Turkmenistan",
    "TN": "Tunisia", "TO": "Tonga", "TR": "Turkey", "TT": "Trinidad and Tobago",
    "TV": "Tuvalu", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine",
    "UG": "Uganda", "UK": "United Kingdom",
    "UM": "United States Minor Outlying Islands", "US": "United States",
    "UY": "Uruguay", "UZ": "Uzbekistan", "VA": "Vatican City",
    "VC": "Saint Vincent and the Grenadines", "VE": "Venezuela",
    "VG": "British Virgin Islands", "VI": "U.S. Virgin Islands", "VN": "Vietnam",
    "VU": "Vanuatu", "WF": "Wallis and Futuna", "WS": "Samoa", "XK": "Kosovo",
    "YE": "Yemen", "YT": "Mayotte", "ZA": "South Africa", "ZM": "Zambia",
    "ZW": "Zimbabwe",
}

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def normalize_country_code(code: str | None) -> str:
    if not code:
        return ""
    c = code.strip().upper()
    if c == "UK":
        return "GB"
    return c


def is_valid_country_code(code: str | None) -> bool:
    """اعتبارسنجی کد کشور دوحرفی ISO-2 (حذف XX و مقادیر نامعتبر)."""
    c = (code or "").strip().upper()
    return len(c) == 2 and c.isascii() and c.isalpha() and c != "XX"


def country_code_to_flag(code: str | None) -> str:
    """تبدیل کد دوحرفی کشور (ISO alpha-2) به ایموجی پرچم یونیکد (مثل DE -> 🇩🇪)."""
    c = normalize_country_code(code)
    if len(c) == 2 and c.isascii() and c.isalpha() and c != "XX":
        return chr(0x1F1E6 + ord(c[0]) - ord("A")) + chr(0x1F1E6 + ord(c[1]) - ord("A"))
    return "🌐"


def get_country_full_name(code: str | None) -> str:
    """دریافت نام کامل انگلیسی کشور از کد دوحرفی (مثل DE -> Germany)."""
    c = normalize_country_code(code)
    if not c or c == "XX":
        return "Unknown"
    return COUNTRY_NAMES.get(c, c)


def format_remark_with_country(original_remark: str | None, country_code: str | None) -> str:
    """
    افزودن «ایموجی پرچم + نام کامل کشور» به ابتدای remark پراکسی سالم:
    - مثال: ("Server-01", "DE") -> "🇩🇪 Germany | Server-01"
    - مثال: ("", "NL") -> "🇳🇱 Netherlands"
    - بدون تکرار در صورت وجود پیشوند یا پرچم همسان در ابتدای remark اصلی.
    """
    flag = country_code_to_flag(country_code)
    full_name = get_country_full_name(country_code)
    prefix = f"{flag} {full_name}"

    orig = _CTRL_RE.sub(" ", (original_remark or "")).strip()
    if not orig:
        return prefix

    # جلوگیری از افزودن تکراری اگر از قبل همین پیشوند وجود داشت
    if orig.startswith(prefix):
        return orig[:256]

    # اگر remark اصلی خودش با همان پرچم شروع شده بود (مثلاً "🇩🇪 FastNode")، پرچم تکراری را حذف کن
    cleaned_orig = orig
    if cleaned_orig.startswith(flag):
        cleaned_orig = cleaned_orig[len(flag) :].lstrip(" |-_:")
    # همچنین اگر بعد از پرچم، خود نام کشور هم تکرار شده بود، آن را پاک کن
    if cleaned_orig.lower().startswith(full_name.lower()):
        rest = cleaned_orig[len(full_name) :]
        if not rest or rest[0] in " |-_:":
            cleaned_orig = rest.lstrip(" |-_:")

    if not cleaned_orig:
        return prefix
    return f"{prefix} | {cleaned_orig}"[:256]


def _sanitize_fragment(remark: str) -> str:
    """پاک‌سازی کاراکترهای شکننده URI (# و کنترل‌کاراکترها) با حفظ خوانایی UTF-8 و ایموجی."""
    cleaned = _CTRL_RE.sub(" ", remark).strip()
    return cleaned.replace("#", "%23")


def apply_remark_to_uri(uri: str, new_remark: str) -> str:
    """
    اعمال remark جدید روی لینک پراکسی (پشتیبانی کامل از VMess Base64 JSON و تمام URIهای استاندارد):
    - برای vmess://eyJ... فیلد JSON "ps" به‌روزرسانی می‌شود.
    - برای vless/trojan/ss/hysteria2/tuic/anytls/wireguard/socks/http بخش #fragment جایگزین می‌شود.
    """
    if not uri or not new_remark:
        return uri

    low = uri.lower()
    if low.startswith("vmess://"):
        body = uri[8:].strip()
        if "@" not in body or body.startswith("ey"):
            b64_part, _, _ = body.partition("#")
            try:
                data = orjson.loads(safe_b64decode_text(b64_part))
                if isinstance(data, dict):
                    data["ps"] = new_remark
                    encoded = base64.b64encode(orjson.dumps(data)).decode("ascii")
                    return f"vmess://{encoded}"
            except Exception:
                pass

    safe_frag = _sanitize_fragment(new_remark)
    try:
        parsed = urlsplit(uri)
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, safe_frag))
    except Exception:
        base_part, _, _ = uri.partition("#")
        return f"{base_part}#{safe_frag}"
