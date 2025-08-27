import sys
import os
import csv
import json
import re
import ipaddress

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
UPI_RE = re.compile(r"\b[\w.\-]{2,}@[A-Za-z]{2,}\b")
PASSPORT_RE = re.compile(r"\b[A-Z][0-9]{7}\b")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.|$)){4}\b")
PIN_RE = re.compile(r"\b[1-9][0-9]{5}\b")
AADHAR_DIGITS = 12

def normalize_digits(s):
    return re.sub(r"\D", "", str(s))

def has_10_digit_phone(val):
    if not isinstance(val, str):
        val = str(val)
    digits = normalize_digits(val)
    return len(digits) == 10

def has_aadhar(val):
    digits = normalize_digits(val)
    return len(digits) == AADHAR_DIGITS

def has_passport(val):
    return bool(PASSPORT_RE.search(str(val) or ""))

def has_upi(val):
    return bool(UPI_RE.search(str(val) or ""))

def has_email(val):
    return bool(EMAIL_RE.search(str(val) or ""))

def has_ip(val):
    s = str(val) or ""
    for m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
        try:
            ipaddress.ip_address(m)
            return True
        except Exception:
            continue
    return False

def looks_like_full_name(val):
    if not isinstance(val, str):
        return False
    parts = [p for p in re.split(r"[\s,]+", val.strip()) if p]
    alpha_parts = [p for p in parts if re.search(r"[A-Za-z]", p)]
    return len(alpha_parts) >= 2

def has_physical_address(record):
    addr = str(record.get("address", "") or "")
    city = str(record.get("city", "") or "")
    state = str(record.get("state", "") or "")
    pin_code = str(record.get("pin_code", "") or "")
    if addr:
        if PIN_RE.search(addr) or PIN_RE.search(pin_code) or (city and state):
            return True
    if city and PIN_RE.search(pin_code):
        return True
    return False

def mask_digits_keep_edges(val, total_digits, keep_start=2, keep_end=2):
    s = str(val)
    digits_only = normalize_digits(s)
    if len(digits_only) != total_digits:
        return s
    masked_digits = digits_only[:keep_start] + ("X" * max(0, total_digits - keep_start - keep_end)) + digits_only[-keep_end:]
    return masked_digits

def mask_phone(val):
    return mask_digits_keep_edges(val, total_digits=10, keep_start=2, keep_end=2)

def mask_aadhar(val):
    s = normalize_digits(val)
    if len(s) != 12:
        return str(val)
    return s[:4] + "XXXX" + "XX" + s[-2:]

def mask_passport(val):
    s = str(val)
    m = PASSPORT_RE.search(s)
    if not m:
        return s
    tok = m.group(0)
    masked = tok[0] + "XXXXX" + tok[-2:]
    return s.replace(tok, masked, 1)

def mask_name(val):
    if not isinstance(val, str):
        return val
    words = [w for w in val.strip().split() if w]
    out = []
    for w in words:
        if len(w) == 1:
            out.append(w.upper() + "XXX")
        else:
            out.append(w[0].upper() + "XXX")
    return " ".join(out)

def mask_email(val):
    s = str(val)
    m = EMAIL_RE.search(s)
    if not m:
        return s
    email = m.group(0)
    local, _, domain = email.partition("@")
    if len(local) <= 2:
        masked_local = local[0] + "XXX" if local else "XXX"
    else:
        masked_local = local[:2] + "XXX"
    masked = masked_local + "@" + domain
    return s.replace(email, masked, 1)

def mask_upi(val):
    s = str(val)
    m = UPI_RE.search(s)
    if not m:
        return s
    upi = m.group(0)
    local, _, domain = upi.partition("@")
    if len(local) <= 2:
        masked_local = (local[:1] + "XXX")
    else:
        masked_local = local[:2] + "XXX"
    masked = masked_local + "@" + domain
    return s.replace(upi, masked, 1)

def mask_ip(val):
    s = str(val)
    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "x.x.x.x", s)
    return s

def redact_record(d):
    r = dict(d)
    keys = {k.lower(): k for k in r.keys()}
    standalone_hit = False
    for key in list(r.keys()):
        lk = key.lower()
        val = r[key]
        if lk in ("phone", "contact", "mobile") or "phone" in lk or "contact" in lk:
            if has_10_digit_phone(val):
                standalone_hit = True
                r[key] = mask_phone(val)
    for key in list(r.keys()):
        lk = key.lower()
        val = r[key]
        if "aadhar" in lk or "aadhaar" in lk or lk in ("aadhar", "aadhaar"):
            if has_aadhar(val):
                standalone_hit = True
                r[key] = mask_aadhar(val)
    for key in list(r.keys()):
        val = r[key]
        if has_passport(val):
            standalone_hit = True
            r[key] = mask_passport(val)
    for key in list(r.keys()):
        lk = key.lower()
        val = r[key]
        if lk in ("upi", "upi_id") or "upi" in lk:
            if has_upi(val):
                standalone_hit = True
                r[key] = mask_upi(val)
    name_present = False
    email_present = False
    address_present = False
    device_or_ip_present = False
    name_val = r.get(keys.get("name", "name"), "")
    if looks_like_full_name(name_val):
        name_present = True
    elif r.get(keys.get("first_name", "first_name")) and r.get(keys.get("last_name", "last_name")):
        name_present = True
    if name_present:
        if "name" in keys and r[keys["name"]]:
            r[keys["name"]] = mask_name(r[keys["name"]])
        if "first_name" in keys and r[keys["first_name"]]:
            r[keys["first_name"]] = mask_name(r[keys["first_name"]])
        if "last_name" in keys and r[keys["last_name"]]:
            r[keys["last_name"]] = mask_name(r[keys["last_name"]])
    any_email_value = None
    for k in r:
        if "email" in k.lower():
            if has_email(r[k]):
                email_present = True
                any_email_value = k
                break
    address_present = has_physical_address(r)
    if r.get(keys.get("ip_address", "ip_address")) and has_ip(r.get(keys.get("ip_address", "ip_address"))):
        device_or_ip_present = True
    elif r.get(keys.get("device_id", "device_id")):
        s = str(r[keys.get("device_id", "device_id")])
        if len(s) >= 8:
            device_or_ip_present = True
    combinatorial_count = 0
    if name_present:
        combinatorial_count += 1
    if email_present:
        combinatorial_count += 1
    if address_present:
        combinatorial_count += 1
    if device_or_ip_present:
        combinatorial_count += 1
    combinatorial_hit = combinatorial_count >= 2
    if combinatorial_hit:
        if email_present and any_email_value:
            r[any_email_value] = mask_email(r[any_email_value])
        if address_present:
            if "address" in keys and r[keys["address"]]:
                r[keys["address"]] = "[REDACTED_PII]"
            if "pin_code" in keys and r[keys["pin_code"]]:
                r[keys["pin_code"]] = "XXXXXX"
            if "city" in keys and r[keys["city"]]:
                r[keys["city"]] = r[keys["city"]][0].upper() + "XXX"
            if "state" in keys and r[keys["state"]]:
                r[keys["state"]] = r[keys["state"]][0].upper() + "XXX"
        if device_or_ip_present:
            if "ip_address" in keys and r.get(keys["ip_address"]):
                r[keys["ip_address"]] = mask_ip(r[keys["ip_address"]])
            if "device_id" in keys and r.get(keys["device_id"]):
                r[keys["device_id"]] = "dev-XXXX"
    is_pii = standalone_hit or combinatorial_hit
    return r, is_pii

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_subrat_kumar_jena.py input.csv")
        sys.exit(1)
    input_csv = sys.argv[1]
    out_csv = os.path.join(os.path.dirname(os.path.abspath(input_csv)), "redacted_output_subrat_kumar_jena.csv")
    with open(input_csv, newline="", encoding="utf-8") as f_in, open(out_csv, "w", newline="", encoding="utf-8") as f_out:
        reader = csv.DictReader(f_in)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(f_out, fieldnames=fieldnames)
        writer.writeheader()
        for row in reader:
            rec_id = row.get("record_id") or row.get("id") or ""
            data_json_str = row.get("Data_json") or row.get("data_json") or "{}"
            try:
                data = json.loads(data_json_str)
            except Exception:
                try:
                    data = json.loads(data_json_str.replace("'", '"'))
                except Exception:
                    data = {}
            redacted, is_pii = redact_record(data)
            redacted_str = json.dumps(redacted, ensure_ascii=False)
            writer.writerow({
                "record_id": rec_id,
                "redacted_data_json": redacted_str,
                "is_pii": str(bool(is_pii))
            })
    print(out_csv)

if __name__ == "__main__":
    main()
