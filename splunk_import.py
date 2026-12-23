"""Import the five-minute Windows login summaries from lab/failed_logins.spl."""
import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from ipaddress import ip_address

COLUMNS = {"window_epoch", "hostname", "username", "source_ip", "failed_login_count"}


def read_detections(data):
    if len(data) > 2_000_000:
        raise ValueError("Export a smaller time range (maximum 2 MB).")
    try:
        reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
        headers = reader.fieldnames or []
        if len(headers) != len(COLUMNS) or set(headers) != COLUMNS:
            raise ValueError("Use the five columns produced by lab/failed_logins.spl.")
        alerts = {}
        for row in reader:
            if reader.line_num > 5001:
                raise ValueError("Export a smaller time range (maximum 5,000 rows).")
            try:
                if None in row or not all(row.values()):
                    raise ValueError
                host, user = row["hostname"].strip(), row["username"].strip()
                if any(not x.isprintable() or len(x) > 255 or x in ("", "-")
                       for x in (host, user)):
                    raise ValueError
                ip = str(ip_address(row["source_ip"].strip()))
                if not all(row[k].isascii() and row[k].isdigit()
                           for k in ("window_epoch", "failed_login_count")):
                    raise ValueError
                count = int(row["failed_login_count"])
                epoch = int(row["window_epoch"])
                if count < 5 or epoch % 300:
                    raise ValueError
                start = datetime.fromtimestamp(epoch, timezone.utc).isoformat()
            except (ValueError, OSError, OverflowError):
                raise ValueError(f"Invalid login summary on CSV line {reader.line_num}. "
                                 "Check the account, host, IP, five-minute boundary and count (5+).") from None
            identity = json.dumps([epoch, host, user, ip]).encode()
            key = "SPL-4625-" + hashlib.sha256(identity).hexdigest()[:20]
            if key in alerts and alerts[key]["failed_login_count"] != count:
                raise ValueError("Conflicting counts for one window. Export a single search again.")
            alerts[key] = dict(alert_id=key, timestamp=start, hostname=host, username=user,
                               source_ip=ip, event_id=4625, failed_login_count=count,
                               time_window_minutes=5, source="Splunk CSV")
    except (UnicodeError, csv.Error):
        raise ValueError("Use a valid UTF-8 CSV export.") from None
    if not alerts:
        raise ValueError("No matching detections in this export.")
    return list(alerts.values())
