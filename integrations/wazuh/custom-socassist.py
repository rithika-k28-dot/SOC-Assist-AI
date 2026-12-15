#!/var/ossec/framework/python/bin/python3
"""Wazuh integrator script: pushes each matching alert to SOCAssist in real time.

Install on the Wazuh manager as /var/ossec/integrations/custom-socassist.py (see README.md here).
Wazuh calls it with: <alert_file> <api_key> <hook_url>
"""
import json
import sys
import urllib.request


def main() -> int:
    alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(alert_file, encoding="utf-8") as fh:
        alert = json.load(fh)
    request = urllib.request.Request(
        hook_url,
        data=json.dumps(alert).encode(),
        headers={"Content-Type": "application/json", "X-SOCAssist-Key": api_key},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return 0 if response.status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
