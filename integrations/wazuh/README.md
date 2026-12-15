# Connecting SOCAssist to Wazuh

SOCAssist supports two connection methods, and you can use both together. Duplicates are dropped by alert ID.

| Method | Latency | Needs |
| --- | --- | --- |
| Polling the Wazuh indexer | Poll interval (15 s by default) | Indexer URL and read-only credentials |
| Push from the Wazuh manager | Under a second | The integration below |

## 1. Polling (start here)

In **Settings → Wazuh**, enter the indexer URL (`https://<indexer>:9200`), a user that can read `wazuh-alerts-*`, and the server API details. Click **Test connection**. The live worker then polls continuously.

Create a dedicated read-only indexer user rather than using `admin`. Turn on **Verify TLS certificates** when your certificates come from a trusted CA.

## 2. Real-time push

1. In **Settings → Live operations**, click **Generate ingest key** and copy the key. It is shown once.
2. Copy both scripts onto the manager, then set ownership and permissions:

   ```bash
   cp custom-socassist custom-socassist.py /var/ossec/integrations/
   chown root:wazuh /var/ossec/integrations/custom-socassist*
   chmod 750 /var/ossec/integrations/custom-socassist*
   ```

3. Add this to `/var/ossec/etc/ossec.conf` and restart with `systemctl restart wazuh-manager`:

   ```xml
   <integration>
     <name>custom-socassist</name>
     <hook_url>http://SOCASSIST_HOST:8000/api/ingest/wazuh</hook_url>
     <api_key>YOUR_INGEST_KEY</api_key>
     <group>authentication_failed,authentication_success,authentication_failures,invalid_login</group>
     <alert_format>json</alert_format>
   </integration>
   ```

Use HTTPS through a reverse proxy when the manager and SOCAssist are on different machines.

## 3. Getting real events into Wazuh

- **Servers and workstations:** install the Wazuh agent. Linux auth logs and Windows Security events are collected by default.
- **Firewalls and network devices:** send syslog to the manager, or directly to SOCAssist on port 5514.
