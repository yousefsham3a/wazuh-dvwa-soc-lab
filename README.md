# SOC Home Lab: Detecting SQL Injection with Wazuh SIEM and DVWA

A hands-on SOC lab covering the full detection loop: log collection, a custom detection rule, alert generation and investigation.

A SQL injection payload was sent from a Windows host to DVWA. Apache logged it, the Wazuh agent forwarded it, and a custom PCRE2 rule (`100101`, level 10) raised alerts that were investigated in the Wazuh Dashboard.

**Full write-up (PDF):** [`docs/Wazuh_SQLi_Detection_SOC_Lab_Writeup.pdf`](docs/Wazuh_SQLi_Detection_SOC_Lab_Writeup.pdf)

## Result at a glance

| Item | Value |
|---|---|
| Detection rule | `100101` (custom, PCRE2) |
| Severity | Level 10 |
| Alerts generated | 2 |
| Attack source | `192.168.204.1` (Windows host) |
| Monitored agent | `ubuntu-Dvwa` (001), `192.168.204.132` |
| Attack type | SQL injection via HTTP GET |

> **Scope note:** Kali Linux (`192.168.204.136`) was prepared and connectivity to DVWA was verified, but a successful SQL injection from Kali was **not completed**. All alerts originate from the Windows host.

## Architecture

```mermaid
flowchart LR
    W["Windows Host<br/>192.168.204.1<br/>SQLi source"] -->|HTTP GET| D["DVWA Server<br/>192.168.204.132<br/>Apache + Wazuh Agent"]
    K["Kali Linux<br/>192.168.204.136<br/>connectivity test only"] -.->|ping / curl| D
    D -->|Apache logs via agent| S["Wazuh Server<br/>192.168.204.134<br/>Manager, Indexer, Dashboard, Filebeat"]
```

## Event flow

1. Attacker sends an HTTP request to DVWA.
2. Apache records it in `/var/log/apache2/access.log`.
3. The Wazuh agent monitors the log and forwards events to the manager.
4. The `web-accesslog` decoder extracts source IP, method, URL and status.
5. Custom rule `100101` evaluates the request and raises a level 10 alert.
6. The alert is indexed and investigated in the Wazuh Dashboard.

## Custom rules

See [`rules/local_rules.xml`](rules/local_rules.xml).

```xml
<rule id="100101" level="10">
  <if_sid>31100</if_sid>
  <url type="pcre2">.*%27.*OR.*%3D.*</url>
  <protocol>GET</protocol>
  <description>Possible SQL Injection attempt detected in DVWA</description>
  <group>web,dvwa,sql_injection,attack,</group>
</rule>
```

| Line | Purpose |
|---|---|
| `if_sid 31100` | Child of the parent web access-log rule |
| `url type="pcre2"` | Regex: encoded apostrophe `%27`, then `OR`, then encoded `=` (`%3D`) |
| `protocol GET` | Only GET requests |
| `level 10` | High severity, below the dashboard's "level 12+" widget |
| `group` | Tags for filtering in the dashboard |

The rule was validated with `sudo /var/ossec/bin/wazuh-logtest` before the manager was restarted.

**Limitation:** this is a pattern rule for the payload structure used in the lab. It is not a universal SQL injection detector and can miss variants or produce false positives.

## Attack and evidence

Payload used: `1' OR '1'='1`, sent URL-encoded as `id=1%27+OR+%271%27%3D%271`.

![DVWA SQL injection result](evidence/04-dvwa-sqli-multiple-records.jpg)
*DVWA returns five user records after the payload.*

![Apache access log](evidence/05-apache-access-log.jpg)
*Apache records the request with source IP `192.168.204.1`.*

![Wazuh archives](evidence/07-wazuh-archives-event.jpg)
*The event is collected by the agent and present in the Wazuh archives.*

![alerts.json](evidence/08-wazuh-alerts-json.jpg)
*Two rule 100101 alerts in `alerts.json`.*

![Dashboard alerts](evidence/09-dashboard-two-alerts.jpg)
*Events view filtered by `rule.id: 100101`: 2 hits, level 10.*

![Alert details](evidence/10-alert-document-details.jpg)
*Alert document: agent, source IP, URL, decoder and original log line.*

## Investigation summary

| Question | Finding |
|---|---|
| Source | `192.168.204.1` (Windows host, Chrome) |
| Target | `ubuntu-Dvwa` (001), `/dvwa/vulnerabilities/sqli/` |
| Detection | Rule `100101`, level 10, decoder `web-accesslog` |
| Outcome | HTTP 200 and multiple records returned (DVWA security level Low) |
| Verdict | True positive, authorised lab activity |

**Timeline note (UTC):** the first attack at 00:41:44 was logged and collected but produced **no alert** because the rule was not yet matching. After the PCRE2 fix and a manager restart (00:54:07), repeating the request raised the two alerts at 00:55:14 and 00:55:18.

Detection is not exploitation: an HTTP 200 only shows the server answered. Success was shown separately by the records DVWA returned.

## Troubleshooting

| Symptom | Resolution |
|---|---|
| "Wazuh dashboard server is not ready yet" | Checked and restarted wazuh-manager, wazuh-indexer, wazuh-dashboard and filebeat |
| Indexer returned `Unauthorized` | Synchronised the admin password across Indexer, Filebeat and Manager keystores |
| Rule did not match | Switched the URL condition to `type="pcre2"` and verified with `wazuh-logtest` |
| Kali session showed `security=impossible` | Security level is per session; Kali attack not completed |
| `sshd` group on a web alert | Rules sit inside the outer group `local,syslog,sshd,`; not an SSH event |

```bash
sudo filebeat keystore add password --stdin --force
sudo /var/ossec/bin/wazuh-keystore -f indexer -k password
sudo systemctl restart filebeat
sudo systemctl restart wazuh-manager
```

## Possible next steps (not implemented)

- Make the pattern case-insensitive and cover more SQL keywords.
- Add frequency-based correlation for repeated attempts.
- Brute-force detection on the DVWA login.
- MITRE ATT&CK tagging (suggested mapping: T1190 Exploit Public-Facing Application).

## Repository structure

```
docs/       full PDF write-up
rules/      local_rules.xml
configs/    agent and manager settings
evidence/   screenshots
```

## Safety

Everything was run in an isolated lab against a deliberately vulnerable application built for this purpose. No credentials, tokens or session cookies are included.

**Author:** Eng. Yousef Essam
