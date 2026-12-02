# ontap-soc-integration

Send NetApp ONTAP ransomware alerts to your SOC: a **Wazuh** alert (level 14, MITRE ATT&CK T1486) and a
**Mattermost** alert card with response buttons — *Isolate* the SMB user, *Restore* the volume from the last
clean snapshot, *Close* the incident — run on ONTAP through a limited account and recorded in ONTAP's audit log.

![Architecture](docs/architecture.png)

Step-by-step guide: **[Send ONTAP ransomware alerts to your SOC](docs/guide.md)** (also published on LinkedIn).

## What's here

| File | What it is |
|---|---|
| [`ontap-soc-responder.py`](ontap-soc-responder.py) | The responder: ONTAP EMS webhook in, Mattermost card out, button actions back to ONTAP (REST). One file, needs `requests`. |
| [`responder.env.example`](responder.env.example) | All settings, documented |
| [`ontap-soc-responder.service`](ontap-soc-responder.service) | systemd unit |
| [`wazuh/ontap_decoders.xml`](wazuh/ontap_decoders.xml) | Wazuh decoders for ONTAP EMS syslog (RFC 5424) and the ONTAP audit log |
| [`wazuh/ontap_rules.xml`](wazuh/ontap_rules.xml) | Wazuh rules 100500–100521 |
| [`ontap/setup.txt`](ontap/setup.txt) | The ONTAP CLI commands from the guide in one place |

## Quick start

1. ONTAP: run the commands in [`ontap/setup.txt`](ontap/setup.txt) (with your names).
2. Wazuh: syslog `<remote>` on TCP 514, copy the two XML files, restart the manager.
3. Mattermost: enable bot accounts, create a bot, a channel, and allow the responder host in *Allow untrusted internal connections*.
4. Responder: fill in `responder.env`, start the service, check `https://<host>:8443/healthz`.
5. Test with a drill event (see the guide, step 7).

## Tested with

ONTAP 9.19.1 (ONTAP Select), Wazuh 4.14.10, Mattermost 12.1 Team Edition, Python 3.12, Windows 10 SMB client;
Trident 26.10 for the Kubernetes variant.

## Safety

- Nothing on ONTAP changes until someone in the alert channel clicks a button. **Restore** discards everything
  written after the chosen snapshot.
- The webhook path carries a secret, button payloads are signed, and the responder checks channel membership of
  whoever clicks. Use HTTPS everywhere and keep `responder.env` readable by the service only.
- This is a sample, not a NetApp product. Review it and test it in your environment before relying on it.

## License

MIT
