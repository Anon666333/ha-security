# HA Security

See who is using Home Assistant, which connections are open, and what deserves a closer look.

![HA Security dashboard](docs/dashboard.png)
*Dashboard preview with sample accounts and network details.*

## What it does

- **Live connections:** view each connection's client, IP, hostname, approximate location and last activity.
- **User overview:** group security entities under each Home Assistant user, with session counts and login activity.
- **Network notices:** see when a credential uses a different ISP or country. Requires public-IP enrichment.
- **Security flags:** Normal, Review and Likely an issue, with reasons for each assessment.
- **Local history:** search ended sessions, credential changes, login outcomes and user-attributed service calls.

The dashboard includes **Live connections**, **Session history**, **Credentials**, **Login activity**, **Network notices** and **Activity**, with search, filters and expandable details.

## Install

1. Open **Settings → Marketplace → Add from link** and enter `https://github.com/Anon666333/ha-security`. Connect GitHub if prompted. Select **Integration** if asked for the type.
2. Install the latest release. Restart Home Assistant if prompted.
3. Go to **Settings → Devices & services → Add integration** and select **HA Security**.
4. In the integration's options, enable **Observe WebSocket sessions**, **Observe login outcomes** and **Expose IP/client details**. Public-IP enrichment is optional.
5. Reconnect your browser/app so existing connections can be observed.

Everything is configured through the UI.

On Home Assistant versions before 2026.11, use **HACS → Custom repositories** to add the same URL as an **Integration**, then download it and restart Home Assistant.

## Add the dashboard

In **Settings → Dashboards → Resources**, add a **JavaScript module**:

```text
/ha_security/ha-security-card.js?v=0.1.24
```

Enable Advanced mode in your profile if Resources is hidden. Create a separate dashboard, then paste [dashboards/security.yaml](dashboards/security.yaml) into its raw configuration editor. Refresh the browser.

The card is bundled with the integration; no extra frontend repository is needed.

## A few things to know

- Credential actions include core REST service POSTs (LLT use) and WebSocket service calls when session tracking is enabled. REST observation starts when the integration loads; it also captures core GETs for status, states, config, services, events and components. Other API reads and device execution outcomes are outside coverage. HA credential names are used unless you set a dashboard nickname.
- Connections are observed WebSockets, not a count of physical devices. Multiple tabs can share a credential.
- Login counts cover observed authorization-code successes and explicit password/MFA failures. Failed users are usually unknown; same-IP links are correlations.
- IP locations are approximate. Cellular IP changes alone do not trigger concern, and a Normal flag is not a guarantee of safety.
- History stays local. Optional enrichment sends public IPs to an external lookup service and your DNS resolver; credentials are never included.

## Updates and help

Marketplace installs published GitHub releases, as HACS does on older versions. After updating, restart Home Assistant and change the dashboard resource's version query to match the installed release.

Audit and session actions show user names alongside IDs and offer a user dropdown.

- [Release notes](CHANGELOG.md)
- [Configuration, troubleshooting and development reference](docs/reference.md)
- [Report an issue](https://github.com/Anon666333/ha-security/issues)

Licensed under the [MIT License](LICENSE).

HA Security is an experimental, read-only custom integration. It does not block users or revoke credentials automatically.
I built this for me, it was a gap that bothered me with Home Assistant, and I hope it helps someone else too :)
Feel free to submit a PR if you see a gap in it, would love for this to to grow further!
