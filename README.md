# astolfo-control-relay

Outbound long-poll relay for the «کنترل آستولفو» Android accessibility app
(Joyride-style phone control). The phone connects out over HTTPS, so no
Tailscale, no inbound port, and no conflict with the phone's VPN.

- Python standard library only; `python relay.py` (binds `$PORT`).
- Channel keyed by `sha256(pairing token)`; the token is never stored.
- Commands/results in memory only, 120s TTL, result deleted after delivery.
- Screen content is never written to disk and never logged.

Endpoints: `GET /relay/health`, `POST /relay/cmd` (controller),
`GET /relay/poll` (phone), `POST /relay/result` (phone).
All but health require header `X-Token: <32 hex chars>`.
