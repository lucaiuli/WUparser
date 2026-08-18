# Fixes WU — RainMachine weather service

Weather Underground / The Weather Company weather service for RainMachine smart
irrigation controllers. Fetches your personal weather station's daily
observations (v2 PWS API) plus a 5-day forecast (v3 API).

Its reason to exist: on older RainMachine hardware the stock WUnderground
parser fails every request with **HTTP 421 Misdirected Request**. This parser
fixes that.

Derived from the RainMachine WUnderground weather services, Copyright (c)
2015-2024 RainMachine, Green Electronics LLC. Licensed **GPL v3**, as is the
original.

---

## The problem it solves

`api.weather.com` is served by Fastly, which requires **TLS SNI** — the hostname
must appear in the TLS ClientHello and match the HTTP `Host` header. Older
RainMachine firmware runs Python 2.7.3 / 2.7.8, whose `ssl` module cannot send
SNI at all (support arrived in Python 2.7.9 / PEP 466).

So Fastly serves its default certificate, sees `Host: api.weather.com` which
that certificate doesn't cover, and rejects the request before the API ever
sees it:

```
HTTP Error 421: Misdirected Request
Requested host does not match any Subject Alternative Names (SANs)
on TLS certificate in use with this connection.
```

421 isn't in The Weather Company's documented status codes — it comes from the
CDN edge, not the API. No API key, station ID or parser setting can fix it.

### Why the usual workarounds don't apply

Shelling out to an external downloader is the normal escape hatch. On Mini-8
hardware there isn't one: no `curl`, no `openssl` binary, and BusyBox 1.19.4's
`wget` has no TLS support at all (`wget: not an http or ftp url` on any
https:// URL).

### How it's fixed

`libssl.so` **is** on the device, and OpenSSL has supported SNI since 0.9.8f —
only Python fails to expose it. The parser loads libssl through `ctypes` and
calls `SSL_set_tlsext_host_name()` (`SSL_ctrl(ssl, 55, 0, host)`) before the
handshake, exactly as curl does.

Verified on a Mini-8: a URL returning 421 through `urllib2` returns a normal API
response through this path, on the same device, same Python.

---

## Device support

The parser detects the device at runtime and picks a transport — nothing to
configure per model. The first log line of each run reports what it found:

```
Fixes WU: python=2.7.3 sni=no libssl=/usr/lib/libssl.so.1.0.0
```

| Device | Firmware | Python / SNI | Transport used | Status |
|---|---|---|---|---|
| **Mini-8** | v4.0.1036 (17 Oct 2021) | 2.7.3 — no SNI | `ctypes` → libssl | **Measured.** Reference broken device |
| **Pro-8 / Pro-16** | v4.0.1163 (17 Oct 2021) | new enough for SNI | `urllib2` | **Measured** via device logs |
| **Touch HD-16** | v4.0.1144 (17 Oct 2021) | 2.7.8 — no SNI | `ctypes` → libssl | **Measured.** Android-based; same failure as Mini-8 |

### Mini-8 — measured

- RainMachine OS v2 r39917, BusyBox 1.19.4 (2015)
- Python 2.7.3: `ssl.HAS_SNI` missing, no `ssl.SSLContext`
- OpenSSL library 1.0.1f (2014); no `openssl` binary, no `curl`, no TLS in `wget`
- `/usr/lib/libssl.so.1.0.0` and `/usr/lib/libcrypto.so.1.0.0` present
- Every `api.weather.com` request returns 421 through the stock stack
- **The ctypes transport is required here — there is no alternative.**

### Pro-8 / Pro-16 — measured

- The stock stack already reaches `api.weather.com` (returns HTTP 400 for a
  blank `stationId`, i.e. the API itself answers), and `api.weather.gov` works
- Python is new enough for SNI, so `urllib2` is used, with ctypes as fallback
- This parser doesn't change how a Pro fetches; the gain is the v2 API and
  clearer error reporting

### Touch HD-16 — measured

Android-based, unlike the Mini-8: libraries live in `/system/lib` rather than
`/usr/lib`, and the only shell tool present is `/system/xbin/wget`.

- Python 2.7.8 (built Feb 2015): `ssl.HAS_SNI` missing, no `ssl.SSLContext`
- OpenSSL library 1.0.1e (2013); no `openssl` binary, no `curl`
- `api.weather.com` returns **HTTP 421** through `urllib2`, and **HTTP 401**
  through the ctypes transport with a deliberately invalid key — proving the
  request reached the API
- **The ctypes transport is required here, exactly as on the Mini-8.**

Touch HD-12 shares this firmware line and is expected to behave identically, but
only the HD-16 was measured.

Firmware versions are the latest listed by RainMachine support as of August
2026. First-generation Touch controllers (2013–2014, last firmware v3.74) are
not supported — they predate this parser framework.

---

## Upgrading — read this first

RainMachine keys a parser's stored settings on its **file name**. The upload path
in `rmParserManager.py` does:

```python
parserConfig, isNew = self.parserTable.addParser(fileName, ...)
if not isNew:
    params = self.parserTable.getParserParams(parserConfig.dbID)
    if params:
        parser.params = params      # replaces the file's defaults wholesale
```

Re-uploading a file with the same name therefore keeps whatever the database
already held: **parameters you removed are never dropped, and parameters you
added are never picked up.** Uninstalling and reinstalling does not clear it,
and neither does the Defaults button in some firmware builds.

So whenever the parameter list changes, the new version ships under a **new file
name**. `parserName` and `parserID` can stay the same — the file name is the key.

If you see settings from an older version lingering (e.g. a `lastStatus` or
`author` field that no longer exists), that is this behaviour. Install the
current file under its current name and the stale entry disappears.

## Installation

The file is ~25 KB. RainMachine **cannot install weather services over 16 KB
through the cloud**, so install over the local network — the local web UI or the
mobile app on the same LAN — not via remote access.

1. Settings → Weather → Weather Services → add a new parser, upload
   `fixes-wu.py`
2. Enter your **API key** and click **Save**
3. Click **Refresh**. The timestamp changes from *Never*, and nearby stations
   are listed in the parser's settings
4. Choose a station from that list, enter it as **Station ID**, click **Save**
5. Disable the stock WUnderground parser so both don't feed the mixer

### Getting an API key

<https://www.wunderground.com/member/api-keys> — free, but requires a personal
weather station registered and uploading on your WU account. Regenerating a key
revokes the previous one immediately.

---

## Choosing a station

The nearby list is sorted by distance, but stations that have stopped reporting
are pushed to the bottom and greyed out. This matters more than it sounds:
`location/near` ranks purely by distance and happily returns stations dead for
months, so the closest entry is often the worst choice.

Each station id links to its page on wunderground.com, and the entries use the
same format as the stock parser:

```
KCAPLEAS247  (0.6km; lat=37.66, lon=-121.88)  16h ago
KCAPLEAS97   (1.0km; lat=37.65, lon=-121.87)  16h ago
KCAPLEAS156  (0.4km; lat=37.66, lon=-121.87)  46d ago          <- greyed
KCAPLEAS390  (1.1km; lat=37.66, lon=-121.88)  14h ago, failed QC  <- greyed
```

Pick the closest entry that isn't greyed. Stations failing Weather Underground's
quality control are flagged even when their data is recent.

### Automatic selection (leave stationId empty)

If **stationId** is left blank the parser chooses for you — no configuration
beyond the API key. It takes the nearest station that is not `[stale]`, and
because a station can look fresh in the nearby list yet still have no daily
summaries, it *verifies* the choice by actually fetching data. If that comes
back empty it moves to the next candidate, trying up to three.

The chosen station is shown read-only as **autoStation**, and the status line
reads e.g. *"Using KCAPLEAS247 automatically (0.6km away). Set stationId to
override."*

Once a station has been auto-selected it is preferred on later runs even if
another station briefly looks fresher, so your data source stays stable rather
than drifting between stations. If it stops reporting, the next run moves on.

Setting **stationId** at any point overrides this completely; clearing it
returns to automatic.

### How to set the station manually

RainMachine renders list parameters as **read-only text** — a weather service
cannot supply checkboxes, dropdowns or any clickable picker. The list is there
to read from, so the station is set by hand:

1. Read the ID from the list, e.g. `KCAPLEAS247` — just the ID, **not** the
   distance and age in brackets, and **not** the `[stale]` prefix
2. Type or paste it into the **stationId** field
3. Press **Save**
4. Press **Refresh** — observations should now arrive

The ID is case-sensitive in effect: lowercase returns HTTP 204 (no data) rather
than an error. The parser uppercases it for you, but entering it correctly
avoids confusion.

Once a station is set the parser stops requesting the nearby list, so it will
stop refreshing. Clear the **stationId** field and Refresh to bring it back.

---

## Error codes

When a refresh fails, the reason appears next to the parser with a code, e.g.

```
WU-401: API key rejected - regenerate it at wunderground.com/member/api-keys
```

The same text is mirrored into the read-only **lastStatus** parameter, so it
stays on screen next to the settings. On success it reads `OK`.

HTTP codes keep their real number so they can be looked up against The Weather
Company's documentation. Problems detected on the device use the 0xx/1xx range.

### Configuration

| Code | Meaning | What to do |
|---|---|---|
| `WU-001` | No API key set | Enter your key and Save |
| `WU-002` | No nearby stations for this location | Check the controller's location; set stationId manually |
| `WU-003` | No nearby station returned observations | Set stationId manually to one you know works |
| `WU-004` | Station has no usable daily summaries | Station is new or intermittent — pick another |

### Transport / device

| Code | Meaning | What to do |
|---|---|---|
| `WU-100` | No SNI-capable transport on this device | libssl couldn't be loaded — see Device Support |
| `WU-101` | TLS connection failed | Check the controller's internet access and DNS |
| `WU-103` | Request failed on every transport | Usually transient; retry. Check the log for detail |
| `WU-104` | Invalid or truncated JSON | Usually transient; retry |
| `WU-105` / `WU-106` | Cannot parse station / forecast data | Report it — the API response shape may have changed |

### API

| Code | Meaning | What to do |
|---|---|---|
| `WU-204` | Station has no data — **the key is valid** | Wrong station ID, or it stopped uploading |
| `WU-400` | Bad request | Check the Station ID |
| `WU-401` | API key rejected | Regenerate at wunderground.com/member/api-keys |
| `WU-403` | Key not authorized | A PWS must be registered and uploading on your account |
| `WU-404` | Station or endpoint not found | Check the Station ID |
| `WU-421` | CDN edge did not accept TLS SNI | Should not occur — this is the bug this parser fixes |
| `WU-429` | Rate limited | Too many requests; wait |
| `WU-5xx` | Weather Underground server error | Their end; retry later |

`WU-204` is the one that misleads people: the key is fine, the station matched
nothing. On a 204 the parser makes one follow-up call to the current-observations
endpoint and logs whether the station is alive but lacking daily summaries, or
absent altogether.

---

## Data provided

Yesterday's daily summary: temperature (avg/min/max), humidity (avg/min/max),
wind, rain, dew point, pressure, solar radiation. Today: rain only, so forecast
values aren't overwritten. Forecast: min/max temperature, humidity, wind, QPF,
dew point, precipitation probability, cloud cover, conditions.

---

## Security note

The ctypes transport does not verify the server certificate. Neither did the
stock firmware — Python 2.7.3's `urllib2` never verified, and a 2014 CA bundle
cannot validate a 2026 certificate chain. So this is not a regression, but it
does mean an attacker positioned on the network could feed false weather data.
The practical consequence is bad irrigation scheduling.

On devices where Python supports SNI, `urllib2` is used first and normal
verification behaviour applies.
