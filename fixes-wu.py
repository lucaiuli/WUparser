# Fixes WU - RainMachine weather service
# Weather Underground / The Weather Company v2 PWS observations + v3 forecast.
#
# Copyright (c) 2015-2024 RainMachine, Green Electronics LLC
#   Authors: Nicu Pavel <npavel@mini-box.com>, Ciprian Misaila
# Licensed under the GNU General Public License v3.0, as is the original.
#
# api.weather.com sits behind Fastly, which requires TLS SNI. Older RainMachine
# firmware runs Python 2.7.3/2.7.8, whose ssl module cannot send SNI (added in
# 2.7.9 / PEP 466), so requests are rejected with HTTP 421 before reaching the
# API. On Mini-8 and Touch HD there is no curl and no openssl binary, and wget
# has no TLS - but libssl.so is present and OpenSSL has done SNI since 0.9.8f.
# So this parser drives libssl through ctypes and calls SSL_set_tlsext_host_name()
# (= SSL_ctrl(ssl, 55, 0, host)) before the handshake, exactly as curl does.
# Verified on Mini-8 (Python 2.7.3, OpenSSL 1.0.1f) and Touch HD-16 (Python
# 2.7.8, OpenSSL 1.0.1e): a URL returning 421 via urllib2 returns 401 via ctypes.
#
# The ctypes path does not verify certificates. Neither did the stock firmware
# (2.7.3 urllib2 never verified; a 2014 CA bundle cannot validate a 2026 chain).
#
# UPGRADING / CHANGED PARAMETERS - IMPORTANT
#   RainMachine keys a parser's stored settings on its FILE NAME, and the upload
#   path in rmParserManager.py does:
#       parserConfig, isNew = addParser(fileName, ...)
#       if not isNew:
#           params = getParserParams(dbID)
#           if params: parser.params = params     # replaces defaults wholesale
#   So re-uploading a file of the same name keeps every setting the database
#   already had: removed parameters are never dropped and newly added ones are
#   never picked up. Uninstall/reinstall does not clear it either.
#   Whenever this parser's parameter list changes, SHIP IT UNDER A NEW FILE NAME.
#   parserName and parserID may stay the same; the file name is what matters.
#
# API key: https://www.wunderground.com/member/api-keys (needs a registered PWS)
# Station: optional. Leave stationId empty and the parser picks the nearest
#          working station itself, verifying it returns data before settling on
#          it. Set stationId (uppercase, e.g. KCAPLEAS247) to override.
#
# ---------------------------------------------------------------------------
# DEVICE SUPPORT
#
# The parser detects the device at runtime and picks a transport - there is
# nothing to configure per model. The first log line of each run reports what
# it found:
#     Fixes WU: python=2.7.3 sni=no libssl=/usr/lib/libssl.so.1.0.0
#
# Mini-8                          [MEASURED - the reference broken device]
#   Firmware  : v4.0.1036 (17 Oct 2021), the last Mini-8 release
#   OS        : RainMachine OS v2 r39917, BusyBox 1.19.4 (2015)
#   Python    : 2.7.3 - ssl.HAS_SNI missing, no ssl.SSLContext
#   OpenSSL   : library 1.0.1f (2014). No openssl binary, no curl.
#                wget is BusyBox-only and has no TLS whatsoever.
#   Symptom   : every api.weather.com request fails HTTP 421 via urllib2
#   Transport : ctypes -> /usr/lib/libssl.so.1.0.0   REQUIRED, no alternative
#
# Pro-8 / Pro-16                  [MEASURED via device logs]
#   Firmware  : v4.0.1163 (17 Oct 2021)
#   Symptom   : none - the stock stack already reaches api.weather.com
#                (returns HTTP 400 for a blank stationId, i.e. the API answers)
#                and api.weather.gov works too
#   Transport : urllib2, with ctypes available as fallback
#   Note      : Python is new enough for SNI. This parser changes nothing about
#                how a Pro fetches; you get the v2 API and clearer errors.
#
# Touch HD-16 (2nd gen)           [MEASURED - behaves like a Mini-8]
#   Firmware  : v4.0.1144 (17 Oct 2021) is the latest listed for this line
#   OS        : Android-based - libraries live in /system/lib, not /usr/lib,
#                and the only shell tool is /system/xbin/wget
#   Python    : 2.7.8 (built Feb 2015) - ssl.HAS_SNI missing, no ssl.SSLContext
#   OpenSSL   : library 1.0.1e (2013). No openssl binary, no curl.
#   Symptom   : api.weather.com returns HTTP 421 via urllib2, same as Mini-8
#   Transport : ctypes -> /system/lib/libssl.so   REQUIRED, no alternative
#   Note      : Touch HD-12 shares this firmware line and is expected to match,
#                but only the HD-16 was measured.
#
# Firmware versions are the latest listed by RainMachine support as of 2026-08.
# Devices older than 2nd gen (Touch 2013-2014, last firmware v3.74) are not
# supported: they predate this parser framework.
#
# INSTALLATION NOTE
#   This file is ~25KB. RainMachine cannot install weather services over 16KB
#   via the cloud, so install it over the local network (local web UI or the
#   mobile app on the same LAN), not through remote access.
# ---------------------------------------------------------------------------

from RMParserFramework.rmParser import RMParser
from RMUtilsFramework.rmLogging import log
from RMUtilsFramework.rmTimeUtils import rmGetStartOfDay, rmCurrentDayTimestamp, rmDeltaDayFromTimestamp
from RMDataFramework.rmLimits import RMWeatherDataLimits
from RMDataFramework.rmWeatherData import RMWeatherDataType

import ctypes
import json
import os
import socket
import ssl
import struct
import sys
import time
import urllib
import urllib2

SSL_CTRL_SET_TLSEXT_HOSTNAME = 55   # openssl/ssl.h
TLSEXT_NAMETYPE_host_name    = 0    # openssl/tls1.h
SSL_ERROR_WANT_READ  = 2
SSL_ERROR_WANT_WRITE = 3
SSL_ERROR_SYSCALL    = 5

_SSL_LIBS = ["/usr/lib/libssl.so.1.0.0", "/lib/libssl.so.1.0.0",
             "/usr/lib/libssl.so.1.0.2", "/usr/lib/libssl.so.1.1",
             "/usr/lib/libssl.so", "/system/lib/libssl.so", "/system/lib64/libssl.so",
             "libssl.so.1.0.0", "libssl.so"]
_CRYPTO_LIBS = [p.replace("libssl", "libcrypto") for p in _SSL_LIBS]


# Codes shown in the UI when a refresh fails. HTTP codes keep their real number
# so they can be looked up against The Weather Company docs; problems detected
# locally use the 0xx/1xx range.
ERRORS = {
    "001": "No API key set - get one at wunderground.com/member/api-keys",
    "002": "No nearby stations returned for this location",
    "003": "No nearby station returned observations - set stationId manually",
    "004": "Station returned no usable daily summaries",
    "100": "No SNI-capable transport on this device - cannot reach api.weather.com",
    "101": "TLS connection to api.weather.com failed",
    "103": "Request failed on every available transport",
    "104": "Invalid or truncated JSON from api.weather.com",
    "105": "Cannot parse station data",
    "106": "Cannot parse forecast data",
    204: "Station has no data - wrong ID or it stopped uploading (the API key IS valid)",
    400: "Bad request - check the Station ID",
    401: "API key rejected - regenerate it at wunderground.com/member/api-keys",
    403: "API key not authorized - a PWS must be registered and uploading",
    404: "Station or endpoint not found - check the Station ID",
    421: "Misdirected Request - the CDN edge did not accept TLS SNI",
    429: "Rate limited by Weather Underground - too many requests",
}


def wuError(code, extra=""):
    text = ERRORS.get(code, "Unexpected failure")
    if isinstance(code, int) and code >= 500:
        text = "Weather Underground server error"
    return "WU-%s: %s%s" % (code, text, (" (%s)" % extra) if extra else "")


class ApiError(Exception):
    """Definitive API failure - another transport will not help."""

    def __init__(self, code, extra=""):
        Exception.__init__(self, wuError(code, extra))
        self.code = code


class SNIError(Exception):
    pass


class _Ssl(object):
    """ctypes binding to the device's libssl. Loaded once, by absolute path -
    ctypes.util.find_library() returns None on these images (no ldconfig)."""

    _inst = None
    _dead = False

    @classmethod
    def get(cls):
        if cls._dead:
            return None
        if cls._inst is None:
            try:
                cls._inst = _Ssl()
            except Exception, e:
                cls._dead = True
                log.warning("Fixes WU: libssl unavailable: %s" % e)
                return None
        return cls._inst

    def __init__(self):
        self.crypto, _ = self.__load(_CRYPTO_LIBS, True)
        self.lib, self.path = self.__load(_SSL_LIBS, False)
        s = self.lib
        vp, ci, cl, cc = ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p
        self.method = getattr(s, "SSLv23_client_method", None) or s.TLS_client_method
        self.method.restype = vp
        s.SSL_CTX_new.argtypes = [vp];        s.SSL_CTX_new.restype = vp
        s.SSL_CTX_free.argtypes = [vp]
        s.SSL_new.argtypes = [vp];            s.SSL_new.restype = vp
        s.SSL_free.argtypes = [vp]
        s.SSL_set_fd.argtypes = [vp, ci];     s.SSL_set_fd.restype = ci
        s.SSL_ctrl.argtypes = [vp, ci, cl, cc]
        s.SSL_ctrl.restype = cl
        s.SSL_connect.argtypes = [vp];        s.SSL_connect.restype = ci
        s.SSL_write.argtypes = [vp, cc, ci];  s.SSL_write.restype = ci
        s.SSL_read.argtypes = [vp, cc, ci];   s.SSL_read.restype = ci
        s.SSL_shutdown.argtypes = [vp]
        s.SSL_get_error.argtypes = [vp, ci];  s.SSL_get_error.restype = ci
        for fn in ("SSL_library_init", "SSL_load_error_strings"):
            try:
                getattr(s, fn)()
            except AttributeError:
                pass

    def __load(self, names, isGlobal):
        err = None
        for name in names:
            if name.startswith("/") and not os.path.exists(name):
                continue
            try:
                if isGlobal:
                    return ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL), name
                return ctypes.CDLL(name), name
            except Exception, e:
                err = e
        raise SNIError(str(err))


def _dechunk(body):
    out = []
    while body:
        nl = body.find("\r\n")
        if nl < 0:
            break
        try:
            size = int(body[:nl].split(";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        out.append(body[nl + 2:nl + 2 + size])
        body = body[nl + 2 + size + 2:]
    return "".join(out)


def sniGet(url, timeout, agent):
    """HTTPS GET with SNI via libssl. Returns (status, body)."""
    b = _Ssl.get()
    if b is None:
        raise SNIError("libssl unavailable")

    rest = url.split("://", 1)[1]
    cut = rest.find("/")
    host = rest[:cut] if cut >= 0 else rest
    path = rest[cut:] if cut >= 0 else "/"

    sock = socket.create_connection((host, 443), timeout)
    # create_connection leaves the socket non-blocking, which makes OpenSSL's
    # blocking calls return WANT_READ. Restore blocking; time out in the kernel.
    sock.setblocking(1)
    try:
        tv = struct.pack("ll", int(timeout), 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, tv)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, tv)
    except Exception:
        pass

    s = b.lib
    ctx = con = None
    try:
        ctx = s.SSL_CTX_new(b.method())
        if not ctx:
            raise SNIError("SSL_CTX_new failed")
        con = s.SSL_new(ctx)
        if not con:
            raise SNIError("SSL_new failed")
        if s.SSL_set_fd(con, sock.fileno()) != 1:
            raise SNIError("SSL_set_fd failed")
        if s.SSL_ctrl(con, SSL_CTRL_SET_TLSEXT_HOSTNAME,
                      TLSEXT_NAMETYPE_host_name, host) != 1:
            raise SNIError("cannot set SNI hostname")
        if s.SSL_connect(con) != 1:
            raise SNIError("handshake failed (err=%d)" % s.SSL_get_error(con, -1))

        # HTTP/1.1 - HTTP/1.0 draws 426 Upgrade Required from some edges.
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
               "Accept: application/json\r\nConnection: close\r\n\r\n"
               % (path, host, agent))
        sent = 0
        while sent < len(req):
            n = s.SSL_write(con, req[sent:], len(req) - sent)
            if n <= 0:
                raise SNIError("SSL_write failed")
            sent += n

        # SSL_read returning <= 0 does NOT necessarily mean end of stream. On a
        # slow device it is often WANT_READ, or SYSCALL from the SO_RCVTIMEO
        # timer. Treating those as EOF truncates the body and yields invalid
        # JSON - which is what made refreshes succeed only intermittently.
        parts = []
        buf = ctypes.create_string_buffer(16384)
        deadline = time.time() + timeout
        while True:
            n = s.SSL_read(con, buf, 16384)
            if n > 0:
                parts.append(buf.raw[:n])
                continue
            err = s.SSL_get_error(con, n)
            if err in (SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE, SSL_ERROR_SYSCALL) \
                    and time.time() < deadline:
                time.sleep(0.1)
                continue
            break                      # ZERO_RETURN / clean close / hard error
        data = "".join(parts)
    finally:
        try:
            if con:
                s.SSL_shutdown(con)
                s.SSL_free(con)
            if ctx:
                s.SSL_CTX_free(ctx)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass

    i = data.find("HTTP/1.")
    if i < 0:
        raise SNIError("no HTTP response")
    data = data[i:]
    try:
        status = int(data.split(" ", 2)[1])
    except Exception:
        raise SNIError("bad status line")

    sep = data.find("\r\n\r\n")
    if sep < 0:
        return status, ""
    head = data[:sep].lower()
    body = data[sep + 4:]
    if "transfer-encoding: chunked" in head:
        body = _dechunk(body)
    elif "content-length:" in head:
        # Catch a short read rather than handing truncated JSON upstream, so the
        # caller can retry instead of reporting a bogus parse failure.
        try:
            want = int(head.split("content-length:")[1].split("\r\n")[0].strip())
            if len(body) < want:
                raise SNIError("truncated body (%d of %d bytes)" % (len(body), want))
        except (ValueError, IndexError):
            pass
    return status, body


class WUPWSParser(RMParser):
    parserName        = "Fixes WU"
    parserDescription = ("Weather Underground PWS observations and forecast, "
                         "with the HTTP 421 fix for older controllers.")
    parserForecast    = True
    parserHistorical  = True
    parserEnabled     = False
    parserDebug       = False
    parserID          = "fixes-wu"
    parserInterval    = 1 * 3600

    # NOTE: a plain dict on purpose. An OrderedDict here (to force "_info" to
    # render first) made POST /parser/<id>/defaults return HTTP 500 on device -
    # the firmware does not accept a dict subclass. Param order is therefore
    # whatever Python 2.7 hashing produces and is not controllable from here.
    params = {
        "_info":                 [],
        "apiKey":                None,
        "stationId":             None,
        "_nearbyStationsIDList": [],
    }

    WU_DASHBOARD = "https://www.wunderground.com/dashboard/pws/"

    URL_NEAR     = "https://api.weather.com/v3/location/near"
    URL_DAILY    = "https://api.weather.com/v2/pws/dailysummary/7day"
    URL_CURRENT  = "https://api.weather.com/v2/pws/observations/current"
    URL_FORECAST = "https://api.weather.com/v3/wx/forecast/daily/5day"

    agent = "RainMachine-WU-PWS/1.0"
    timeout = 60

    _sniChecked = False
    _sniOk = False
    _httpStatus = None
    _transportUsed = ""
    _autoStation = ""
    _autoDistance = 0.0

    def isEnabledForLocation(self, timezone, lat, long):
        # Only the API key is required to run. The Station ID is discovered on
        # the first refresh, which needs the parser to actually execute.
        k = self.params.get("apiKey")
        return WUPWSParser.parserEnabled and isinstance(k, str) and len(k.strip()) > 0

    def perform(self):
        self.params["_nearbyStationsIDList"] = []
        self.lastKnownError = ""
        self._httpStatus = None

        apiKey = self.params.get("apiKey")
        station = self.params.get("stationId")
        if not isinstance(apiKey, str) or not apiKey.strip():
            self.__fail("001")
            return

        apiKey = apiKey.strip()
        # WU station ids are uppercase; a lowercase id silently returns 204.
        hasStation = isinstance(station, str) and len(station.strip()) > 0
        station = station.strip().upper() if hasStation else None

        b = _Ssl.get()
        log.info("Fixes WU: python=%s sni=%s libssl=%s"
                 % (sys.version.split()[0],
                    "yes" if self.__hasSNI() else "no",
                    b.path if b else "none"))

        # An explicit stationId is a manual override and skips the lookup, saving
        # one request per run. With no stationId we are in auto mode and need the
        # list both to display and to choose from.
        ranked = None if station else self.__nearby(apiKey)

        # The forecast is geocoded from the controller's location, so it works
        # before a station is chosen. That makes the first refresh succeed and
        # gives the UI a real timestamp instead of "Never".
        gotFcst = self.__forecast(apiKey)

        if station:
            self._autoStation = ""
            gotHist = self.__historical(apiKey, station)
        else:
            station, gotHist = self.__autoSelect(apiKey, ranked)

        if gotHist and gotFcst:
            self.lastKnownError = ""
        elif not gotHist and not gotFcst:
            if not self.lastKnownError:
                self.lastKnownError = wuError("103")
            log.error(self.lastKnownError)
        elif not gotHist and not station:
            self.lastKnownError = wuError("003")

        self.__buildInfo(station)

    # ------------- UI -------------
    #
    # A weather service cannot style the RainMachine UI: it only returns strings.
    # One lever exists. Util.generateTagFromDataType() renders a read-only param
    # whose value is a LIST via innerHTML ("inputElem.innerHTML += data[d]"),
    # while every other type goes through textContent and is escaped. So a list
    # param is the only place markup survives - which is why all the status
    # fields are collapsed into one list here instead of separate params, each
    # of which would render its label on its own line above the value.

    ERR_COLOR = "#cc0000"

    def __buildInfo(self, station):
        binding = _Ssl.get()
        rows = []

        if self.lastKnownError:
            code, sep, rest = self.lastKnownError.partition(": ")
            rows.append('<b style="color:%s">%s</b> <span style="color:%s">%s</span>'
                        % (self.ERR_COLOR, code, self.ERR_COLOR, rest or ""))
        else:
            rows.append("<b>Status:</b> OK")

        if station and self._autoStation == station:
            rows.append("<b>Station:</b> %s <i>(auto-selected, %.1f km)</i>"
                        % (station, self._autoDistance))
        elif station:
            rows.append("<b>Station:</b> %s <i>(set manually)</i>" % station)
        else:
            rows.append("<b>Station:</b> <i>none - leave empty to auto-select</i>")

        rows.append("<b>Transport:</b> %s" % (self._transportUsed or "<i>none succeeded</i>"))
        rows.append("<b>Device:</b> Python %s, TLS SNI %s"
                    % (sys.version.split()[0], "yes" if self.__hasSNI() else "no"))
        rows.append("<b>libssl:</b> %s" % (binding.path if binding else "<i>not loaded</i>"))
        self.params["_info"] = rows

    # ---------------- transport ----------------

    def __hasSNI(self):
        if not WUPWSParser._sniChecked:
            WUPWSParser._sniOk = bool(getattr(ssl, "HAS_SNI", False)) and hasattr(ssl, "SSLContext")
            WUPWSParser._sniChecked = True
        return WUPWSParser._sniOk

    def __safe(self, url):
        i = url.find("apiKey=")
        return url if i < 0 else url[:i] + "apiKey=***"

    def __checkStatus(self, status):
        if status == 200:
            return
        self._httpStatus = status
        # 421 and 5xx are not definitive: another transport, or a later run,
        # may still succeed - so they fall through and are reported by __get.
        if status in (204, 400, 401, 403, 404, 429):
            raise ApiError(status)

    def __viaCtypes(self, url):
        # Embedded hardware drops the odd handshake or read. One retry turns an
        # intermittent failure into a successful refresh.
        status = body = None
        for attempt in (1, 2):
            try:
                status, body = sniGet(url, self.timeout, self.agent)
                break
            except SNIError, e:
                if attempt == 1:
                    time.sleep(1)
                    continue
                log.warning("Fixes WU: libssl transport failed: %s" % e)
                return None
            except Exception, e:
                if attempt == 1:
                    time.sleep(1)
                    continue
                log.warning("Fixes WU: libssl transport error: %s" % e)
                return None
        self.__checkStatus(status)
        if status != 200:
            log.warning("Fixes WU: HTTP %s" % status)
            return None
        self._transportUsed = "ctypes+libssl"
        return body

    def __viaUrllib(self, url):
        req = urllib2.Request(url, headers={"User-Agent": self.agent,
                                            "Accept": "application/json"})
        try:
            res = urllib2.urlopen(req, timeout=self.timeout)
            self.__checkStatus(res.getcode())      # 204 is a success status
            self._transportUsed = "urllib2"
            return res.read()
        except urllib2.HTTPError, e:
            self.__checkStatus(e.code)
            log.warning("Fixes WU: HTTP %s" % e.code)
            return None
        except ApiError:
            raise
        except Exception, e:
            log.warning("Fixes WU: urllib2 failed: %s" % e)
            return None

    def __get(self, base, params):
        url = "?".join([base, urllib.urlencode(params)])
        order = ([self.__viaUrllib, self.__viaCtypes] if self.__hasSNI()
                 else [self.__viaCtypes, self.__viaUrllib])
        for fetch in order:
            try:
                body = fetch(url)
            except ApiError:
                raise
            except Exception:
                body = None
            if body:
                try:
                    return json.loads(body)
                except Exception:
                    self.__fail("104", self.__safe(url))
                    return None
        code = self._httpStatus if self._httpStatus else "103"
        if not self.__anyTransport():
            code = "100"
        self.__fail(code)
        return None

    def __anyTransport(self):
        return self.__hasSNI() or _Ssl.get() is not None

    def __fail(self, code, extra=""):
        self.lastKnownError = wuError(code, extra)
        log.error(self.lastKnownError)
        return False

    # ---------------- data ----------------

    def __nearby(self, apiKey):
        s = self.settings
        try:
            d = self.__get(self.URL_NEAR, [
                ("geocode", "%s,%s" % (s.location.latitude, s.location.longitude)),
                ("product", "pws"), ("format", "json"), ("apiKey", apiKey)])
            if not d:
                return None          # __get already recorded the real error
            loc = d["location"]
            ids = loc.get("stationId") or []
            dist = loc.get("distanceKm") or []
            qc = loc.get("qcStatus") or []
            upd = loc.get("updateTimeUtc") or []
            lat = loc.get("latitude") or []
            lon = loc.get("longitude") or []
            rows = []
            for i, sid in enumerate(ids):
                if sid is None:
                    continue
                rows.append((sid,
                             dist[i] if i < len(dist) else 0,
                             qc[i] if i < len(qc) else 0,
                             upd[i] if i < len(upd) else 0,
                             lat[i] if i < len(lat) else 0,
                             lon[i] if i < len(lon) else 0))
            # This list is a picker, so order by distance - but push dead
            # stations to the bottom. location/near ranks purely by distance and
            # happily returns stations that stopped reporting months ago, so the
            # nearest entry is often the worst possible choice.
            now = time.time()
            ranked = []
            for sid, km, q, t, la, lo in rows:
                age = int((now - t) / 3600) if t else -1
                stale = 0 if (0 <= age <= 24 and q >= 0) else 1
                ranked.append((stale, km, sid, q, age, la, lo))
            ranked.sort()
            # RainMachine renders list params as read-only text - there is no
            # checkbox or picker widget available to a weather service. So the
            # instruction goes at the top of the list, right where it is needed.
            if ranked:
                best = ranked[0][2]
                for line in [
                    "<b>Leave stationId empty</b> to use the closest working station "
                    "automatically.",
                    "To pick your own, copy an ID below (e.g. <b>%s</b>) into stationId, "
                    "then press Save." % best,
                    "Click a station name to open it on wunderground.com.",
                    "Greyed entries have stopped reporting - avoid those.",
                    "&nbsp;",
                    "<b>Nearby stations</b>",
                    "<hr>",
                ]:
                    self.params["_nearbyStationsIDList"].append(line)
            for stale, km, sid, q, age, la, lo in ranked:
                if age < 0:
                    when = "no data"
                elif age < 48:
                    when = "%dh ago" % age
                else:
                    when = "%dd ago" % (age / 24)
                note = when + (", failed QC" if q < 0 else "")
                # Same shape as the stock WUnderground parser -
                #   NAME (0.6km; lat=37.66, lon=-121.88)
                # with the station id linked to its Weather Underground page.
                self.params["_nearbyStationsIDList"].append(
                    '<a href="%s%s" target="_blank" class="weatherStationLink">%s</a>'
                    ' (%.1fkm; lat=%.2f, lon=%.2f) <i style="color:%s">%s</i>'
                    % (self.WU_DASHBOARD, sid, sid, km, la, lo,
                       "#999999" if stale else "inherit", note))
            return ranked
        except ApiError, e:
            self.lastKnownError = str(e)
            log.error(self.lastKnownError)
        except Exception, e:
            log.warning("Fixes WU: nearby lookup failed: %s" % e)
        return None

    def __autoSelect(self, apiKey, ranked):
        """No stationId set: choose one. Nearest non-stale station wins, but a
        station can look fresh here and still have no daily summaries, so each
        candidate is tried for real and we move down the list on failure."""
        if ranked is None:
            return None, False        # lookup failed; its own error already set
        candidates = [r for r in ranked if r[0] == 0] or [r for r in ranked if r[4] >= 0]
        if not candidates:
            self.__fail("002")
            return None, False

        # Prefer whatever was auto-selected last run, so the source stays stable
        # instead of drifting between stations as freshness figures move around.
        previous = self._autoStation
        ordered = ([r for r in candidates if r[2] == previous]
                   + [r for r in candidates if r[2] != previous])

        for stale, km, sid, q, age, la, lo in ordered[:3]:
            if self.__historical(apiKey, sid, diagnose=False):
                # NOTE: never put informational text in lastKnownError - the web UI
                # treats any non-empty value as an error and renders it in red.
                self._autoStation = sid
                self._autoDistance = km
                self.lastKnownError = ""
                log.info("Fixes WU: auto-selected %s" % sid)
                return sid, True
            log.info("Fixes WU: %s returned no data, trying next" % sid)

        self.__fail("003")
        return None, False

    def __historical(self, apiKey, station, diagnose=True):
        try:
            d = self.__get(self.URL_DAILY, [
                ("stationId", station), ("format", "json"),
                ("units", "m"), ("apiKey", apiKey)])
            if not d:
                return False
            return self.__parseHistorical(d)
        except ApiError, e:
            self.lastKnownError = str(e)
            log.error(self.lastKnownError)
            if e.code == 204 and diagnose:
                self.__whyEmpty(apiKey, station)
            return False
        except Exception, e:
            return self.__fail("105", str(e))

    def __whyEmpty(self, apiKey, station):
        """Separate 'station does not exist' from 'alive but no summaries yet'."""
        try:
            d = self.__get(self.URL_CURRENT, [
                ("stationId", station), ("format", "json"),
                ("units", "m"), ("apiKey", apiKey)])
            if d and (d.get("observations") or []):
                log.info("Fixes WU: %s is reporting but has no daily summaries yet." % station)
            else:
                log.error("Fixes WU: %s returned nothing - check the id." % station)
        except Exception:
            log.error("Fixes WU: %s returned nothing - check the id." % station)

    def __parseHistorical(self, data):
        today = rmCurrentDayTimestamp()
        yday = rmDeltaDayFromTimestamp(today, -1)
        limits = RMWeatherDataLimits()
        got = False
        try:
            for obs in data.get("summaries") or []:
                epoch = obs.get("epoch")
                if epoch is None:
                    continue
                ts = rmGetStartOfDay(epoch)
                m = obs.get("metric") or {}

                rain = self.__f(m.get("precipTotal"))
                if ts == yday:
                    wind = self.__f(m.get("windspeedAvg"))
                    if wind is not None:
                        wind = wind / 3.6                       # km/h -> m/s
                    hi = self.__f(m.get("pressureMax"))
                    lo = self.__f(m.get("pressureMin"))
                    if hi is not None:
                        hi = limits.sanitize(RMWeatherDataType.PRESSURE, hi / 10.0)
                    if lo is not None:
                        lo = limits.sanitize(RMWeatherDataType.PRESSURE, lo / 10.0)
                    press = (hi + lo) / 2.0 if (hi is not None and lo is not None) else None
                    sol = self.__f(m.get("solarRadiationHigh"))

                    self.addValue(RMParser.dataType.TEMPERATURE, ts, self.__f(m.get("tempAvg")), False)
                    self.addValue(RMParser.dataType.MINTEMP, ts, self.__f(m.get("tempLow")), False)
                    self.addValue(RMParser.dataType.MAXTEMP, ts, self.__f(m.get("tempHigh")), False)
                    self.addValue(RMParser.dataType.RH, ts, self.__f(obs.get("humidityAvg")), False)
                    self.addValue(RMParser.dataType.MINRH, ts, self.__f(obs.get("humidityLow")), False)
                    self.addValue(RMParser.dataType.MAXRH, ts, self.__f(obs.get("humidityHigh")), False)
                    self.addValue(RMParser.dataType.WIND, ts, wind, False)
                    self.addValue(RMParser.dataType.RAIN, ts, rain, False)
                    self.addValue(RMParser.dataType.DEWPOINT, ts, self.__f(m.get("dewptAvg")), False)
                    self.addValue(RMParser.dataType.PRESSURE, ts, press, False)
                    if sol is not None:
                        self.addValue(RMParser.dataType.SOLARRADIATION, ts, sol * 0.0864, False)
                    got = True
                elif ts == today:
                    # today: RAIN only, so forecast values are not overwritten
                    self.addValue(RMParser.dataType.RAIN, ts, rain, False)
                    got = True
            if not got:
                self.lastKnownError = wuError("004")
            return got
        except Exception, e:
            return self.__fail("105", str(e))

    def __forecast(self, apiKey):
        s = self.settings
        try:
            d = self.__get(self.URL_FORECAST, [
                ("geocode", "%s,%s" % (s.location.latitude, s.location.longitude)),
                ("language", "en-US"), ("units", "m"),
                ("format", "json"), ("apiKey", apiKey)])
            if not d:
                return False
            self.__parseForecast(d)
            return True
        except ApiError, e:
            self.lastKnownError = str(e)
            log.error(self.lastKnownError)
            return False
        except Exception, e:
            return self.__fail("106", str(e))

    def __parseForecast(self, data):
        dayparts = data.get("daypart") or []
        dp = dayparts[0] if dayparts else {}
        icon = dp.get("iconCode") or []
        rh = dp.get("relativeHumidity") or []
        wind = dp.get("windSpeed") or []
        dew = dp.get("temperatureDewPoint") or []
        pop = dp.get("precipChance") or []
        sky = dp.get("cloudCover") or []

        ts = data.get("validTimeUtc") or []
        tmin = data.get("temperatureMin") or []
        tmax = data.get("temperatureMax") or []
        qpf = data.get("qpf") or []

        for i, t in enumerate(ts):
            d, n = 2 * i, 2 * i + 1            # day part, night part
            w = self.__avg(self.__at(wind, d), self.__at(wind, n))
            if w is not None:
                w = w / 3.6
            self.__add(RMParser.dataType.MINTEMP, t, self.__at(tmin, i))
            self.__add(RMParser.dataType.MAXTEMP, t, self.__at(tmax, i))
            self.__add(RMParser.dataType.QPF, t, self.__at(qpf, i))
            self.__add(RMParser.dataType.MINRH, t, self.__at(rh, d))
            self.__add(RMParser.dataType.MAXRH, t, self.__at(rh, n))
            self.__add(RMParser.dataType.WIND, t, w)
            self.__add(RMParser.dataType.DEWPOINT, t, self.__avg(self.__at(dew, d), self.__at(dew, n)))
            self.__add(RMParser.dataType.SKYCOVER, t, self.__avg(self.__at(sky, d), self.__at(sky, n)))
            pd, pn = self.__at(pop, d), self.__at(pop, n)
            self.__add(RMParser.dataType.POP, t,
                       max(pd, pn) if (pd is not None and pn is not None) else (pd if pd is not None else pn))
            c = self.__condition(icon[d] if d < len(icon) else None)
            if c is not None:
                self.addValue(RMParser.dataType.CONDITION, t, c, False)

    def __add(self, key, ts, value):
        if value is not None:
            self.addValue(key, ts, value, False)

    def __at(self, arr, i):
        return self.__f(arr[i]) if i < len(arr) else None

    def __avg(self, a, b):
        if a is not None and b is not None:
            return (a + b) / 2.0
        return a if a is not None else b

    def __f(self, v):
        try:
            return None if v is None else float(v)
        except:
            return None

    _COND = (
        ((0, 1, 2), "FunnelCloud"), ((3, 4, 38), "Thunderstorm"),
        ((5, 7, 17, 18), "RainSnow"), ((6,), "RainIce"), ((8, 10), "FreezingRain"),
        ((9, 11, 35), "LightRain"), ((12, 40), "HeavyRain"),
        ((13, 14, 15, 16, 41, 42, 43, 46), "Snow"), ((20,), "Fog"), ((21,), "Haze"),
        ((22,), "Smoke"), ((23, 24), "Windy"), ((25,), "IcePellets"),
        ((26,), "FewClouds"), ((27, 28), "MostlyCloudy"), ((29, 30), "PartlyCloudy"),
        ((31, 32, 33, 34, 36), "Fair"), ((37, 47), "ThunderstormInVicinity"),
        ((39, 45), "RainShowers"),
    )

    def __condition(self, c):
        if c is None:
            return None
        for codes, name in self._COND:
            if c in codes:
                return getattr(RMParser.conditionType, name)
        return RMParser.conditionType.Unknown
