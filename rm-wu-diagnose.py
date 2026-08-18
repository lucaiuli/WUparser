# RainMachine / Weather Underground connectivity diagnostic.
#
# Copy to the controller and run over SSH:
#     scp rm-wu-diagnose.py root@<rainmachine-ip>:/tmp/
#     ssh root@<rainmachine-ip> "python /tmp/rm-wu-diagnose.py <APIKEY> <STATIONID>"
#
# It reports the Python/OpenSSL versions, whether TLS SNI is available, and
# what api.weather.com answers over urllib2 vs curl vs wget.

import sys
import ssl
import socket
import urllib
import urllib2
import subprocess

API_KEY    = sys.argv[1] if len(sys.argv) > 1 else ""
STATION_ID = sys.argv[2] if len(sys.argv) > 2 else ""

UA = "RainMachine-WU-Diagnose/1.0"


def line(t):
    print "\n== %s ==" % t


line("environment")
print "python        : %s" % sys.version.replace("\n", " ")
print "openssl       : %s" % getattr(ssl, "OPENSSL_VERSION", "unknown")
print "ssl.HAS_SNI   : %s" % getattr(ssl, "HAS_SNI", "attribute missing (Python < 2.7.9)")
print "ssl.SSLContext: %s" % ("yes" if hasattr(ssl, "SSLContext") else "no")
print "verdict       : %s" % (
    "Python CAN send SNI" if (getattr(ssl, "HAS_SNI", False) and hasattr(ssl, "SSLContext"))
    else "Python CANNOT send SNI -> api.weather.com will return HTTP 421")

line("dns")
try:
    print "api.weather.com -> %s" % socket.gethostbyname("api.weather.com")
except Exception, e:
    print "resolve failed: %s" % e

if not API_KEY or not STATION_ID:
    print "\n(pass an API key and station id to also test live requests)"
    sys.exit(0)

url = "https://api.weather.com/v2/pws/observations/current?" + urllib.urlencode([
    ("stationId", STATION_ID), ("format", "json"), ("units", "m"), ("apiKey", API_KEY)])
safe = url.replace(API_KEY, "***")

line("urllib2 (what the stock parser uses)")
print "GET %s" % safe
try:
    req = urllib2.Request(url, headers={"User-Agent": UA})
    res = urllib2.urlopen(req, timeout=30)
    body = res.read()
    print "HTTP %s, %d bytes" % (res.getcode(), len(body))
    if res.getcode() == 204:
        print ">>> 204 No Data: the API key is VALID but this station id matched nothing."
        print ">>> Check the id is correct and uppercase, and that the station is uploading."
    else:
        print body[:300]
except urllib2.HTTPError, e:
    print "HTTP %s %s" % (e.code, e.reason)
    if e.code == 421:
        print ">>> 421 Misdirected Request: confirms the missing-SNI problem."
    try:
        print (e.read() or "")[:300]
    except Exception:
        pass
except Exception, e:
    print "failed: %s" % e

for tool in ("curl", "wget"):
    line("%s (SNI-capable)" % tool)
    if tool == "curl":
        cmd = [tool, "-s", "-S", "-o", "/dev/null", "-w", "HTTP %{http_code}\n",
               "--max-time", "30", "-A", UA, url]
    else:
        cmd = [tool, "-q", "-O", "/dev/null", "--timeout=30", "--user-agent=" + UA, url]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        print "exit=%s" % p.returncode
        if out:
            print out.strip()[:300]
        if err:
            print err.strip()[:300]
    except OSError, e:
        print "%s not available: %s" % (tool, e)

line("openssl s_client (last-resort transport)")
host = "api.weather.com"
path = url.split("://", 1)[1]
path = path[path.find("/"):]
req = ("GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n"
       % (path, host, UA))
try:
    p = subprocess.Popen(["openssl", "s_client", "-connect", host + ":443",
                          "-servername", host, "-quiet"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = p.communicate(req)
    i = out.find("HTTP/1.")
    print out[i:i + 60].splitlines()[0] if i >= 0 else "no HTTP response (%s)" % (err or "")[:200]
except OSError, e:
    print "openssl not available: %s" % e

print """
Reading the result:
  421 on urllib2, 200 on curl -> missing SNI. The SNI-safe parser fixes this.
  401 anywhere                 -> the API key is not accepted. Regenerate it at
                                  wunderground.com/member/api-keys
  204 anywhere                 -> the key is fine, the station id matched no data.
                                  Verify the id (uppercase) and that it is uploading.
  200                          -> key and station are both good."""
