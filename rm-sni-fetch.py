# Standalone SNI-capable HTTPS fetcher for RainMachine devices whose Python
# is too old to send TLS SNI (2.7.3 / 2.7.8, no ssl.SSLContext, no HAS_SNI).
#
# The OpenSSL *library* on the device supports SNI perfectly well - it is only
# Python's _ssl module that never exposes it. So we skip Python's ssl module
# and call libssl directly through ctypes, invoking
#     SSL_set_tlsext_host_name()  ->  SSL_ctrl(ssl, 55, 0, hostname)
# which is exactly what curl does, before the handshake.
#
# Usage on the device:
#     python rm-sni-fetch.py "https://api.weather.com/v3/location/near?geocode=37.66,-121.87&product=pws&format=json&apiKey=test"
#
# Expect HTTP 401 with a fake key. 401 proves the request reached the API,
# which can only happen if SNI was sent.
#
# NOTE ON VERIFICATION: this does not validate the server certificate. Neither
# does the stock parser - Python 2.7.3's urllib2 never verified certificates,
# and this device's CA bundle is from 2014 and could not validate a 2026 chain
# anyway. So this is not a regression, but it is worth knowing.

import ctypes
import os
import socket
import struct
import sys
import time

SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
TLSEXT_NAMETYPE_host_name    = 0
SSL_ERROR_WANT_READ  = 2
SSL_ERROR_WANT_WRITE = 3
SSL_ERROR_SYSCALL    = 5

LIBSSL_CANDIDATES = [
    "/usr/lib/libssl.so.1.0.0", "/lib/libssl.so.1.0.0",
    "/usr/lib/libssl.so.1.0.2", "/usr/lib/libssl.so.1.1",
    "/usr/lib/libssl.so.10", "/usr/lib/libssl.so", "/system/lib/libssl.so", "/system/lib64/libssl.so",
             "libssl.so.1.0.0", "libssl.so",
]
LIBCRYPTO_CANDIDATES = [
    "/usr/lib/libcrypto.so.1.0.0", "/lib/libcrypto.so.1.0.0",
    "/usr/lib/libcrypto.so.1.0.2", "/usr/lib/libcrypto.so.1.1",
    "/usr/lib/libcrypto.so.10", "/usr/lib/libcrypto.so",
    "/system/lib/libcrypto.so", "/system/lib64/libcrypto.so",
    "libcrypto.so.1.0.0", "libcrypto.so",
]


class SNIError(Exception):
    pass


class OpenSSLBinding(object):
    """Lazily loaded ctypes binding to the device's libssl."""

    _instance = None

    @classmethod
    def get(cls):
        if cls._instance is None:
            cls._instance = OpenSSLBinding()
        return cls._instance

    def __init__(self):
        self.libcrypto, self.cryptoPath = self.__load(LIBCRYPTO_CANDIDATES, True)
        self.libssl, self.sslPath = self.__load(LIBSSL_CANDIDATES, False)
        self.__prototypes()
        # OpenSSL 1.0.x needs explicit init; 1.1.x self-initialises.
        try:
            self.libssl.SSL_library_init()
        except AttributeError:
            pass
        try:
            self.libssl.SSL_load_error_strings()
        except AttributeError:
            pass

    def __load(self, candidates, isGlobal):
        lastError = None
        for name in candidates:
            if name.startswith("/") and not os.path.exists(name):
                continue
            try:
                if isGlobal:
                    return ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL), name
                return ctypes.CDLL(name), name
            except Exception, e:
                lastError = e
        raise SNIError("cannot load OpenSSL (%s)" % lastError)

    def __prototypes(self):
        s = self.libssl
        vp, ci, cl, cc = ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p

        s.SSLv23_client_method.restype = vp
        s.SSL_CTX_new.argtypes  = [vp];          s.SSL_CTX_new.restype  = vp
        s.SSL_CTX_free.argtypes = [vp]
        s.SSL_new.argtypes      = [vp];          s.SSL_new.restype      = vp
        s.SSL_free.argtypes     = [vp]
        s.SSL_set_fd.argtypes   = [vp, ci];      s.SSL_set_fd.restype   = ci
        s.SSL_ctrl.argtypes     = [vp, ci, cl, cc]
        s.SSL_ctrl.restype      = cl
        s.SSL_connect.argtypes  = [vp];          s.SSL_connect.restype  = ci
        s.SSL_write.argtypes    = [vp, cc, ci];  s.SSL_write.restype    = ci
        s.SSL_read.argtypes     = [vp, cc, ci];  s.SSL_read.restype     = ci
        s.SSL_shutdown.argtypes = [vp];          s.SSL_shutdown.restype = ci
        s.SSL_get_error.argtypes = [vp, ci];     s.SSL_get_error.restype = ci


def splitURL(url):
    if "://" not in url:
        raise SNIError("not an absolute URL: %s" % url)
    scheme, rest = url.split("://", 1)
    slash = rest.find("/")
    if slash < 0:
        return rest, "/"
    return rest[:slash], rest[slash:]


def sniGet(url, timeout=60, userAgent="RainMachine-SNI/1.0"):
    """Perform one HTTPS GET with SNI. Returns (status, body)."""
    host, path = splitURL(url)
    o = OpenSSLBinding.get()

    sock = socket.create_connection((host, 443), timeout)
    # create_connection leaves the socket in timeout (non-blocking) mode, which
    # would make OpenSSL's blocking calls return WANT_READ. Go back to blocking
    # and enforce the timeout in the kernel instead.
    sock.setblocking(1)
    tv = struct.pack("ll", int(timeout), 0)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, tv)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, tv)
    except Exception:
        pass

    ctx = None
    ssl_ = None
    try:
        method = o.libssl.SSLv23_client_method()
        if not method:
            raise SNIError("SSLv23_client_method failed")
        ctx = o.libssl.SSL_CTX_new(method)
        if not ctx:
            raise SNIError("SSL_CTX_new failed")
        ssl_ = o.libssl.SSL_new(ctx)
        if not ssl_:
            raise SNIError("SSL_new failed")

        if o.libssl.SSL_set_fd(ssl_, sock.fileno()) != 1:
            raise SNIError("SSL_set_fd failed")

        # ---- the entire point of this file ----
        rc = o.libssl.SSL_ctrl(ssl_, SSL_CTRL_SET_TLSEXT_HOSTNAME,
                               TLSEXT_NAMETYPE_host_name, host)
        if rc != 1:
            raise SNIError("could not set SNI hostname (SSL_ctrl returned %s)" % rc)

        if o.libssl.SSL_connect(ssl_) != 1:
            raise SNIError("TLS handshake failed (SSL_get_error=%d)"
                           % o.libssl.SSL_get_error(ssl_, -1))

        # HTTP/1.1 + "Connection: close". HTTP/1.0 is NOT safe here - some
        # edges answer it with 426 Upgrade Required. 1.1 may reply chunked,
        # which __dechunk below handles.
        request = ("GET %s HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "User-Agent: %s\r\n"
                   "Accept: application/json\r\n"
                   "Connection: close\r\n\r\n" % (path, host, userAgent))

        sent = 0
        while sent < len(request):
            n = o.libssl.SSL_write(ssl_, request[sent:], len(request) - sent)
            if n <= 0:
                raise SNIError("SSL_write failed (SSL_get_error=%d)"
                               % o.libssl.SSL_get_error(ssl_, n))
            sent += n

        # SSL_read <= 0 is not necessarily EOF - on slow hardware it is often
        # WANT_READ, or SYSCALL from the SO_RCVTIMEO timer. Treating those as EOF
        # truncates the body and makes the test fail intermittently.
        chunks = []
        buf = ctypes.create_string_buffer(16384)
        deadline = time.time() + timeout
        while True:
            n = o.libssl.SSL_read(ssl_, buf, 16384)
            if n > 0:
                chunks.append(buf.raw[:n])
                continue
            err = o.libssl.SSL_get_error(ssl_, n)
            if err in (SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE, SSL_ERROR_SYSCALL) \
                    and time.time() < deadline:
                time.sleep(0.1)
                continue
            break
        data = "".join(chunks)
    finally:
        try:
            if ssl_:
                o.libssl.SSL_shutdown(ssl_)
                o.libssl.SSL_free(ssl_)
            if ctx:
                o.libssl.SSL_CTX_free(ctx)
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass

    if not data:
        raise SNIError("empty response")

    start = data.find("HTTP/1.")
    if start < 0:
        raise SNIError("no HTTP response line")
    data = data[start:]

    try:
        status = int(data.split(" ", 2)[1])
    except Exception:
        raise SNIError("cannot parse status line: %r" % data[:60])

    sep = data.find("\r\n\r\n")
    if sep < 0:
        return status, ""
    headers = data[:sep].lower()
    body = data[sep + 4:]
    if "transfer-encoding: chunked" in headers:
        body = dechunk(body)
    return status, body


def dechunk(body):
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


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print "usage: python rm-sni-fetch.py <https url>"
        sys.exit(2)

    target = sys.argv[1]
    try:
        o = OpenSSLBinding.get()
        print "loaded libcrypto : %s" % o.cryptoPath
        print "loaded libssl    : %s" % o.sslPath
    except SNIError, e:
        print "FAILED to load OpenSSL: %s" % e
        sys.exit(1)

    try:
        status, body = sniGet(target)
    except SNIError, e:
        print "FAILED: %s" % e
        sys.exit(1)
    except Exception, e:
        print "FAILED (%s): %s" % (type(e).__name__, e)
        sys.exit(1)

    print "HTTP status      : %s" % status
    print "body bytes       : %d" % len(body)
    print "body preview     : %s" % body[:200].replace("\n", " ")
    print
    if status == 421:
        print ">>> still 421 - SNI was NOT accepted. This approach will not work."
    elif status in (200, 401, 204, 400):
        print ">>> SUCCESS: the request reached the API, so SNI was sent correctly."
        print ">>> (401 with a fake key is the expected, good result.)"
    else:
        print ">>> unexpected status - paste this output back."
