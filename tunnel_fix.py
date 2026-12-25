"""urllib3 CONNECT-tunnel fix for HTTPS-through-proxy runs.

Why this exists
---------------
When tunneling HTTPS through an HTTP proxy, urllib3 sends a
``CONNECT host:port`` line whose headers depend on the urllib3 version.
Older urllib3 2.x sends it bare (no headers). Some proxies hang or drop
the connection unless the CONNECT carries a ``Host`` header: the
DataImpulse gateway (gw.dataimpulse.com:823) and Palo Alto panw-backed
free pools both do. Symptom: plain ``requests`` calls through those
proxies time out even though the proxy is healthy and direct requests
work fine.

The fix wraps ``HTTPSConnection.set_tunnel`` so every tunnel carries
``Host: host:port`` and ``Proxy-Connection: keep-alive`` (setdefault, so
newer urllib3 versions that already send Host are untouched). Direct
connections are unaffected (no proxy -> no tunnel).

Usage
-----
``import tunnel_fix`` -- the patch applies on import and is idempotent.
probe_runner.py does this. Any other script that routes HTTPS through a
proxy must import it too, or its requests will hang.

Verified 2026-12-24 on Ginny's Mac Mini (Python 3.9.6, urllib3 v2):
without the patch, 3/3 gateway requests timed out; with it, 3/3 answered
in under 3 s. Browser headers made no difference (isolated test).
"""

import urllib3.connection

_APPLIED = False


def apply():
    """Patch urllib3 so CONNECT requests carry a Host header. Idempotent."""
    global _APPLIED
    if _APPLIED:
        return
    _APPLIED = True

    orig_set_tunnel = urllib3.connection.HTTPSConnection.set_tunnel

    def set_tunnel(self, *args, **kwargs):
        # Inject Host + Proxy-Connection into the tunnel headers.
        # urllib3 v2: set_tunnel(host, port, headers, scheme) -> stores in
        # self._tunnel_headers. urllib3 v1: same signature, stores in
        # self.proxy_headers. Handle both by patching after the call.
        result = orig_set_tunnel(self, *args, **kwargs)
        host = args[0] if args else kwargs.get("host")
        if host is None:
            return result
        # Build the header value these proxies want.
        try:
            port = args[1] if len(args) > 1 else kwargs.get("port")
        except (IndexError, TypeError):
            port = None
        if port is None:
            port = 443
        host_header = "%s:%d" % (host, port)
        # urllib3 v2 stores in _tunnel_headers (a dict); v1 in proxy_headers.
        for attr in ("_tunnel_headers", "proxy_headers"):
            hdrs = getattr(self, attr, None)
            if hdrs is None:
                continue
            if isinstance(hdrs, dict):
                hdrs.setdefault("Host", host_header)
                hdrs.setdefault("Proxy-Connection", "keep-alive")
            else:
                # HTTPHeaderDict or similar mapping
                try:
                    hdrs.setdefault("Host", host_header)
                    hdrs.setdefault("Proxy-Connection", "keep-alive")
                except Exception:
                    pass
        return result

    urllib3.connection.HTTPSConnection.set_tunnel = set_tunnel


apply()