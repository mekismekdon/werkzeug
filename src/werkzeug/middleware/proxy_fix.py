"""
X-Forwarded-For Proxy Fix
=========================

This module provides a middleware that adjusts the WSGI environ based on
``X-Forwarded-`` headers that proxies in front of an application may
set.

It is recommended that the WSGI application and server sit behind a real HTTP
server for efficiency and security, and there may be other proxies in front of
that depending on the services you use to host the server. In this case, WSGI
may see the request as coming from that server rather than the real client.
Proxies set various headers to track where the request actually came from.

This middleware should only be used if the application is actually
behind such a proxy, and should be configured with the number of proxies
that are chained in front of it. Not all proxies set all the headers.
Since incoming headers can be faked, you must set how many proxies are
setting each header so the middleware knows what to trust.

If a header has invalid syntax, it is ignored. That is, it will be as if
``ProxyFix`` wasn't set for that header, so you'll see the original incorrect
but trusted value from the closest proxy.

.. autoclass:: ProxyFix

:copyright: 2007 Pallets
:license: BSD-3-Clause
"""

from __future__ import annotations

import ipaddress
import re
import typing as t
import wsgiref.types as wt

from ..http import parse_list_header
from ..sansio.utils import host_is_trusted

# A prefix is a path, so it must not contain characters that would let it
# change the host or scheme when it is used to build a URL, or that are
# not valid in a WSGI ``SCRIPT_NAME`` value.
_prefix_invalid_re = re.compile(r"[\x00-\x20\x7f\\?#]|%(?:00|2f|5c)", re.IGNORECASE)


class ProxyFix:
    """Adjust the WSGI environ based on ``X-Forwarded-`` headers that proxies in
    front of the application may set.

    -   ``X-Forwarded-For`` sets ``REMOTE_ADDR``.
    -   ``X-Forwarded-Proto`` sets ``wsgi.url_scheme``.
    -   ``X-Forwarded-Host`` sets ``HTTP_HOST``, ``SERVER_NAME``, and
        ``SERVER_PORT``.
    -   ``X-Forwarded-Port`` sets ``HTTP_HOST`` and ``SERVER_PORT``.
    -   ``X-Forwarded-Prefix`` sets ``SCRIPT_NAME``.

    You must tell the middleware how many proxies set each header so it
    knows what values to trust. It is a security issue to trust values
    that came from the client rather than a proxy.

    The original values of the headers are stored in the WSGI
    environ as ``werkzeug.proxy_fix.orig``, a dict.

    :param app: The WSGI application to wrap.
    :param x_for: Number of values to trust for ``X-Forwarded-For``.
    :param x_proto: Number of values to trust for ``X-Forwarded-Proto``.
    :param x_host: Number of values to trust for ``X-Forwarded-Host``.
    :param x_port: Number of values to trust for ``X-Forwarded-Port``.
    :param x_prefix: Number of values to trust for
        ``X-Forwarded-Prefix``.

    .. code-block:: python

        from werkzeug.middleware.proxy_fix import ProxyFix
        # App is behind one proxy that sets the -For and -Host headers.
        app = ProxyFix(app, x_for=1, x_host=1)

    .. versionchanged:: 3.2
        ``SERVER_NAME`` and ``SERVER_PORT`` are not modified.

    .. versionchanged:: 1.0
        The ``num_proxies`` argument and attribute; the ``get_remote_addr`` method; and
        the environ keys ``orig_remote_addr``, ``orig_wsgi_url_scheme``, and
        ``orig_http_host`` were removed.

    .. versionchanged:: 0.15
        All headers support multiple values. Each header is configured with a separate
        number of trusted proxies.

        Original WSGI environ values are stored in the ``werkzeug.proxy_fix.orig`` dict.

        Support ``X-Forwarded-Port`` and ``X-Forwarded-Prefix``.

        ``X-Forwarded-Host`` and ``X-Forwarded-Port`` modify
        ``SERVER_NAME`` and ``SERVER_PORT``.
    """

    def __init__(
        self,
        app: wt.WSGIApplication,
        x_for: int = 1,
        x_proto: int = 1,
        x_host: int = 0,
        x_port: int = 0,
        x_prefix: int = 0,
    ) -> None:
        self.app = app
        self.x_for = x_for
        self.x_proto = x_proto
        self.x_host = x_host
        self.x_port = x_port
        self.x_prefix = x_prefix

    def _get_real_value(self, trusted: int, value: str | None) -> str | None:
        """Get the real value from a list header based on the configured
        number of trusted proxies.

        :param trusted: Number of values to trust in the header.
        :param value: Comma separated list header value to parse.
        :return: The real value, or ``None`` if there are fewer values
            than the number of trusted proxies.

        .. versionchanged:: 1.0
            Renamed from ``_get_trusted_comma``.

        .. versionadded:: 0.15
        """
        if not (trusted and value):
            return None
        values = parse_list_header(value)
        if len(values) >= trusted:
            return values[-trusted]
        return None

    @staticmethod
    def _validate_for(value: str) -> str | None:
        # Some proxies bracket an IPv6 address. ``REMOTE_ADDR`` is the
        # bare address.
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]

        try:
            ipaddress.ip_address(value)
        except ValueError:
            return None

        return value

    @staticmethod
    def _validate_proto(value: str) -> str | None:
        value = value.lower()

        if value not in {"http", "https", "ws", "wss"}:
            return None

        return value

    @staticmethod
    def _validate_host(value: str) -> str | None:
        if not host_is_trusted(value):
            return None

        return value

    @staticmethod
    def _validate_port(value: str) -> str | None:
        if not value.isascii() or not value.isdigit():
            return None

        port = int(value)

        if not 1 <= port <= 65535:
            return None

        return str(port)

    @staticmethod
    def _validate_prefix(value: str) -> str | None:
        # ``SCRIPT_NAME`` is empty or a path starting with a single
        # slash and not ending with a slash. A value such as
        # ``//example.com`` or ``.example.com`` would change the host
        # when used to build a URL.
        if not value.startswith("/") or value.startswith("//"):
            return None

        if _prefix_invalid_re.search(value):
            return None

        if any(segment in {".", ".."} for segment in value.split("/")):
            return None

        return value.rstrip("/")

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> t.Iterable[bytes]:
        """Modify the WSGI environ based on the various ``Forwarded``
        headers before calling the wrapped application. Store the
        original environ values in ``werkzeug.proxy_fix.orig_{key}``.
        """
        environ_get = environ.get
        environ.update(
            {
                "werkzeug.proxy_fix.orig": {
                    "REMOTE_ADDR": environ_get("REMOTE_ADDR"),
                    "wsgi.url_scheme": environ_get("wsgi.url_scheme"),
                    "HTTP_HOST": environ_get("HTTP_HOST"),
                    "SCRIPT_NAME": environ_get("SCRIPT_NAME"),
                }
            }
        )

        # A selected value with invalid syntax is ignored, as
        # documented, rather than trusted verbatim. Otherwise a value
        # for one field could change another field when it is used to
        # build a URL, such as a scheme containing a host.
        if (
            x_for := self._get_real_value(
                self.x_for, environ_get("HTTP_X_FORWARDED_FOR")
            )
        ) and (x_for := self._validate_for(x_for)) is not None:
            environ["REMOTE_ADDR"] = x_for

        if (
            x_proto := self._get_real_value(
                self.x_proto, environ_get("HTTP_X_FORWARDED_PROTO")
            )
        ) and (x_proto := self._validate_proto(x_proto)) is not None:
            environ["wsgi.url_scheme"] = x_proto

        if (
            x_host := self._get_real_value(
                self.x_host, environ_get("HTTP_X_FORWARDED_HOST")
            )
        ) and (x_host := self._validate_host(x_host)) is not None:
            environ["HTTP_HOST"] = x_host

        if (
            x_port := self._get_real_value(
                self.x_port, environ_get("HTTP_X_FORWARDED_PORT")
            )
        ) and (x_port := self._validate_port(x_port)) is not None:
            if host := environ_get("HTTP_HOST"):
                # "]" to check for IPv6 address without port
                if ":" in host and not host.endswith("]"):
                    host = host.rpartition(":")[0]

                environ["HTTP_HOST"] = f"{host}:{x_port}"

        if (
            x_prefix := self._get_real_value(
                self.x_prefix, environ_get("HTTP_X_FORWARDED_PREFIX")
            )
        ) and (x_prefix := self._validate_prefix(x_prefix)) is not None:
            environ["SCRIPT_NAME"] = x_prefix

        return self.app(environ, start_response)
