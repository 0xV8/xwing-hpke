"""httpx transport that encrypts requests and decrypts responses (sync and async)."""

from __future__ import annotations

import httpx

from ._native import is_media_type, wraps_response
from .errors import InvalidArgumentError, InvalidFormatError
from .http import SealedRequest, seal_request
from .keys import PublicKey

# Headers that describe the transport framing of the sealed or decoded message, not its content.
_FRAMING = ("content-type", "content-length", "content-encoding", "transfer-encoding")


class XWingHPKETransport(httpx.BaseTransport, httpx.AsyncBaseTransport):
    """Wraps another transport (default: a plain ``httpx.HTTPTransport``/``AsyncHTTPTransport``).

    Every request is sealed to ``public_key`` and its response opened. Error replies a server
    sends in plain text (status 400 and above) are passed through unchanged; any other
    unencrypted response to an encrypted request is rejected. Use ``bind_target=False`` only
    against servers configured the same way.

    Redirects are never followed: the ``Location`` header of a 3xx response is not authenticated,
    so it is removed from the returned response and made available as
    ``response.extensions["xwing_hpke_location"]`` (``None`` when there was none).
    """

    def __init__(
        self,
        public_key: PublicKey,
        transport: httpx.BaseTransport | httpx.AsyncBaseTransport | None = None,
        *,
        bind_target: bool = True,
    ) -> None:
        self._public_key = public_key
        self._transport = transport
        self._bind_target = bind_target

    def _sync(self) -> httpx.BaseTransport:
        if self._transport is None:
            self._transport = httpx.HTTPTransport()
        if not isinstance(self._transport, httpx.BaseTransport):
            raise InvalidArgumentError("the wrapped transport does not support synchronous requests")
        return self._transport

    def _async(self) -> httpx.AsyncBaseTransport:
        if self._transport is None:
            self._transport = httpx.AsyncHTTPTransport()
        if not isinstance(self._transport, httpx.AsyncBaseTransport):
            raise InvalidArgumentError("the wrapped transport does not support asynchronous requests")
        return self._transport

    def _seal(self, request: httpx.Request, body: bytes) -> tuple[SealedRequest, httpx.Request]:
        content_type = request.headers.get("content-type") or "application/octet-stream"
        target = request.url.raw_path.decode("ascii") if self._bind_target else ""
        sealed = seal_request(self._public_key, request.method, target, body, content_type)
        headers = [(k, v) for k, v in request.headers.multi_items() if k.lower() not in _FRAMING]
        headers += list(sealed.headers.items())
        outgoing = httpx.Request(
            request.method, request.url, headers=headers, content=sealed.body, extensions=request.extensions
        )
        return sealed, outgoing

    @staticmethod
    def _open(sealed: SealedRequest, method: str, response: httpx.Response, body: bytes) -> httpx.Response:
        status = response.status_code
        extra: list[tuple[str, str]] = []
        if not wraps_response(method, status):
            plain = sealed.open_response(status, body)[1]
        elif is_media_type(response.headers.get("content-type", "")):
            content_type, plain = sealed.open_response(status, body)
            if content_type:
                extra.append(("content-type", content_type))
        elif status >= 400:
            plain = body
            extra += [(k, v) for k, v in response.headers.multi_items() if k.lower() == "content-type"]
        else:
            raise InvalidFormatError("unencrypted response to an encrypted request")
        headers = [(k, v) for k, v in response.headers.multi_items() if k.lower() not in _FRAMING]
        extensions = dict(response.extensions)
        if 300 <= status < 400:
            # `Location` is not authenticated, so httpx must not be able to follow it.
            location = [v for k, v in headers if k.lower() == "location"]
            headers = [(k, v) for k, v in headers if k.lower() != "location"]
            extensions["xwing_hpke_location"] = location[0] if location else None
        return httpx.Response(status, headers=headers + extra, content=plain, extensions=extensions)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        sealed, outgoing = self._seal(request, request.read())
        response = self._sync().handle_request(outgoing)
        try:
            body = response.read()
        finally:
            response.close()
        return self._open(sealed, request.method, response, body)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        sealed, outgoing = self._seal(request, await request.aread())
        response = await self._async().handle_async_request(outgoing)
        try:
            body = await response.aread()
        finally:
            await response.aclose()
        return self._open(sealed, request.method, response, body)

    def close(self) -> None:
        if isinstance(self._transport, httpx.BaseTransport):
            self._transport.close()

    async def aclose(self) -> None:
        if isinstance(self._transport, httpx.AsyncBaseTransport):
            await self._transport.aclose()


__all__ = ["XWingHPKETransport"]
