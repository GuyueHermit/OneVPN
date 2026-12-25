"""Optional HTTP/3 end-to-end check. Requires aioquic and a private URL on stdin."""
import asyncio
import sys
from urllib.parse import urlsplit
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Browser(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.pending = {}

    def quic_event_received(self, event):
        for item in self.h3.handle_event(event):
            if isinstance(item, (HeadersReceived, DataReceived)) and item.stream_id in self.pending:
                headers, data, done = self.pending[item.stream_id]
                if isinstance(item, HeadersReceived):
                    headers.update(item.headers)
                else:
                    data.extend(item.data)
                if item.stream_ended:
                    done.set()

    async def get(self, authority, path, extra=()):
        stream = self._quic.get_next_available_stream_id()
        headers, data, done = self.pending[stream] = ({}, bytearray(), asyncio.Event())
        self.h3.send_headers(stream_id=stream, headers=[
            (b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority.encode()),
            (b":path", path.encode()), (b"user-agent", b"Mozilla/5.0 (X11; Linux x86_64)"),
            (b"accept", b"text/html"), *extra], end_stream=True)
        self.transmit()
        await asyncio.wait_for(done.wait(), 45)
        del self.pending[stream]
        return headers, data


async def check():
    url = urlsplit(sys.stdin.readline().strip())
    assert url.scheme == "https" and url.path.endswith("/clash.yaml")
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=url.hostname)
    if len(sys.argv) > 1 and sys.argv[1] != '--range':
        cfg.load_verify_locations(sys.argv[1])
    else:
        import ssl
        cfg.load_verify_locations(cadata=b"".join(
            ssl.DER_cert_to_PEM_cert(cert).encode() for cert in ssl.create_default_context().get_ca_certs(binary_form=True)))
    async with connect(url.hostname, url.port or 443, configuration=cfg, create_protocol=Browser) as client:
        assert client._quic.tls.alpn_negotiated == "h3"
        h, page = await client.get(url.netloc, url.path)
        assert h[b":status"] == b"200" and b"<article" in page and b"copy.js" in page
        path = url.path.rsplit("/", 1)[0] + "/"
        h, data = await client.get(url.netloc, path + "speed?sample=1")
        assert h[b":status"] == b"200" and len(data) == 2097152
        print("HTTP/3 verified, page and 2 MiB received", flush=True)
        if "--range" in sys.argv:
            h, data = await client.get(url.netloc, path + "linux-amd64-deb", [(b"range", b"bytes=0-31")])
            assert h[b":status"] == b"206" and len(data) == 32 and data.startswith(b"!<arch>")
            print("HTTP/3 Linux DEB range verified", flush=True)


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(check(), 65))
