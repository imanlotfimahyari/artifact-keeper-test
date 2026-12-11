"""Pace ordinary writes to the paired backend in the isolated DTF network."""

import asyncio


async def relay(reader, writer, bytes_per_second=None):
    """Preserve the TCP byte stream. Delay only the paced direction."""
    while chunk := await reader.read(8192):
        if bytes_per_second:
            await asyncio.sleep(len(chunk) / bytes_per_second)
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def proxy(client_reader, client_writer):
    peer_writer = None
    to_peer = to_client = None
    try:
        peer_reader, peer_writer = await asyncio.open_connection("peer-backend", 8080)
        to_peer = asyncio.create_task(relay(client_reader, peer_writer, 32 * 1024))
        to_client = asyncio.create_task(relay(peer_reader, client_writer))
        await asyncio.gather(to_peer, to_client)
    except OSError:
        # Either peer can close the socket before the other half finishes.
        pass
    finally:
        tasks = [task for task in (to_peer, to_client) if task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        client_writer.close()
        if peer_writer:
            peer_writer.close()


async def main():
    server = await asyncio.start_server(proxy, "0.0.0.0", 8080)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
