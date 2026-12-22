"""How often a GET /health is slow with 50 kept connections looping: python probe_tail.py URL"""
import asyncio
import sys
import time
from urllib.parse import urlsplit

ROUNDS, EACH = 12, 20
at = urlsplit(sys.argv[1])


async def lane(found):
    began = time.perf_counter()
    reader, writer = await asyncio.open_connection(at.hostname, at.port)
    found["connect"].append(time.perf_counter() - began)
    for i in range(EACH):
        began = time.perf_counter()
        writer.write(b"GET /health HTTP/1.1\r\nHost: a\r\n\r\n")
        head = await reader.readuntil(b"\r\n\r\n")
        await reader.readexactly(int(head.lower().split(b"content-length:")[1].split()[0]))
        found["first" if i == 0 else "later"].append(time.perf_counter() - began)
    writer.close()


async def main():
    found = {"connect": [], "first": [], "later": []}
    for _ in range(ROUNDS):
        await asyncio.gather(*(lane(found) for _ in range(50)))
    for part, values in found.items():
        values.sort()
        print(f"{part:8} n {len(values):6} median {values[len(values) // 2]:.3f} p99 "
              f"{values[int(len(values) * .99)]:.3f} worst {values[-1]:.3f} over 0.9 s "
              f"{sum(v > .9 for v in values)}", flush=True)
asyncio.run(asyncio.wait_for(main(), 60))
