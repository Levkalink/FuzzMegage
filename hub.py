import asyncio
import json
import time

import psutil
from fastapi import WebSocket


class Hub:
    def __init__(self):
        self._clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self._clients.add(ws)

    def disconnect(self, ws: WebSocket):
        self._clients.discard(ws)

    async def broadcast(self, msg: dict):
        dead = set()
        for ws in self._clients:
            try:
                await ws.send_text(json.dumps(msg))
            except Exception:
                dead.add(ws)
        self._clients -= dead

    async def send(self, ws: WebSocket, msg: dict):
        try:
            await ws.send_text(json.dumps(msg))
        except Exception:
            self.disconnect(ws)


hub = Hub()


async def broadcast_server_stats():
    while True:
        try:
            ram  = psutil.virtual_memory()
            disk = psutil.disk_usage("/")
            load = psutil.getloadavg()
            await hub.broadcast({
                "type": "server_stats",
                "data": {
                    "cpu_percent":   psutil.cpu_percent(interval=None),
                    "ram_used_gb":   round(ram.used  / 1e9, 2),
                    "ram_total_gb":  round(ram.total / 1e9, 2),
                    "disk_used_gb":  round(disk.used  / 1e9, 1),
                    "disk_total_gb": round(disk.total / 1e9, 1),
                    "load_1m":       round(load[0], 2),
                    "load_5m":       round(load[1], 2),
                },
            })
        except Exception:
            pass
        await asyncio.sleep(2)
