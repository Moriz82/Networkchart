"""FastAPI web layer for Networkchart."""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from networkchart.capture import CaptureWorker
from networkchart.dns_cache import DnsCache
from networkchart.hosts import HostStore
from networkchart.insights import InsightsStore
from networkchart.interfaces import list_interfaces, pick_default_interface
from networkchart.lansweep import merge_sweep_into_hoststore, run_sweep
from networkchart.stats import StatsStore

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"


class ControlRequest(BaseModel):
    action: str
    interface: Optional[str] = None
    filter: Optional[str] = None
    monitor: Optional[bool] = None
    promisc: Optional[bool] = None


class SweepRequest(BaseModel):
    interface: Optional[str] = None
    cidr: Optional[str] = None


def build_app(
    *,
    store: StatsStore,
    worker: CaptureWorker,
    hosts: Optional[HostStore] = None,
    insights: Optional[InsightsStore] = None,
    default_interface: Optional[str] = None,
    tick_interval: float = 1.0,
) -> FastAPI:
    app = FastAPI(title="Networkchart", version="0.2.0")
    dns_cache = DnsCache(ttl=300.0)

    if STATIC_DIR.exists():
        app.mount(
            "/static",
            StaticFiles(directory=str(STATIC_DIR)),
            name="static",
        )

    @app.get("/")
    def index():
        index_path = STATIC_DIR / "index.html"
        if not index_path.exists():
            return JSONResponse({"error": "static/index.html not found"}, status_code=500)
        return FileResponse(str(index_path))

    @app.get("/api/interfaces")
    def get_interfaces():
        ifaces = list_interfaces()
        return {
            "interfaces": [i.to_dict() for i in ifaces],
            "default": default_interface or pick_default_interface(ifaces),
        }

    @app.get("/api/snapshot")
    def get_snapshot():
        return _build_snapshot(store=store, worker=worker, dns_cache=dns_cache, hosts=hosts)

    @app.get("/api/hosts")
    def get_hosts():
        if hosts is None:
            return {"hosts": [], "count": 0}
        return {"hosts": hosts.snapshot(), "count": hosts.host_count()}

    @app.get("/api/host/{ip}")
    def get_host(ip: str):
        if hosts is None:
            raise HTTPException(status_code=404, detail="host store not enabled")
        detail = hosts.get_detailed(ip)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"unknown host {ip}")
        scoped = store.snapshot(now=time.time(), host_filter=ip)
        host_insights = insights.snapshot(client=ip) if insights is not None else {
            "dns": [], "http": [], "sni": [], "top_domains": [], "alerts": [],
        }
        return {
            "host": detail,
            "throughput": scoped["throughput"],
            "totals_window": scoped["totals"],
            "window_seconds": scoped["window_seconds"],
            "insights": host_insights,
        }

    @app.get("/api/insights")
    def get_insights(
        client: Optional[str] = Query(None, description="Filter by client IP"),
        include_noise: bool = Query(False, description="Include reverse-DNS / mDNS / .local noise"),
    ):
        if insights is None:
            return {"dns": [], "http": [], "sni": [], "top_domains": [], "alerts": []}
        return insights.snapshot(client=client, exclude_noise=not include_noise)

    @app.post("/api/sweep")
    def post_sweep(req: SweepRequest):
        interface = req.interface or default_interface or worker.status().get("interface")
        if not interface:
            raise HTTPException(status_code=400, detail="no interface for sweep")
        try:
            result = run_sweep(interface, cidr=req.cidr)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"sweep failed: {exc}")
        if hosts is not None:
            merge_sweep_into_hoststore(result, hosts, timestamp=time.time())
        return {
            "duration_sec": result.duration_sec,
            "target_count": result.target_count,
            "arp_replies": len(result.arp_replies),
            "mdns_names": len(result.mdns_names),
        }

    @app.post("/api/control")
    def control(req: ControlRequest):
        action = req.action
        if action == "start":
            interface = req.interface or default_interface
            if not interface:
                raise HTTPException(status_code=400, detail="no interface specified")
            worker.start(
                interface=interface,
                bpf_filter=req.filter,
                promisc=True if req.promisc is None else req.promisc,
                monitor=bool(req.monitor),
            )
        elif action == "pause":
            worker.pause()
        elif action == "reconfigure":
            interface = req.interface or default_interface
            if not interface:
                raise HTTPException(status_code=400, detail="no interface specified")
            worker.reconfigure(
                interface=interface,
                bpf_filter=req.filter,
                promisc=True if req.promisc is None else req.promisc,
                monitor=bool(req.monitor),
            )
        else:
            raise HTTPException(status_code=400, detail=f"unknown action: {action}")
        return {"status": worker.status()}

    @app.websocket("/ws/stats")
    async def stats_ws(websocket: WebSocket):
        await websocket.accept()
        try:
            while True:
                snap = _build_snapshot(store=store, worker=worker, dns_cache=dns_cache, hosts=hosts)
                await websocket.send_json(snap)
                await asyncio.sleep(tick_interval)
        except WebSocketDisconnect:
            return
        except Exception:
            log.exception("WebSocket loop failed")
            try:
                await websocket.close()
            except Exception:
                pass

    return app


def _build_snapshot(
    *,
    store: StatsStore,
    worker: CaptureWorker,
    dns_cache: DnsCache,
    hosts: Optional[HostStore] = None,
) -> dict:
    snap = store.snapshot(now=time.time())
    snap["destinations"] = dns_cache.decorate(snap["destinations"])
    snap["talkers"] = dns_cache.decorate(snap["talkers"])
    snap["status"] = worker.status()
    snap["server_time"] = time.time()
    if hosts is not None:
        snap["host_count"] = hosts.host_count()
    return snap
