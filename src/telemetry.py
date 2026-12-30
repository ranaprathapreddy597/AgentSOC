"""
AgentSOC - Real-Time Telemetry & WebSocket Engine (telemetry.py)
IEEE Publication Grade Real-Time Dashboard Integration.
Handles low-latency streaming of Enriched Incident Objects (EIO) to Edge-AI monitoring consoles.
"""

import logging
from typing import List, Dict, Any
from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger(__name__)


import time
import collections

class WebSocketManager:
    """
    Manages active WebSocket connections for the React Dashboard.
    Ensures that real-time telemetry streaming does not block the main AI pipeline,
    and safely handles disconnected or dropped clients in unstable edge environments.
    """

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self.event_timestamps = collections.deque(maxlen=1000)
        # NPU estimated TDP for Ryzen AI is ~15W (Joules/sec).
        self.estimated_npu_power_w = 15.0

    async def connect(self, websocket: WebSocket):
        """Accepts a new client connection and adds it to the active pool."""
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info(f"[Telemetry] Client connected. Active streams: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        """Safely removes a disconnected client from the pool."""
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info(f"[Telemetry] Client disconnected. Active streams: {len(self.active_connections)}")

    def _calculate_hardware_telemetry(self, pipeline_latency_ms: float) -> Dict[str, Any]:
        """Calculates latency, EPS, and approximate inference energy efficiency."""
        now = time.time()
        self.event_timestamps.append(now)
        
        # Calculate EPS over last 5 seconds
        recent_events = [t for t in self.event_timestamps if now - t <= 5.0]
        eps = len(recent_events) / 5.0 if recent_events else 0.0
        
        # Energy Efficiency: Joules per inference = Power (W) * Time (s)
        inference_time_s = pipeline_latency_ms / 1000.0
        joules_per_inference = self.estimated_npu_power_w * inference_time_s
        
        return {
            "latency_ms": round(pipeline_latency_ms, 2),
            "events_per_second": round(eps, 2),
            "energy_efficiency_joules": round(joules_per_inference, 4),
            "npu_active": True
        }

    async def broadcast(self, message: Dict[str, Any]):
        """
        Iterates over all active clients and streams the JSON telemetry payload.
        Includes built-in fault tolerance: if a client connection fails during transmission,
        it drops the client without crashing the server or disrupting other clients.
        """
        # Inject hardware telemetry if pipeline latency is available
        if "pipeline_latency_ms" in message:
            message["hardware_telemetry"] = self._calculate_hardware_telemetry(message["pipeline_latency_ms"])
            
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception as e:
                logger.warning(f"[Telemetry] Failed to transmit to client ({e}). Dropping connection.")
                self.disconnect(connection)
