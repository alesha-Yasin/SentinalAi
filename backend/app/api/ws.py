"""Live alerts over WebSocket (UC-03). Clients receive every new alert / incident update as JSON."""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter(tags=["Live"])
_clients: set[WebSocket] = set()


@router.websocket("/ws/alerts")
async def alerts_ws(ws: WebSocket):
    await ws.accept()
    _clients.add(ws)
    try:
        while True:
            await ws.receive_text()  # keep-alive pings from the dashboard
    except WebSocketDisconnect:
        _clients.discard(ws)


async def broadcast(message: dict):
    """TODO: call from a Redis stream consumer so dashboard clients get live updates."""
    for ws in list(_clients):
        try:
            await ws.send_json(message)
        except Exception:
            _clients.discard(ws)
