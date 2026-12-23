"""Imita a API do Claude em HTTP de verdade, para o SDK ser exercitado sem gastar créditos."""

import http.server
import json
import threading
from collections.abc import Callable

KEY = "sk-ant-api03-chave-de-teste-nao-real-9f2a"


def _model(model_id: str, name: str, *, structured: bool = True, fallback: bool = True) -> dict:
    supported = {"supported": True}
    return {
        "type": "model",
        "id": model_id,
        "display_name": name,
        "created_at": "2026-12-01T00:00:00Z",
        "lifecycle": "active",
        "max_input_tokens": 1_000_000,
        "max_tokens": 128_000,
        "allowed_fallback_models": ["claude-sonnet-5-5"] if fallback else [],
        "capabilities": {"structured_outputs": {"supported": structured}, "effort": {**supported, "medium": supported}},
    }


MODELS = [
    _model("claude-opus-5-6", "Claude Opus 5.6"),
    _model("claude-sonnet-5-6", "Claude Sonnet 5.6"),
    _model("claude-haiku-5-5", "Claude Haiku 5.5", fallback=False),
    _model("claude-antigo", "Claude antigo", structured=False),
]


def review(payload: dict) -> dict:
    refs = [f["ref"] for f in payload["findings"]]
    return {
        "summary": "O site responde sem proteção. Comece pelo HTTPS.",
        "priorities": [{"action": "Ativar HTTPS", "reason": "Protege as senhas.", "refs": [*refs, "F99"]}],
        "risk_chains": [{"title": "Cadeia de um só", "explanation": "Descartada.", "refs": ["F1", "F99"]}],
        "findings": [
            {
                "ref": ref,
                "assessment": "confirmed",
                "assessment_reason": "A evidência mostra o problema.",
                "diagnosis": "O servidor não envia o cabeçalho.",
                "steps": ["Edite o VirtualHost.", "Confira com curl -I."],
                "snippets": [{"label": "Apache", "code": "Header always set X-Teste 1"}],
            }
            for ref in [*refs, "F99"]
        ],
    }


class FakeClaude:
    def __init__(self) -> None:
        self.requests: list[tuple[str, dict[str, str], dict]] = []
        self.answer: Callable[[dict], object] = review
        self.stop_reason = "end_turn"
        # Resposta de erro para POST /v1/messages: (status, tipo, mensagem).
        self.error: tuple[int, str, str] | None = None
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _json(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("x-should-retry", "false")
                self.end_headers()
                self.wfile.write(data)

            def _fail(self, status: int, kind: str, message: str) -> None:
                self._json(status, {"type": "error", "error": {"type": kind, "message": message}})

            def _authorized(self) -> bool:
                if self.headers.get("x-api-key") == KEY:
                    return True
                self._fail(401, "authentication_error", "invalid x-api-key")
                return False

            def do_GET(self) -> None:
                path = self.path.split("?")[0]
                if not self._authorized():
                    return
                if path == "/v1/models":
                    self._json(200, {"data": MODELS, "has_more": False, "first_id": None, "last_id": None})
                    return
                found = next((m for m in MODELS if path == f"/v1/models/{m['id']}"), None)
                self._json(200, found) if found else self._fail(404, "not_found_error", "model")

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                if not self._authorized():
                    return
                if fake.error:
                    self._fail(*fake.error)
                    return
                message = {
                    "id": "msg_1",
                    "type": "message",
                    "role": "assistant",
                    "model": body["model"],
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {"input_tokens": 1200, "output_tokens": 1},
                }
                if not body.get("stream"):
                    self._json(200, {**message, "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"})
                    return
                answer = fake.answer(json.loads(body["messages"][0]["content"]))
                text = answer if isinstance(answer, str) else json.dumps(answer)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                half = len(text) // 2
                events: list[dict] = [{"type": "message_start", "message": message}]
                # Dois blocos, como quando outro modelo assume no meio da resposta.
                for index, part in enumerate((text[:half], text[half:])):
                    events += [
                        {
                            "type": "content_block_start",
                            "index": index,
                            "content_block": {"type": "text", "text": ""},
                        },
                        {
                            "type": "content_block_delta",
                            "index": index,
                            "delta": {"type": "text_delta", "text": part},
                        },
                        {"type": "content_block_stop", "index": index},
                    ]
                events += [
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": fake.stop_reason, "stop_sequence": None},
                        "usage": {"output_tokens": 800},
                    },
                    {"type": "message_stop"},
                ]
                for event in events:
                    self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())

            def log_message(self, *_: object) -> None: ...

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
