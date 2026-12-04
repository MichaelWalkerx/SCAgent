"""Deterministic local OpenAI-compatible server for acceptance tests only."""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
RUNTIME.mkdir(exist_ok=True)
LOG = RUNTIME / "fake-llm-requests.jsonl"


def record(data):
    with LOG.open("a", encoding="utf-8") as output:
        output.write(json.dumps(data, ensure_ascii=False) + "\n")


def report(messages):
    summary_mode = "为扫描任务" in messages[1].get("content", "")
    tool_text = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "tool"), "")
    if summary_mode:
        return {
            "risk_verdict": "NEEDS_MANUAL", "confidence": 0.8,
            "summary": "本地测试模型已读取确定性扫描统计与源码证据；修复优先级仍需安全团队确认。",
            "remediation_plan": "第一阶段升级严重与高危组件并验证兼容性；第二阶段处理中低危项；升级前执行回归测试，临时限制不可信输入并保留人工复核。",
            "evidence": [],
        }
    if "JndiLookup" not in tool_text:
        return {
            "risk_verdict": "NEEDS_MANUAL", "confidence": 0.35,
            "summary": "只读工具未返回足够的源码证据，需要人工确认。",
            "remediation_plan": "核对原扫描 Commit、依赖路径与官方修复公告后升级。",
            "evidence": [],
        }
    return {
        "risk_verdict": "LIKELY_REACHABLE", "confidence": 0.9,
        "summary": "本地测试模型通过 search_code_usage 找到 JndiLookup 代码证据；这是可达性初筛，仍需人工确认不可信输入是否能够到达该用法。",
        "remediation_plan": "依据漏洞公告升级到修复版本，执行日志输出与业务回归测试；升级前限制不可信输入并检查间接依赖。",
        "evidence": [{"file": "src/main/java/demo/Vulnerable.java", "line": 7, "snippet": "JndiLookup.lookup(\"${jndi:ldap://example.invalid/a}\")", "reason": "测试源码中出现 JndiLookup 用法，需人工核实输入源。"}],
    }


def response_payload(messages, stream):
    if not any(m.get("role") == "tool" for m in messages):
        call = {"id": "call_local_search", "type": "function", "function": {"name": "search_code_usage", "arguments": json.dumps({"keyword": "JndiLookup", "file_ext": ".java"})}}
        if not stream:
            return {"choices": [{"message": {"role": "assistant", "content": "", "tool_calls": [call]}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}
        arguments = call["function"]["arguments"]
        chunks = [
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": call["id"], "type": "function", "function": {"name": "search_code_usage", "arguments": arguments[:20]}}]}}]},
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": arguments[20:]}}]}}]},
            {"choices": [{"delta": {}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}},
        ]
        return chunks
    content = json.dumps(report(messages), ensure_ascii=False)
    if not stream:
        return {"choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 160, "completion_tokens": 80}}
    middle = len(content) // 2
    return [
        {"choices": [{"delta": {"content": content[:middle]}}]},
        {"choices": [{"delta": {"content": content[middle:]}}]},
        {"choices": [{"delta": {}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 160, "completion_tokens": 80}},
    ]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, value, status=200):
        payload = json.dumps(value, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path != "/state":
            self.send_json({"error": "not found"}, 404)
            return
        entries = [json.loads(line) for line in LOG.read_text(encoding="utf-8").splitlines()] if LOG.exists() else []
        self.send_json({"requests": len(entries), "tool_calls": sum(x.get("tool_call", False) for x in entries), "streams": sum(x.get("stream", False) for x in entries), "tool_evidence_observed": any(x.get("tool_evidence", False) for x in entries), "authenticated": all(x.get("authorized", False) for x in entries)})

    def do_POST(self):
        if self.path != "/v1/chat/completions":
            self.send_json({"error": "not found"}, 404)
            return
        try:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            request = json.loads(body)
            messages = request.get("messages", [])
            stream = request.get("stream", False)
            if not messages and request.get("tools"):
                self.send_json({"error": "bad request"}, 400)
                return
            tool_call = not request.get("tools", []) == [] and not any(m.get("role") == "tool" for m in messages)
            if not messages:
                result = {"choices": [{"message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 1}}
                self.send_json(result)
                return
            result = response_payload(messages, stream)
            record({"time": time.time(), "stream": stream, "tool_call": tool_call, "tool_evidence": any(m.get("role") == "tool" and "JndiLookup" in m.get("content", "") for m in messages), "authorized": self.headers.get("Authorization") == "Bearer local-test-key"})
            if stream:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                for chunk in result:
                    self.wfile.write(("data: " + json.dumps(chunk, ensure_ascii=False) + "\n\n").encode())
                    self.wfile.flush()
                    time.sleep(0.03)
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            else:
                self.send_json(result)
        except Exception as error:
            record({"error": str(error)})
            self.send_json({"error": str(error)}, 500)


if __name__ == "__main__":
    LOG.write_text("", encoding="utf-8")
    print("Local acceptance LLM listening on 127.0.0.1:18090", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 18090), Handler).serve_forever()
