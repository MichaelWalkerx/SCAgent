import json
import os
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".runtime"
API = os.environ.get("SCAGENT_ACCEPTANCE_API", "http://127.0.0.1:8080/api/v1")
ADMIN_PASSWORD = os.environ.get("SCAGENT_ACCEPTANCE_ADMIN_PASSWORD", "")
FIXTURE = RUNTIME / "five-language-fixture.zip"
results = []


def note(name, detail=None):
    entry = {"check": name, "passed": True}
    if detail is not None:
        entry["detail"] = detail
    results.append(entry)
    print("PASS", name, json.dumps(detail, ensure_ascii=False) if detail is not None else "", flush=True)


def exchange(method, path, token=None, payload=None, expected=200, code=None, timeout=240):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json; charset=utf-8"
    request = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    try:
        envelope = json.loads(body)
    except Exception:
        raise AssertionError(f"{method} {path}: HTTP {status}, non-JSON {body[:500]!r}")
    if status != expected or (code is not None and envelope.get("code") != code) or (code is None and envelope.get("code") != 0):
        raise AssertionError(f"{method} {path}: HTTP {status}, {envelope}")
    return envelope.get("data")


def upload(token, name, auto_start, ai=False, ecosystems=None):
    boundary = "----SCAgent" + uuid.uuid4().hex
    fields = {
        "name": name, "ecosystems": json.dumps(ecosystems or ["java", "python", "php", "go", "npm"]),
        "vuln_providers": '["osv"]', "enable_ai_triage": str(ai).lower(), "auto_start": str(auto_start).lower(),
    }
    body = bytearray()
    for key, value in fields.items():
        body.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode())
    body.extend(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"five-language-fixture.zip\"\r\nContent-Type: application/zip\r\n\r\n".encode())
    body.extend(FIXTURE.read_bytes())
    body.extend(f"\r\n--{boundary}--\r\n".encode())
    request = urllib.request.Request(API + "/tasks", data=bytes(body), method="POST", headers={"Authorization": "Bearer " + token, "Content-Type": "multipart/form-data; boundary=" + boundary})
    with urllib.request.urlopen(request, timeout=120) as response:
        envelope = json.load(response)
    assert envelope["code"] == 0, envelope
    return envelope["data"]


def wait_task(token, task_id, timeout=360):
    deadline = time.time() + timeout
    while time.time() < deadline:
        task = exchange("GET", f"/tasks/{task_id}", token)
        if task["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            assert task["status"] == "COMPLETED", task
            return task
        time.sleep(1)
    raise AssertionError(f"task {task_id} did not finish within {timeout}s")


def sse(path, token, terminal, timeout=240):
    method = "POST" if "ai-analyze" in path else "GET"
    request = urllib.request.Request(API + path, headers={"Authorization": "Bearer " + token, "Accept": "text/event-stream"}, method=method)
    events = []
    with urllib.request.urlopen(request, timeout=timeout) as response:
        assert response.status == 200 and response.headers.get_content_type() == "text/event-stream"
        event = "message"
        while True:
            line = response.readline()
            if not line:
                break
            text = line.decode("utf-8").rstrip("\r\n")
            if text.startswith("event:"):
                event = text.split(":", 1)[1].strip()
            elif text.startswith("data:"):
                data = json.loads(text.split(":", 1)[1].strip())
                events.append({"event": event, "data": data})
                if event in terminal or event == "snapshot" and data.get("status") in ("COMPLETED", "FAILED", "CANCELLED"):
                    break
            elif not text:
                event = "message"
    return events


def main():
    assert FIXTURE.exists(), FIXTURE
    login = exchange("POST", "/auth/login", payload={"identifier": "admin", "password": ADMIN_PASSWORD})
    token = login["access_token"]
    refreshed = exchange("POST", "/auth/refresh", payload={"refresh_token": login["refresh_token"]})
    token = refreshed["access_token"]
    assert exchange("GET", "/auth/me", token)["username"] == "admin"
    note("登录、静默刷新基础接口与当前用户")

    dashboard = exchange("GET", "/dashboard/overview", token)
    assert len(dashboard["trend"]) == 30
    assert all({"critical", "high", "medium", "low", "tasks"} <= set(point) for point in dashboard["trend"])
    note("看板真实统计与 30 天严重度趋势")

    integrations = exchange("GET", "/integrations", token)
    assert len(integrations) >= 5 and all("secret" not in item and "secret_encrypted" not in item for item in integrations)
    llm_config = {"base_url": "http://127.0.0.1:18090/v1", "org_id": "", "model_name": "local-acceptance-model", "timeout_sec": 30}
    exchange("PUT", "/integrations/llm", token, {"enabled": True, "config_json": llm_config, "secret": "local-test-key"})
    exchange("PUT", "/integrations/llm", token, {"enabled": True, "config_json": llm_config, "secret": ""})
    stored_llm = next(item for item in exchange("GET", "/integrations", token) if item["provider_key"] == "llm")
    assert stored_llm["has_secret"] and "secret" not in stored_llm and "secret_encrypted" not in stored_llm
    exchange("POST", "/integrations/llm/test", token, {})
    note("LLM 加密配置、空密钥保留、响应脱敏与连通性")

    task = upload(token, "五语言真实源码验收", True, False)
    task_id = task["id"]
    task_events = sse(f"/tasks/{task_id}/events", token, {"completed", "finished"})
    assert task_events, "no task SSE events"
    task = wait_task(token, task_id)
    note("上传、Worker、SSE 与真实 OSV 扫描", {"task_id": task_id, "status": task["status"], "vulnerabilities": task["vuln_total"], "events": [item["event"] for item in task_events]})

    components = exchange("GET", f"/tasks/{task_id}/components?page_size=100", token)["items"]
    ecosystems = {item["ecosystem"] for item in components}
    assert {"maven", "pypi", "composer", "golang", "npm"} <= ecosystems, ecosystems
    exact = {item["name"]: item for item in components if item["purl"]}
    for name in ("lodash", "org.apache.logging.log4j:log4j-core", "requests", "monolog/monolog", "github.com/pkg/errors"):
        assert name in exact, (name, components)
    ranged = [item for item in components if not item["purl"]]
    assert any(item["name"] == "lodash" and item["version"] == "^4.17.20" for item in ranged)
    assert any(item["name"] == "django" and item["version"] == ">=4.2,<5" for item in ranged)
    graph = exchange("GET", f"/tasks/{task_id}/components?tree=true", token)
    assert graph["total"] == len(components) and graph["root_ids"]
    note("五语言组件、精确版本、版本范围隔离与依赖树", {"components": len(components), "ecosystems": sorted(ecosystems), "unresolved_constraints": len(ranged)})

    vulnerabilities = exchange("GET", f"/tasks/{task_id}/vulnerabilities?page_size=100&severity=CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN", token)["items"]
    assert vulnerabilities, "real OSV returned no vulnerability for known fixture; inspect provider logs"
    selected = next((item for item in vulnerabilities if item["component"]["name"] == "org.apache.logging.log4j:log4j-core" and item["vulnerability"]["vuln_id"] == "CVE-2021-44228"), None)
    selected = selected or next((item for item in vulnerabilities if item["component"]["name"] == "org.apache.logging.log4j:log4j-core"), vulnerabilities[0])
    hit_id = selected["id"]
    detail = exchange("GET", f"/vulnerabilities/{hit_id}", token)
    assert detail["hit"]["id"] == hit_id and detail["hit"]["vulnerability"]["vuln_id"] == selected["vulnerability"]["vuln_id"]
    note("漏洞分页、多严重度筛选与命中详情", {"hit_id": hit_id, "canonical_id": selected["vulnerability"]["vuln_id"]})

    lookup = exchange("POST", "/vulnerabilities/online-lookup", token, {"purl": "pkg:npm/lodash@4.17.20", "providers": ["osv"]})
    assert lookup["by_provider"]["osv"]["success"] and isinstance(lookup["merged"], list)
    note("真实 OSV 在线精确 PURL 查询", {"merged": len(lookup["merged"]), "warnings": lookup["warnings"]})

    ai_events = sse(f"/vulnerabilities/{hit_id}/ai-analyze?stream=true", token, {"result", "error"})
    assert ai_events[-1]["event"] == "result", ai_events[-1]
    assert any(item["event"] == "tool_start" and item["data"].get("tool") in ("search_code_usage", "search_java_code") for item in ai_events)
    assert any(item["event"] == "tool_result" and "JndiLookup" in json.dumps(item["data"], ensure_ascii=False) for item in ai_events)
    analysis = ai_events[-1]["data"]["analysis"]
    assert analysis["task_vulnerability_id"] == hit_id and analysis["model_name"] == "local-acceptance-model"
    note("单漏洞流式 Agent、分片工具调用、源码证据与落库", {"analysis_id": analysis["id"], "event_types": sorted({item["event"] for item in ai_events})})

    summary = exchange("POST", f"/tasks/{task_id}/ai-summary", token, {})
    assert summary["analysis"]["analysis_type"] == "TASK_SUMMARY"
    analyses = exchange("GET", f"/tasks/{task_id}/ai-analyses?page_size=100", token)
    assert analyses["total"] >= 2 and any(item["analysis_type"] == "TASK_SUMMARY" for item in analyses["items"])
    note("任务全局摘要与分析历史")

    exchange("PATCH", f"/vulnerabilities/{hit_id}/triage", token, {"status": "CONFIRMED", "comment": "真实端到端验收：重扫后应保留此人工处置。"})
    exchange("POST", f"/tasks/{task_id}/start", token, {})
    wait_task(token, task_id)
    after = exchange("GET", f"/tasks/{task_id}/vulnerabilities?page_size=100", token)["items"]
    restored = next(item for item in after if item["component"]["purl"] == selected["component"]["purl"] and item["vulnerability"]["vuln_id"] == selected["vulnerability"]["vuln_id"])
    assert restored["triage_status"] == "CONFIRMED" and restored["triage_comment"] == "真实端到端验收：重扫后应保留此人工处置。" and restored["triaged_at"]
    note("重扫按 PURL 与规范漏洞 ID 恢复人工处置")

    sbom_request = urllib.request.Request(API + f"/tasks/{task_id}/sbom", headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(sbom_request, timeout=30) as response:
        sbom = json.load(response)
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.7"
    refs = [item["bom-ref"] for item in sbom["components"]]
    assert len(refs) == len(set(refs)) and len(refs) == len(components)
    (RUNTIME / "accepted-sbom.json").write_text(json.dumps(sbom, ensure_ascii=False, indent=2), encoding="utf-8")
    note("CycloneDX 1.7 下载与 bom-ref 唯一性", {"components": len(refs)})

    suffix = str(int(time.time()))
    department = exchange("POST", "/departments", token, {"parent_id": 1, "name": "研发验收部", "code": "RD_ACCEPT_" + suffix, "sort_order": 2, "status": 1})
    department = exchange("PUT", f"/departments/{department['id']}", token, {"parent_id": 1, "name": "研发验收部（已更新）", "code": department["code"], "sort_order": 3, "status": 1})
    role_options = exchange("GET", "/roles/options", token)
    developer_role = next(item for item in role_options if item["code"] == "developer")
    username = "developer_" + suffix
    created = exchange("POST", "/users", token, {"dept_id": department["id"], "username": username, "email": username + "@example.test", "display_name": "研发验收用户", "password": "", "status": 1, "role_ids": [developer_role["id"]]})
    assert created.get("temporary_password")
    developer_login = exchange("POST", "/auth/login", payload={"identifier": username, "password": created["temporary_password"]})
    developer_token = developer_login["access_token"]
    exchange("GET", "/users", developer_token, expected=403, code=40301)
    exchange("GET", f"/tasks/{task_id}", developer_token, expected=403, code=40302)
    assert exchange("GET", "/dashboard/overview", developer_token)["totals"]["tasks"] == 0
    own = upload(developer_token, "研发部门隔离验收", False)
    assert own["id"] != task_id
    developer_tasks = exchange("GET", "/tasks?page_size=100", developer_token)
    assert developer_tasks["total"] == 1 and developer_tasks["items"][0]["id"] == own["id"]
    exchange("DELETE", f"/tasks/{own['id']}", developer_token)
    reset = exchange("POST", f"/users/{created['user']['id']}/reset-password", token, {"password": ""})
    assert reset["temporary_password"] != created["temporary_password"]
    note("部门、用户、临时密码、40301 功能权限与 40302 数据隔离")

    permissions = exchange("GET", "/permissions", token)["items"]
    role = exchange("POST", "/roles", token, {"code": "acceptance_role_" + suffix, "name": "验收自定义角色", "data_scope": "SELF_ONLY", "description": "仅用于接口验收", "permission_ids": [item["id"] for item in permissions if item["code"] in ("task:read", "vuln:read")]})
    role = exchange("PUT", f"/roles/{role['id']}", token, {"code": role["code"], "name": "验收自定义角色（已更新）", "data_scope": "SELF_ONLY", "description": "权限矩阵更新验收", "permission_ids": [item["id"] for item in permissions if item["code"] == "task:read"]})
    assert role["permission_codes"] == ["task:read"]
    note("角色权限矩阵创建与更新")

    config = exchange("POST", "/git-configs", token, {"name": "公开仓库验收", "auth_type": "NONE", "username": "", "secret": "", "passphrase": ""})
    config = exchange("PUT", f"/git-configs/{config['id']}", token, {"name": "公开仓库验收（已更新）", "auth_type": "NONE", "username": "", "secret": "", "passphrase": ""})
    tested = exchange("POST", "/git-configs/test", token, {"git_url": "https://github.com/octocat/Hello-World.git", "git_config_id": config["id"]})
    assert "master" in tested["branches"]
    git_task = exchange("POST", "/tasks/git", token, {"name": "公开 Git 克隆验收", "git_url": "https://github.com/octocat/Hello-World.git", "git_branch": "master", "ecosystems": ["npm"], "vuln_providers": ["osv"], "auto_start": True})
    git_task = wait_task(token, git_task["id"], 180)
    assert len(git_task["git_commit_sha"]) == 40
    exchange("DELETE", f"/git-configs/{config['id']}", token)
    note("公开 Git ls-remote、凭证 CRUD、真实克隆与 Commit 固定", {"commit": git_task["git_commit_sha"]})

    cancel_task = upload(token, "启动取消删除验收", False, ecosystems=["npm"])
    exchange("POST", f"/tasks/{cancel_task['id']}/start", token, {})
    exchange("POST", f"/tasks/{cancel_task['id']}/cancel", token, {})
    deadline = time.time() + 60
    while time.time() < deadline:
        cancelled = exchange("GET", f"/tasks/{cancel_task['id']}", token)
        if cancelled["status"] == "CANCELLED":
            break
        assert cancelled["status"] != "FAILED", cancelled
        time.sleep(0.5)
    assert cancelled["status"] == "CANCELLED", cancelled
    exchange("DELETE", f"/tasks/{cancel_task['id']}", token)
    logs = exchange("GET", f"/tasks/{task_id}/logs", token)
    assert any("恢复" in item["message"] for item in logs)
    note("任务启动、取消、删除与持久化日志")

    audits = exchange("GET", "/audit-logs?action=AI_ANALYZE&page_size=100", token)
    assert audits["total"] >= 2 and any(str(item["resource_id"]) == str(analysis["id"]) for item in audits["items"])
    fake_state = json.load(urllib.request.urlopen("http://127.0.0.1:18090/state", timeout=10))
    assert fake_state["tool_calls"] > 0 and fake_state["streams"] > 0 and fake_state["tool_evidence_observed"] and fake_state["authenticated"]
    note("AI 审计、流式工具调用及本地模型请求约束", fake_state)

    state = {"task_id": task_id, "hit_id": hit_id, "task_no": task["task_no"], "components": len(components), "vulnerabilities": task["vuln_total"], "developer_username": username, "developer_password": reset["temporary_password"], "department_id": department["id"], "role_id": role["id"]}
    (RUNTIME / "acceptance-state.json").write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    (RUNTIME / "http-acceptance.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"ALL {len(results)} HTTP ACCEPTANCE GROUPS PASSED", flush=True)


if __name__ == "__main__":
    main()
