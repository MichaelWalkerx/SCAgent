import json
import os
import time
from pathlib import Path

os.environ["SCAGENT_ACCEPTANCE_API"] = "http://127.0.0.1:8081/api/v1"
from acceptance_http import ADMIN_PASSWORD, exchange

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / ".runtime" / "gitee-acceptance.json"
SPECS = [
    {"key": "RuoYi-Vue", "name": "RuoYi-Vue · Gitee 主流验收", "url": "https://gitee.com/y_project/RuoYi-Vue.git", "branches": ["master", "main"], "ecosystems": ["java", "npm"]},
    {"key": "hutool", "name": "Hutool · Gitee 主流验收", "url": "https://gitee.com/dromara/hutool.git", "branches": ["v5-master", "master", "main"], "ecosystems": ["java"]},
]


def main():
    login = exchange("POST", "/auth/login", payload={"identifier": "admin", "password": ADMIN_PASSWORD})
    token = login["access_token"]
    tasks = []
    for spec in SPECS:
        tested = exchange("POST", "/git-configs/test", token, {"git_url": spec["url"], "git_config_id": None}, timeout=90)
        branch = next((item for item in spec["branches"] if item in tested["branches"]), None)
        assert branch, (spec["url"], tested["branches"])
        task = exchange("POST", "/tasks/git", token, {"name": spec["name"], "git_url": spec["url"], "git_branch": branch, "git_config_id": None, "ecosystems": spec["ecosystems"], "vuln_providers": ["osv", "ghsa"], "enable_ai_triage": False, "auto_start": True})
        tasks.append(task)
        print("CREATED", json.dumps({"key": spec["key"], "id": task["id"], "branch": branch, "status": task["status"]}, ensure_ascii=False), flush=True)

    deadline = time.time() + 900
    latest = {}
    while time.time() < deadline:
        pending = []
        current = []
        for item in tasks:
            task = exchange("GET", f"/tasks/{item['id']}", token)
            current.append(task)
            if task["status"] not in ("COMPLETED", "FAILED", "CANCELLED"):
                pending.append(task["id"])
            state = {"status": task["status"], "progress": task["progress"], "components": task["component_count"], "vulns": task["vuln_total"]}
            if latest.get(task["id"]) != state:
                print("PROGRESS", json.dumps({"id": task["id"], **state}, ensure_ascii=False), flush=True)
                latest[task["id"]] = state
        if not pending:
            results = [{"id": task["id"], "name": task["name"], "status": task["status"], "components": task["component_count"], "vulnerabilities": task["vuln_total"], "commit": task["git_commit_sha"], "error": task["error_message"]} for task in current]
            OUTPUT.write_text(json.dumps({"passed": all(task["status"] == "COMPLETED" for task in current), "results": results}, ensure_ascii=False, indent=2), encoding="utf-8")
            assert all(task["status"] == "COMPLETED" for task in current), results
            print("ALL GITEE ACCEPTANCE TASKS PASSED", json.dumps(results, ensure_ascii=False), flush=True)
            return
        time.sleep(2)
    raise TimeoutError("Gitee tasks did not finish within 900 seconds")


try:
    main()
except Exception as error:
    OUTPUT.write_text(json.dumps({"passed": False, "error": str(error)}, ensure_ascii=False, indent=2), encoding="utf-8")
    raise
