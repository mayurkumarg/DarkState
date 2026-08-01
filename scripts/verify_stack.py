#!/usr/bin/env python3
"""
End-to-end verification of a running DarkState stack.

    make verify                       # against http://localhost:8000
    python scripts/verify_stack.py --base-url https://darkstate.example.com

Walks the complete workflow — signup, collection from LocalStack, graph
persistence in Neo4j, every analysis, findings, compliance, search, snapshots,
and all three report formats — asserting the result at each step.

This exists because unit tests cannot see the seams. Every individual module
can pass its own tests while the system as a whole is broken: a container-network
URL that resolves to the wrong host, an ARN format that silently yields no
resource, a stale node left behind by a re-collection. Each of those shipped
green unit suites and was caught only here.

Exit code is 0 when every check passes, 1 otherwise, so CI can gate on it.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_BASE = "http://localhost:8000"
TIMEOUT = 180


class Verifier:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")
        self.token: str | None = None
        self.passed = 0
        self.failures: list[str] = []

    # ── HTTP ──────────────────────────────────────────────────────────────────

    def call(self, path, method="GET", body=None, raw=False, auth=True):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        if auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            payload = response.read()
            return payload if raw else json.loads(payload)

    # ── Reporting ─────────────────────────────────────────────────────────────

    def section(self, title):
        print(f"\n{title}")
        print("-" * len(title))

    def check(self, label, condition, detail=""):
        if condition:
            self.passed += 1
            print(f"  [pass]  {label}" + (f"  ({detail})" if detail else ""))
        else:
            self.failures.append(label)
            print(f"  [FAIL]  {label}" + (f"  ({detail})" if detail else ""))
        return bool(condition)

    # ── Steps ─────────────────────────────────────────────────────────────────

    def wait_for_api(self, attempts=30):
        self.section("Waiting for the API")
        for attempt in range(attempts):
            try:
                self.call("/health", auth=False)
                print(f"  API responding after {attempt * 2}s")
                return True
            except (urllib.error.URLError, TimeoutError):
                time.sleep(2)
        self.check("API is reachable", False, f"no response at {self.base}")
        return False

    def verify_health(self):
        self.section("1. Dependency health")
        health = self.call("/health/detailed", auth=False)

        self.check("all dependencies operational", health["status"] == "operational",
                   f"degraded: {health['degraded']}" if health["degraded"] else "")
        self.check("Neo4j connected", health["dependencies"]["neo4j"]["connected"],
                   health["dependencies"]["neo4j"].get("version", ""))
        self.check("MongoDB connected", health["dependencies"]["mongodb"]["connected"])
        self.check("cloud provider reachable", health["dependencies"]["cloud_provider"]["reachable"],
                   health["dependencies"]["cloud_provider"].get("mode", ""))
        self.check("escalation registry loaded",
                   health["escalation_registry"]["methods"] >= 28,
                   f"{health['escalation_registry']['methods']} methods")

    def verify_auth(self):
        self.section("2. Authentication")
        email = f"verify-{int(time.time())}@darkstate.local"
        password = "verify-stack-password"

        result = self.call("/api/auth/signup", "POST",
                           {"email": email, "password": password, "name": "Verifier"}, auth=False)
        self.token = result["token"]
        self.check("account created", bool(self.token))

        profile = self.call("/api/auth/me")
        self.check("profile returns the right identity", profile["email"] == email)

        try:
            self.call("/api/auth/me", auth=False)
            self.check("unauthenticated request rejected", False)
        except urllib.error.HTTPError as exc:
            self.check("unauthenticated request rejected", exc.code == 401, f"HTTP {exc.code}")

        try:
            self.call("/api/auth/signup", "POST",
                      {"email": email, "password": password}, auth=False)
            self.check("duplicate signup rejected", False)
        except urllib.error.HTTPError as exc:
            self.check("duplicate signup rejected", exc.code == 409, f"HTTP {exc.code}")

    def verify_collection(self):
        self.section("3. Collection: LocalStack -> boto3 -> graph -> Neo4j")
        status = self.call("/api/cloud/status")
        self.check("cloud endpoint reachable", status["reachable"], status.get("mode", ""))

        identities = self.call("/api/cloud/identities")
        self.check("IAM users listed", len(identities["users"]) >= 5,
                   f"{len(identities['users'])} users")
        self.check("IAM roles listed", len(identities["roles"]) >= 9,
                   f"{len(identities['roles'])} roles")

        collected = self.call("/api/cloud/collect", "POST")
        self.scenario = collected["scenario_name"]

        self.check("collection completed", collected["status"] == "collected", self.scenario)
        self.check("trust edges derived", collected["can_assume_edges"] > 0,
                   str(collected["can_assume_edges"]))
        self.check("escalation edges derived", collected["can_escalate_edges"] > 0,
                   str(collected["can_escalate_edges"]))
        # S3 ARNs carry an object path; a parser that mishandles it drops every
        # bucket silently, which is why this asserts a count rather than >0.
        self.check("resources derived including S3 buckets", collected["resources"] >= 5,
                   f"{collected['resources']} resources")
        self.check("account metadata gathered", len(collected.get("metadata_collected", [])) >= 4,
                   ", ".join(collected.get("metadata_collected", [])))

    def verify_graph(self):
        self.section("4. Graph persistence")
        scenarios = self.call("/api/scenarios")
        self.check("scenario listed", any(s["name"] == self.scenario for s in scenarios["scenarios"]))

        stats = self.call(f"/api/graph/stats?scenario_name={self.scenario}")
        self.check("graph stats returned", stats["nodes"] > 0,
                   f"{stats['nodes']} nodes, {stats['edges']} edges")

        graph = self.call(f"/api/graph?scenario_name={self.scenario}")
        self.check("visualisation graph returned", len(graph["nodes"]) > 0,
                   f"{len(graph['nodes'])} nodes")

        resources = [n["id"] for n in graph["nodes"] if n["type"] == "Resource"]
        # A resource name still carrying its ARN type prefix means the parser
        # produced a malformed node.
        malformed = [name for name in resources if ":" in name]
        self.check("resource names are clean", not malformed, str(malformed) if malformed else "")

    def verify_analysis(self):
        self.section("5. Analysis engine")
        paths = self.call(f"/api/analysis/attack-paths/DevUser?scenario_name={self.scenario}")
        targets = {p["target"] for p in paths["paths"]}
        self.check("DevUser reaches AdminRole", "AdminRole" in targets,
                   f"{paths['total_paths']} paths")
        self.check("an escalation technique is used", paths["escalation_paths"] > 0)

        blast = self.call(f"/api/analysis/blast-radius/DevUser?scenario_name={self.scenario}")
        self.check("blast radius scored", blast["blast_radius_score"] > 0,
                   f"{blast['blast_radius_score']}/100")

        cut = self.call(f"/api/analysis/minimum-cut?target=AdminRole&scenario_name={self.scenario}")
        self.check("minimum cut computed", cut["cut_size"] > 0,
                   f"{cut['cut_size']} changes, cost {cut['min_cut_cost']}")
        self.check("every cut carries a fix command",
                   all(entry.get("aws_fix") for entry in cut["minimum_cut"]))

        loops = self.call(f"/api/analysis/trust-loops?scenario_name={self.scenario}")
        self.check("trust cycle detected", loops["total_loops"] >= 1, f"{loops['total_loops']} loops")

        self.check("dashboard summary built",
                   "overall_risk" in self.call(f"/api/analysis/summary?scenario_name={self.scenario}"))

    def verify_findings(self):
        self.section("6. Findings and compliance")
        findings = self.call(f"/api/findings?scenario_name={self.scenario}&limit=100")
        self.check("findings produced", findings["total"] > 0, f"{findings['total']} findings")

        fired = {f["rule_id"] for f in findings["findings"]}
        for rule in ("DS-ESC-001", "DS-PERM-001", "DS-PERM-003",
                     "DS-TRUST-001", "DS-TRUST-003", "DS-CRED-001"):
            self.check(f"rule {rule} fires on the demo lab", rule in fired)

        titles = [f["title"] for f in findings["findings"]]
        self.check("finding titles are distinct", len(titles) == len(set(titles)),
                   "duplicate titles read as a rendering bug")

        priorities = [f["priority"] for f in findings["findings"]]
        self.check("ordered by priority", priorities == sorted(priorities, reverse=True))
        self.check("graph context attached",
                   any(f["reachable_by"] > 0 for f in findings["findings"]))

        posture = self.call(f"/api/posture?scenario_name={self.scenario}")
        score = posture["posture"]["score"]
        self.check("posture scored", 0 < score <= 100,
                   f"{score}/100 grade {posture['posture']['grade']}")

        compliance = self.call(f"/api/compliance?scenario_name={self.scenario}")
        self.check("both frameworks evaluated", len(compliance["frameworks"]) == 2)
        for framework in compliance["frameworks"]:
            self.check(f"{framework['framework']} assessed",
                       framework["assessed_controls"] > 0,
                       f"{framework['compliance_rate']}% pass, {framework['coverage_rate']}% coverage")
            # Untested controls must never be counted as passing.
            self.check(f"{framework['framework']} reports coverage honestly",
                       framework["passed_controls"] + framework["failed_controls"]
                       == framework["assessed_controls"])

    def verify_reports(self):
        self.section("7. Search, snapshots, and reports")
        found = self.call(f"/api/search?q=Admin&scenario_name={self.scenario}")
        self.check("search returns results", found["total"] > 0, f"{found['total']} matches")

        snapshot = self.call(f"/api/snapshots?scenario_name={self.scenario}", "POST")
        self.check("snapshot captured", snapshot["score"] >= 0, f"score {snapshot['score']}")

        trend = self.call(f"/api/posture/trend?scenario_name={self.scenario}")
        self.check("trend returns points", len(trend["points"]) >= 1)

        html = self.call(f"/api/reports/html?scenario_name={self.scenario}", raw=True)
        self.check("HTML report generated",
                   len(html) > 5000 and b"<!DOCTYPE html>" in html, f"{len(html)} bytes")
        self.check("HTML report contains findings", b'class="finding"' in html)

        csv_report = self.call(f"/api/reports/csv?scenario_name={self.scenario}", raw=True)
        self.check("CSV report generated", csv_report.startswith(b"Priority,"))

        json_report = self.call(f"/api/reports/json?scenario_name={self.scenario}", raw=True)
        self.check("JSON report generated", json.loads(json_report)["posture"]["score"] >= 0)

    def verify_idempotency(self):
        self.section("8. Re-collection")
        before = self.call(f"/api/graph?scenario_name={self.scenario}")
        self.call("/api/cloud/collect", "POST")
        after = self.call(f"/api/graph?scenario_name={self.scenario}")

        self.check("re-collection is stable",
                   len(before["nodes"]) == len(after["nodes"]),
                   f"{len(before['nodes'])} -> {len(after['nodes'])} nodes")
        # A merge rather than a replace leaves deleted entities behind, and the
        # analysis then reports findings on things that no longer exist.
        self.check("no stale nodes accumulate",
                   len(after["nodes"]) <= len(before["nodes"]))

    def verify_rate_limiting(self):
        self.section("9. Rate limiting")
        limited = False
        for _ in range(15):
            try:
                self.call("/api/auth/login", "POST",
                          {"email": "nobody@nowhere.test", "password": "wrong"}, auth=False)
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    limited = True
                    break
        self.check("login is rate limited", limited,
                   "brute force is throttled" if limited else "no 429 after 15 attempts")

    # ── Entry point ───────────────────────────────────────────────────────────

    def run(self) -> int:
        print(f"DarkState stack verification  ->  {self.base}")

        if not self.wait_for_api():
            return 1

        self.verify_health()
        self.verify_auth()
        self.verify_collection()
        self.verify_graph()
        self.verify_analysis()
        self.verify_findings()
        self.verify_reports()
        self.verify_idempotency()
        self.verify_rate_limiting()

        print("\n" + "=" * 64)
        if self.failures:
            print(f"FAILED — {len(self.failures)} of {self.passed + len(self.failures)} checks")
            for failure in self.failures:
                print(f"  - {failure}")
            print("=" * 64)
            return 1

        print(f"ALL {self.passed} CHECKS PASSED — full workflow verified end to end")
        print("=" * 64)
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify a running DarkState stack end to end.")
    parser.add_argument("--base-url", default=DEFAULT_BASE, help=f"API base URL (default {DEFAULT_BASE})")
    args = parser.parse_args()

    try:
        return Verifier(args.base_url).run()
    except urllib.error.HTTPError as exc:
        print(f"\nUnexpected HTTP {exc.code} at {exc.url}\n{exc.read().decode()[:400]}")
        return 1
    except urllib.error.URLError as exc:
        print(f"\nCannot reach {args.base_url}: {exc.reason}")
        print("Start the stack with: docker compose up -d --wait")
        return 1


if __name__ == "__main__":
    sys.exit(main())
