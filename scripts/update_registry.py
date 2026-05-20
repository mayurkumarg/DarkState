#!/usr/bin/env python3
"""
DarkState Threat Intelligence Pipeline
=======================================
Runs weekly (via GitHub Actions cron) to keep registry.json current.

What it does:
  1. Downloads the canonical AWS IAM actions list and flags any brand-new
     actions that look like privilege escalation candidates.
  2. Fetches recent posts from top cloud security RSS feeds and passes
     them to an LLM with a strict extraction prompt.
  3. Compares proposed new methods against the current registry.
  4. Writes an updated registry.json and exits with code 1 if changes
     were found (so the GitHub Action knows to open a PR).

Usage:
  python scripts/update_registry.py

Required environment variables:
  GEMINI_API_KEY   — Google Gemini API key for blog analysis
  GITHUB_TOKEN     — set automatically in GitHub Actions (for PR creation)
"""

import json
import os
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

REGISTRY_PATH = Path(__file__).parent.parent / "backend" / "app" / "parsers" / "registry.json"

# ── Security research RSS feeds to monitor ────────────────────────────────────
RSS_FEEDS = [
    # Tier 1 — AWS IAM escalation specialists
    "https://rhinosecuritylabs.com/feed/",
    "https://hackingthe.cloud/feed.xml",
    "https://bishopfox.com/feeds/blog.rss",

    # Tier 2 — Cloud security research
    "https://www.wiz.io/blog/rss.xml",
    "https://aws.amazon.com/blogs/security/feed/",

    # Optional — broader threat intel (high noise)
    # "https://unit42.paloaltonetworks.com/feed/",
]

# AWS publishes a JSON file listing every valid IAM action per service.
# This is the canonical source — updated whenever AWS ships a new service or API.
AWS_IAM_ACTIONS_URL = (
    "https://awspolicygen.s3.amazonaws.com/js/policies.js"
)

# Keywords that suggest an IAM action is a privilege escalation vector
ESC_KEYWORDS = {
    "passrole", "createpolicy", "attachpolicy", "putpolicy",
    "createfunction", "invokefunction", "updatefunctioncode",
    "createstack", "runinstances", "createnotebook", "createendpoint",
    "createproject", "assumerole", "updateassumerolepolicy",
    "addpermission", "createpipelinedefinition",
}

# LLM extraction prompt — strict schema enforced
EXTRACTION_PROMPT = """You are a cloud security analyst. Read the following blog post text.

If it describes a NEW AWS privilege escalation method not already in the Rhino Security Labs catalog, extract it using ONLY this JSON schema:

{{
  "found": true,
  "method_id": <next available integer>,
  "name": "<short method name>",
  "type": "<single or multi>",
  "permissions": ["<action:lowercase>", ...],
  "severity": "<CRITICAL or HIGH>",
  "effort_score": <1-5>,
  "description": "<one sentence>",
  "aws_fix": "<aws cli command to remediate>",
  "source_url": "{source_url}"
}}

If no new escalation method is described, return exactly: {{"found": false}}

Do not hallucinate. Only output valid JSON. No markdown fences.

Blog post:
---
{text}
---"""


def load_registry() -> dict:
    with REGISTRY_PATH.open() as f:
        return json.load(f)


def save_registry(registry: dict) -> None:
    registry["version"] = date.today().isoformat()
    with REGISTRY_PATH.open("w") as f:
        json.dump(registry, f, indent=2)
    print(f"[update_registry] registry.json written ({len(registry['escalation_methods'])} methods)")


def fetch_url(url: str, timeout: int = 15) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "DarkState-ThreatIntel/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception as exc:
        print(f"[fetch] WARN: {url} → {exc}")
        return ""


# ── Step 1: AWS IAM actions scan ─────────────────────────────────────────────

def fetch_new_aws_actions(registry: dict) -> list[str]:
    """
    Download the AWS policy generator JS bundle, extract all known IAM actions,
    and return any that match escalation keywords and aren't already covered.
    """
    raw = fetch_url(AWS_IAM_ACTIONS_URL)
    if not raw:
        return []

    # The file is: app.PolicyGen.prototype.conditionsData = {...}
    # Find the JSON object inside it
    start = raw.find("{")
    end = raw.rfind("}") + 1
    if start == -1 or end == 0:
        return []

    try:
        data = json.loads(raw[start:end])
    except json.JSONDecodeError:
        return []

    # Collect all actions across all services
    all_actions: set[str] = set()
    for service_data in data.values():
        for action in service_data.get("actions", []):
            all_actions.add(action.lower())

    # Actions already covered by the registry
    covered: set[str] = set()
    for method in registry["escalation_methods"]:
        covered.update(method["permissions"])

    # Flag new actions matching escalation keywords
    candidates = []
    for action in sorted(all_actions - covered):
        verb = action.split(":")[-1] if ":" in action else action
        if any(kw in verb for kw in ESC_KEYWORDS):
            candidates.append(action)

    if candidates:
        print(f"[aws-scan] {len(candidates)} new potentially dangerous action(s) detected:")
        for a in candidates:
            print(f"  + {a}")
    else:
        print("[aws-scan] No new escalation-candidate actions found.")

    return candidates


# ── Step 2: Security blog LLM scan ───────────────────────────────────────────

def fetch_rss_items(feed_url: str) -> list[tuple[str, str]]:
    """Return a list of (text, item_url) tuples from an RSS feed."""
    raw = fetch_url(feed_url)
    if not raw:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return []

    items = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        desc = (item.findtext("description") or "").strip()
        link = (item.findtext("link") or feed_url).strip()
        if title or desc:
            items.append((f"{title}\n\n{desc}"[:3000], link))
    return items


def call_gemini(text: str, api_key: str, source_url: str = "") -> dict | None:
    """Send text to Gemini and return the parsed JSON response."""
    import urllib.parse

    prompt = EXTRACTION_PROMPT.format(text=text, source_url=source_url)
    payload = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": 512},
    }).encode()

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-1.5-flash:generateContent?key={urllib.parse.quote(api_key)}"
    )
    req = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            resp = json.loads(r.read())
        text_out = resp["candidates"][0]["content"]["parts"][0]["text"].strip()
        return json.loads(text_out)
    except Exception as exc:
        print(f"[gemini] WARN: {exc}")
        return None


def scan_blogs(registry: dict, api_key: str) -> list[dict]:
    """
    Scan RSS feeds via LLM and return proposed method candidates.

    IMPORTANT: These are NEVER written directly to escalation_methods.
    They go into _review_queue for human inspection before any merge.
    The 28 confirmed Rhino Security Labs methods are the vetted baseline —
    nothing is added to that list without a human reading the diff.
    """
    existing_permission_sets = [
        frozenset(m["permissions"]) for m in registry["escalation_methods"]
    ]

    found = []
    for feed_url in RSS_FEEDS:
        print(f"[blog-scan] {feed_url}")
        for text, item_url in fetch_rss_items(feed_url):
            result = call_gemini(text, api_key, source_url=item_url)
            if not result or not result.get("found"):
                continue

            perms = [p.lower() for p in result.get("permissions", [])]
            if not perms:
                continue

            # Skip if the permission set is already in the confirmed registry
            if frozenset(perms) in existing_permission_sets:
                continue

            result.pop("found", None)
            result["permissions"] = perms
            result["source_url"] = item_url
            result["status"] = "PROPOSED — human review required before adding to escalation_methods"
            found.append(result)
            print(f"  [?] Candidate proposed: {result.get('name')} — permissions: {perms}")

    return found


# ── Step 3: Write review queue only ──────────────────────────────────────────

def queue_for_review(registry: dict, new_aws_actions: list[str], blog_candidates: list[dict]) -> bool:
    """
    Put all detected candidates into _review_queue for human inspection.
    NEVER touches escalation_methods — that array only changes when a human
    reads a PR diff and clicks Merge.

    Returns True if anything new was added to the queue.
    """
    registry.setdefault("_review_queue", {"new_aws_actions": [], "blog_candidates": []})

    changed = False

    # New AWS IAM actions flagged by keyword scan
    existing_actions = set(registry["_review_queue"]["new_aws_actions"])
    for action in new_aws_actions:
        if action not in existing_actions:
            registry["_review_queue"]["new_aws_actions"].append(action)
            existing_actions.add(action)
            changed = True

    # LLM-proposed blog candidates
    existing_psets = [
        frozenset(c.get("permissions", []))
        for c in registry["_review_queue"]["blog_candidates"]
    ]
    for candidate in blog_candidates:
        pset = frozenset(candidate.get("permissions", []))
        if pset and pset not in existing_psets:
            registry["_review_queue"]["blog_candidates"].append(candidate)
            existing_psets.append(pset)
            changed = True

    return changed


def main() -> int:
    registry = load_registry()

    # Step 1 — AWS actions scan (no API key needed)
    new_actions = fetch_new_aws_actions(registry)

    # Step 2 — Blog scan via LLM (only if GEMINI_API_KEY is set)
    blog_candidates = []
    api_key = os.environ.get("GEMINI_API_KEY", "")
    if api_key:
        blog_candidates = scan_blogs(registry, api_key)
    else:
        print("[blog-scan] GEMINI_API_KEY not set — skipping blog analysis.")

    # Step 3 — Queue for human review (never auto-merge into escalation_methods)
    changed = queue_for_review(registry, new_actions, blog_candidates)

    if changed:
        save_registry(registry)
        print("[update_registry] Review queue updated — PR will be opened for human inspection.")
        return 2  # 0 = no changes, 1 = error, 2 = changes found

    print("[update_registry] No new candidates found — registry unchanged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
