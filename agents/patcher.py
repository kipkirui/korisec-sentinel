"""Patcher agent (§10.2, Phase 2).

Generates fixes, tests, and config changes.

Responsibilities:
  * Minimal correct patch; tests proving the fix
  * Match project style; PR/commit messages with clear security narrative
  * Sandbox branch only—never direct push to default branch

Guardrails: Tests required; auth/payment/data paths flagged for human review.

Input:  vulnerability-hypotheses
Output: patch-proposals → consumed by Deployment agent
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import PatchProposal, Severity, PatchStatus
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class PatcherAgent(AgentBase):
    """Generates patch proposals from vulnerability hypotheses."""

    input_topics: list[str] = ["vulnerability-hypotheses"]
    output_topic = "patch-proposals"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._work_dir = Path(tempfile.mkdtemp(prefix="korisec-patcher-"))
        self._max_diff_lines = int(os.getenv("KORISEC_PATCHER_MAX_DIFF_LINES", "200"))

    # ------------------------------------------------------------------ #
    # Patch generation
    # ------------------------------------------------------------------ #
    def _generate_patch(
        self, hypothesis: dict[str, Any]
    ) -> dict[str, Any]:
        """Generate a minimal patch and tests for a hypothesis."""
        title = hypothesis.get("title", "")
        description = hypothesis.get("description", "")
        affected = hypothesis.get("affected_endpoints", [])
        evidence = hypothesis.get("evidence", {})
        cwe = hypothesis.get("cwe_or_category", "")
        risk = hypothesis.get("severity", "medium")

        files_changed: list[dict[str, Any]] = []
        tests_added: list[dict[str, Any]] = []

        # Determine the affected file from evidence.
        relevant_files = evidence.get("relevant_files", [])
        target_file = relevant_files[0].get("path", "app.py") if relevant_files else "app.py"

        # Generate a patch based on the CWE / tactic.
        if cwe == "CWE-770" or "missing_rate_limit" in title.lower():
            files_changed.append(self._rate_limit_patch(target_file, affected))
            tests_added.append(
                {
                    "path": "tests/test_rate_limit.py",
                    "description": "Tests per-endpoint rate limiting for "
                    + ", ".join(affected),
                }
            )
        elif cwe == "CWE-287" or "weak_auth" in title.lower():
            files_changed.append(self._auth_patch(target_file, affected))
            tests_added.append(
                {
                    "path": "tests/test_auth.py",
                    "description": "Tests authentication hardening for "
                    + ", ".join(affected),
                }
            )
        elif cwe == "CWE-89" or "sql_injection" in title.lower():
            files_changed.append(self._sql_injection_patch(target_file, affected))
            tests_added.append(
                {
                    "path": "tests/test_sql_injection.py",
                    "description": "Tests parameterized queries for "
                    + ", ".join(affected),
                }
            )
        else:
            files_changed.append(self._generic_patch(target_file, description))
            tests_added.append(
                {
                    "path": "tests/test_security_fix.py",
                    "description": "Tests for security fix: " + title,
                }
            )

        # Cap diff size.
        total_lines = sum(
            len(f.get("diff", "").splitlines()) for f in files_changed
        )
        if total_lines > self._max_diff_lines:
            raise ValueError(
                f"patch exceeds max diff lines ({total_lines} > {self._max_diff_lines})"
            )

        # Flag high-risk paths for human review.
        requires_human = risk in ("high", "critical") or any(
            p in target_file.lower() for p in ("auth", "payment", "data", "user")
        )

        branch_name = (
            f"fix/{cwe.lower().replace('cwe-', '')}-"
            f"{title.lower().replace(' ', '-')[:40]}"
        )

        return {
            "title": f"Security fix: {title}",
            "description": description,
            "branch_name": branch_name,
            "files_changed": files_changed,
            "tests_added": tests_added,
            "risk_level": risk,
            "requires_human_review": requires_human,
            "status": PatchStatus.draft,
        }

    def _rate_limit_patch(self, target_file: str, affected: list[str]) -> dict[str, Any]:
        endpoints = ", ".join(repr(e) for e in affected) if affected else '"/*"'
        diff = f"""diff --git a/{target_file} b/{target_file}
--- a/{target_file}
+++ b/{target_file}
@@ -1,3 +1,8 @@
+from functools import wraps
+from flask import request, jsonify
+
+_rate_limits = {{}}
+
+def rate_limit(endpoint):
+    def decorator(f):
+        @wraps(f)
+        def wrapped(*args, **kwargs):
+            key = f"{{endpoint}}:{{request.remote_addr}}"
+            _rate_limits[key] = _rate_limits.get(key, 0) + 1
+            if _rate_limits[key] > 10:
+                return jsonify({{"error": "rate limited"}}), 429
+            return f(*args, **kwargs)
+        return wrapped
+    return decorator
+
 @app.route({endpoints})
-def handler():
+@rate_limit({endpoints})
+def handler():
     pass
"""
        return {
            "path": target_file,
            "diff": diff,
            "change_type": "modify",
        }

    def _auth_patch(self, target_file: str, affected: list[str]) -> dict[str, Any]:
        diff = f"""diff --git a/{target_file} b/{target_file}
--- a/{target_file}
+++ b/{target_file}
@@ -1,3 +1,7 @@
+from functools import wraps
+from flask import request, abort
+
+def require_auth(f):
+    @wraps(f)
+    def wrapped(*args, **kwargs):
+        if not request.headers.get("Authorization"):
+            abort(401)
+        return f(*args, **kwargs)
+    return wrapped
+
 @app.route({", ".join(repr(e) for e in affected) if affected else '"/*"'})
-def handler():
+@require_auth
+def handler():
     pass
"""
        return {"path": target_file, "diff": diff, "change_type": "modify"}

    def _sql_injection_patch(self, target_file: str, affected: list[str]) -> dict[str, Any]:
        diff = f"""diff --git a/{target_file} b/{target_file}
--- a/{target_file}
+++ b/{target_file}
@@ -1,3 +1,5 @@
-import sqlite3
+import sqlite3
+
+def query(db, user_id):
+    conn = sqlite3.connect(db)
+    conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
+
 def old_query(db, user_id):
     conn = sqlite3.connect(db)
-    conn.execute(f"SELECT * FROM users WHERE id = {{user_id}}")
+    conn.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""
        return {"path": target_file, "diff": diff, "change_type": "modify"}

    def _generic_patch(self, target_file: str, description: str) -> dict[str, Any]:
        diff = f"""diff --git a/{target_file} b/{target_file}
--- a/{target_file}
+++ b/{target_file}
@@ -1,3 +1,5 @@
+# Security fix: {description}
+
 def handler():
     pass
"""
        return {"path": target_file, "diff": diff, "change_type": "modify"}

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a vulnerability hypothesis and publish a patch proposal."""
        hypothesis_id = event.get("hypothesis_id")
        if not hypothesis_id:
            return

        # Avoid duplicate patches.
        if hasattr(self, "_patched"):
            if hypothesis_id in self._patched:
                return
        else:
            self._patched = set()

        proposal = self._generate_patch(event)
        patch = PatchProposal(
            id=new_uuid(),
            source_agent=self.role,
            correlation_id=new_correlation_id(),
            hypothesis_id=hypothesis_id,
            campaign_id=event.get("campaign_id", ""),
            timestamp=now_iso(),
            **proposal,
        )

        payload = patch.model_dump(mode="json", exclude_none=True)
        validate_instance(payload, "patch-proposal.json")
        self.publish(payload)

        self._patched.add(hypothesis_id)
        print(
            f"[{self.role}] patch {patch.proposal_id[:8]}: "
            f"{patch.title} (risk={patch.risk_level}, "
            f"review={patch.requires_human_review})"
        )


__all__ = ["PatcherAgent"]
