"""Codebase Sentinel agent (§10.2, Phase 2).

Live, queryable understanding of protected repos and config.

Responsibilities:
  * Index repos; ASTs, call graphs, semantic embeddings
  * Map routes/endpoints to handlers
  * Track recent changes and deployment history

Input:  code.queries  (from POST /code/query)
Output: code.contexts → consumed by VulnerabilityHypothesis agent
"""

from __future__ import annotations

import ast
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import CodeContext
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


@dataclass
class RepoIndex:
    """In-memory index of a single repository."""

    repository: str
    commit_sha: Optional[str] = None
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    route_map: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    symbols: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    indexed_at: Optional[str] = None


class SentinelAgent(AgentBase):
    """Indexes protected repositories and answers code-context queries."""

    input_topics: list[str] = ["code.queries"]
    output_topic = "code.contexts"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # In-memory repo index. Phase 2+: persistent vector index + tree-sitter.
        self._indexes: dict[str, RepoIndex] = {}
        self._work_dir = Path(tempfile.mkdtemp(prefix="korisec-sentinel-"))

    # ------------------------------------------------------------------ #
    # Repo indexing
    # ------------------------------------------------------------------ #
    def clone_or_update(self, repository: str) -> Path:
        """Clone (or update) a repo into a local worktree (read-only).

        If ``repository`` is an existing local directory, use it directly.
        Otherwise treat it as a git URL to clone.
        """
        # Local directory path — use directly (tests/dev).
        if os.path.isdir(repository):
            return Path(repository)

        repo_dir = self._work_dir / repository.replace("/", "_").replace(":", "_")
        if not repo_dir.exists():
            repo_dir.mkdir(parents=True, exist_ok=True)
            try:
                subprocess.run(
                    ["git", "clone", "--depth", "1", repository, str(repo_dir)],
                    check=False,
                    capture_output=True,
                    timeout=60,
                )
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass  # git may not be available in test/dev
        return repo_dir

    def index_repository(self, repository: str) -> RepoIndex:
        """Build an in-memory index of a repository (AST + route map)."""
        repo_dir = self.clone_or_update(repository)

        index = RepoIndex(repository=repository, indexed_at=now_iso())

        # Try to get the current commit SHA.
        try:
            result = subprocess.run(
                ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
                capture_output=True, text=True, check=False,
            )
            if result.returncode == 0:
                index.commit_sha = result.stdout.strip()
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        # Walk Python files and build the AST index.
        for py_file in sorted(repo_dir.rglob("*.py")):
            try:
                source = py_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            rel_path = str(py_file.relative_to(repo_dir))
            tree = ast.parse(source)  # actual AST tree for walking
            index.files[rel_path] = self._parse_ast(source, rel_path)

            # Extract route mappings (FastAPI/Flask-style decorators).
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    for decorator in node.decorator_list:
                        route = self._extract_route(decorator)
                        if route:
                            index.route_map.setdefault(route, []).append(
                                {
                                    "file": rel_path,
                                    "function": node.name,
                                    "line": node.lineno,
                                    "end_line": node.end_lineno or node.lineno,
                                }
                            )

                # Extract top-level symbols.
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                    index.symbols.setdefault(rel_path, []).append(
                        {
                            "name": node.name,
                            "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                            "line": node.lineno,
                            "end_line": node.end_lineno or node.lineno,
                        }
                    )

        self._indexes[repository] = index
        return index

    def _parse_ast(self, source: str, rel_path: str) -> dict[str, Any]:
        """Parse a Python file into an AST summary."""
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return {"path": rel_path, "error": "syntax_error", "nodes": []}

        nodes = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    nodes.append(
                        {"kind": "import", "name": alias.name, "line": node.lineno}
                    )
            elif isinstance(node, ast.ImportFrom):
                nodes.append(
                    {
                        "kind": "import_from",
                        "module": node.module,
                        "names": [a.name for a in node.names],
                        "line": node.lineno,
                    }
                )
        return {"path": rel_path, "nodes": nodes}

    def _extract_route(self, decorator: ast.AST) -> Optional[str]:
        """Extract a route path from a FastAPI/Flask-style decorator."""
        # @app.get("/path") or @router.post("/path")
        if isinstance(decorator, ast.Call):
            func = decorator.func
            # decorator like app.get("/path")
            if isinstance(func, ast.Attribute) and decorator.args:
                first_arg = decorator.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(
                    first_arg.value, str
                ):
                    return first_arg.value
            # decorator like route("/path")
            if isinstance(func, ast.Name) and decorator.args:
                first_arg = decorator.args[0]
                if isinstance(first_arg, ast.Constant) and isinstance(
                    first_arg.value, str
                ):
                    return first_arg.value
        return None

    # ------------------------------------------------------------------ #
    # Query handling
    # ------------------------------------------------------------------ #
    def _query_index(
        self, repository: str, query: str
    ) -> dict[str, Any]:
        """Search the index for relevant files and context."""
        index = self._indexes.get(repository)
        if index is None:
            index = self.index_repository(repository)

        query_lower = query.lower()
        relevant_files: list[dict[str, Any]] = []
        related_configs: list[str] = []
        call_graph_summary_parts: list[str] = []

        # Match by route path or endpoint mention.
        for route, handlers in index.route_map.items():
            if query_lower in route.lower() or any(
                ep in query_lower for ep in route.split("/") if ep
            ):
                for h in handlers:
                    relevant_files.append(
                        {
                            "path": h["file"],
                            "start_line": h["line"],
                            "end_line": h["end_line"],
                            "snippet": f"route {route} → {h['function']}",
                            "symbols": [h["function"]],
                        }
                    )
                call_graph_summary_parts.append(
                    f"route {route} handled by {', '.join(h['function'] for h in handlers)}"
                )

        # Match by symbol name.
        for file_path, symbols in index.symbols.items():
            for sym in symbols:
                if query_lower in sym["name"].lower():
                    relevant_files.append(
                        {
                            "path": file_path,
                            "start_line": sym["line"],
                            "end_line": sym["end_line"],
                            "snippet": f"{sym['kind']} {sym['name']}",
                            "symbols": [sym["name"]],
                        }
                    )

        # Deduplicate by path.
        seen = set()
        unique_files: list[dict[str, Any]] = []
        for f in relevant_files:
            if f["path"] not in seen:
                seen.add(f["path"])
                unique_files.append(f)

        # Config files.
        for name in ("settings.py", "config.py", "urls.py", "routes.py"):
            for f in index.files:
                if f.endswith(name):
                    related_configs.append(f)

        return {
            "repository": repository,
            "commit_sha": index.commit_sha,
            "relevant_files": unique_files[:10],
            "call_graph_summary": "; ".join(call_graph_summary_parts)
            or "no route matches",
            "related_configs": related_configs[:5],
            "recent_changes": [],  # Phase 2+: git log integration
        }

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a code.query event and publish a CodeContext."""
        query = event.get("query", "")
        repository = event.get("repository", "")
        if not query or not repository:
            return

        index_data = self._query_index(repository, query)

        context = CodeContext(
            id=new_uuid(),
            source_agent=self.role,
            correlation_id=event.get("correlation_id") or new_correlation_id(),
            query=query,
            repository=repository,
            timestamp=now_iso(),
            commit_sha=index_data["commit_sha"],
            relevant_files=index_data["relevant_files"],
            call_graph_summary=index_data["call_graph_summary"],
            related_configs=index_data["related_configs"],
            recent_changes=index_data["recent_changes"],
        )

        payload = context.model_dump(mode="json", exclude_none=True)
        # Validate against the canonical schema (§21.7).
        validate_instance(payload, "code-context.json")
        self.publish(payload)

        print(
            f"[{self.role}] code context for {repository}: "
            f"{len(context.relevant_files)} relevant file(s)"
        )


__all__ = ["SentinelAgent"]
