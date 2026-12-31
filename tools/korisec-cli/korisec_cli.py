"""korisec-cli — operator CLI (§9.3, §20).

Commands:
  status             Show control plane health + campaign summary
  campaigns          List active campaigns
  actions            List pending defense actions
  approve <id>       Approve a pending defense action
  deny <id> <reason> Deny a pending defense action
  fight-mode <on|off> [duration] [reason]   Toggle Fight Mode
  kill-switch <on|off>   Emergency freeze/resume autonomous actions
  policy             Show effective policy + autonomy rules
  bootstrap          Generate self-hosted secrets (operator key, JWT secret, router key)

Authentication: Bearer API key from KORISEC_API_KEY env var.
API base: KORISEC_API_BASE env var (default http://localhost:8080).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional

try:
    import httpx
except ImportError as exc:  # pragma: no cover - dev hint
    raise SystemExit("korisec-cli requires httpx: pip install httpx") from exc


class KoriSecCLI:
    def __init__(self) -> None:
        self.api_base = os.getenv("KORISEC_API_BASE", "http://localhost:8080").rstrip("/")
        self.api_key = os.getenv("KORISEC_API_KEY", "")
        self._client = httpx.Client(base_url=self.api_base, timeout=10.0)

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _get(self, path: str):
        resp = self._client.get(path, headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def _post(self, path: str, body: Optional[dict] = None):
        resp = self._client.post(path, headers=self._headers(), json=body or {})
        resp.raise_for_status()
        return resp.json()

    def _delete(self, path: str):
        resp = self._client.delete(path, headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------ #
    # Commands
    # ------------------------------------------------------------------ #
    def cmd_status(self, _args: argparse.Namespace) -> int:
        data = self._get("/health")
        print(f"Control plane: {data.get('status', 'unknown')}")
        ready = self._get("/ready")
        print(f"Readiness: {ready.get('status', 'unknown')} (bus: {ready.get('bus', '?')})")
        version = self._get("/version")
        print(f"Version: {version.get('version', '?')}")
        campaigns = self._get("/campaigns")
        print(f"Active campaigns: {campaigns.get('count', 0)}")
        actions = self._get("/actions?status=pending")
        print(f"Pending actions: {actions.get('count', 0)}")
        return 0

    def cmd_campaigns(self, args: argparse.Namespace) -> int:
        campaigns = self._get("/campaigns")
        for c in campaigns.get("campaigns", []):
            print(
                f"{c.get('campaign_id','')[:8]}  "
                f"{c.get('severity','?'):<8}  "
                f"{c.get('status','?'):<12}  "
                f"{c.get('summary','')}"
            )
        return 0

    def cmd_actions(self, args: argparse.Namespace) -> int:
        status = getattr(args, "status", None)
        path = "/actions" + (f"?status={status}" if status else "")
        actions = self._get(path)
        for a in actions.get("actions", []):
            print(
                f"{a.get('action_id','')[:8]}  "
                f"{a.get('action_type','?'):<20}  "
                f"{a.get('status','?'):<10}  "
                f"{a.get('parameters',{})}  "
                f"approval={a.get('requires_human_approval', False)}"
            )
        return 0

    def cmd_approve(self, args: argparse.Namespace) -> int:
        body = {}
        if args.comment:
            body["comment"] = args.comment
        result = self._post(f"/actions/{args.action_id}/approve", body)
        print(f"Approved {args.action_id}: {result.get('status')}")
        return 0

    def cmd_deny(self, args: argparse.Namespace) -> int:
        body = {"reason": args.reason}
        result = self._post(f"/actions/{args.action_id}/deny", body)
        print(f"Denied {args.action_id}: {result.get('status')}")
        return 0

    def cmd_fight_mode(self, args: argparse.Namespace) -> int:
        enable = args.state == "on"
        body = {
            "enable": enable,
            "duration_minutes": args.duration,
            "reason": args.reason or "cli",
            "source_agent": "korisec-cli",
        }
        result = self._post("/fight-mode", body)
        state = "on" if result.get("enabled") else "off"
        print(f"Fight Mode: {state} (expiry={result.get('expiry')})")
        return 0

    def cmd_kill_switch(self, args: argparse.Namespace) -> int:
        enable = args.state == "on"
        if enable:
            result = self._post("/agents/kill-switch")
        else:
            result = self._delete("/agents/kill-switch")
        print(f"Kill switch: {'activated' if enable else 'resumed'} ({result.get('status')})")
        return 0

    def cmd_bootstrap(self, args: argparse.Namespace) -> int:
        import sys
        from pathlib import Path

        repo = Path(__file__).resolve().parents[2]
        if str(repo) not in sys.path:
            sys.path.insert(0, str(repo))
        from pkg.auth.bootstrap import bootstrap_secrets_dir

        secrets_dir = Path(args.secrets_dir)
        written = bootstrap_secrets_dir(secrets_dir, overwrite=args.overwrite)
        print(f"Wrote secrets to {secrets_dir}")
        for name in ("korisec_api_key", "korisec_jwt_secret", "llm_router_master_key"):
            val = written.get(name, "")
            print(f"  {name}: {val[:14]}…" if len(val) > 18 else f"  {name}: {val}")
        print("No Cloud account required. Point compose at .secrets/*_FILE paths.")
        return 0

    def cmd_policy(self, _args: argparse.Namespace) -> int:
        data = self._get("/policy")
        print("Policy rules:")
        for r in data.get("rules", []):
            print(
                f"  {r.get('action_type','?'):<20}  "
                f"{r.get('environment','?'):<10}  "
                f"{r.get('autonomy','?'):<16}  "
                f"scope={r.get('max_scope','-')}  "
                f"approval={r.get('requires_approval', False)}"
            )
        fm = data.get("fight_mode", {})
        print(f"Fight Mode: {'on' if fm.get('enabled') else 'off'}")
        return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="korisec", description="KoriSec operator CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show control plane health + summary")
    sub.add_parser("campaigns", help="List active campaigns")

    p_actions = sub.add_parser("actions", help="List defense actions")
    p_actions.add_argument("--status", default="pending", help="Filter by status")

    p_approve = sub.add_parser("approve", help="Approve a pending defense action")
    p_approve.add_argument("action_id", help="Action ID")
    p_approve.add_argument("--comment", help="Approval comment")

    p_deny = sub.add_parser("deny", help="Deny a pending defense action")
    p_deny.add_argument("action_id", help="Action ID")
    p_deny.add_argument("reason", help="Denial reason")

    p_fm = sub.add_parser("fight-mode", help="Toggle Fight Mode")
    p_fm.add_argument("state", choices=["on", "off"])
    p_fm.add_argument("--duration", type=int, default=120, help="Duration in minutes")
    p_fm.add_argument("--reason", help="Activation reason")

    p_ks = sub.add_parser("kill-switch", help="Emergency freeze/resume")
    p_ks.add_argument("state", choices=["on", "off"])

    sub.add_parser("policy", help="Show effective policy + autonomy rules")

    p_boot = sub.add_parser("bootstrap", help="Generate self-hosted secret files locally")
    p_boot.add_argument(
        "--secrets-dir",
        default="deploy/docker-compose/.secrets",
        help="Output directory for secret files",
    )
    p_boot.add_argument("--overwrite", action="store_true", help="Replace existing files")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    cli = KoriSecCLI()
    try:
        handler = getattr(cli, f"cmd_{args.command.replace('-', '_')}")
    except AttributeError:
        parser.error(f"unknown command: {args.command}")
    try:
        return handler(args)
    except httpx.HTTPStatusError as exc:
        print(f"HTTP {exc.response.status_code}: {exc.response.text[:200]}", file=sys.stderr)
        return 1
    except httpx.RequestError as exc:
        print(f"Request failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
