PatchGuard — Spec
Agent-based patch & vulnerability management dashboard. Single user, no login. All scanning and patch installation is SIMULATED (seeded demo fleet; no real hosts are touched).

5-step workflow (lib/engine.py)
System Scanning — agent collects OS version, kernel, installed software (OS + third-party), update status
Patch Detection — installed versions compared against fixed versions in the advisory feed
Vulnerability Assessment — matches become findings (CVE, CVSS, severity)
Patch Recommendations — one patch per (system, CVE), status pending
Patch Management — approve → deploy (staged progress, ~85% random success). Success: package version bumped, every open finding on that package the new version fixes is resolved, sibling patches superseded. Failure: patch failed with error_message; next scan re-queues it to pending. All events in activity.
Data model (Mongo, string uuid ids)
systems, advisories (id = CVE id), findings (open|resolved), patches (pending|approved|installing|installed|failed), activity, scans.

API (/api)
GET /stats · GET /systems · GET /systems/{id} · POST /systems/{id}/scan (409 if agent offline, 404 unknown) POST /systems/scan-all · GET /vulnerabilities?severity&status&search · GET /patches?status POST /patches/approve {patch_ids} · POST /patches/deploy {patch_ids} (400 if empty/none deployable) GET /activity?limit · POST /reset-demo (drops + reseeds demo collections; explicit user button only)

Seed facts (python seed.py or Reset Demo)
12 systems (incl. 3 demo Macs), 16 advisories, 50 findings, 49 patches. Demo Macs: mac-design-01 (dev, macOS 14.5, behind + curl/OpenSSL CVEs), mac-build-02 (staging, 15.1, behind + brew updates), mac-exec-03 (prod, up to date).

srv-prod-legacy-02 is the only OFFLINE agent (scan disabled / 409).
srv-stage-api-03 has never been scanned (0 findings until scanned; scan yields 6 findings incl. CVE-2024-3094 critical).
srv-stage-docker-01 has a seeded FAILED runc patch (CVE-2024-21626).
Pages
/ dashboard · /systems (drawer: findings/patches with commands/inventory filter) · /vulnerabilities (detail dialog + push fix) · /patches (select, approve, push & deploy; Queued tab) · /activity · /agents (Deploy Agent)

Real Agent Mode (lib/agent.py, routers/agent.py, agent_scripts/)
Enrollment key: settings collection doc id="agent" (pg_...), GET /api/agent/config, POST /api/agent/rotate-key. Dashboard has no login, so anyone with the dashboard URL can read the key (user's choice: no login).
GET /api/agent/script/{linux|windows}?key&install=0|1&environment&server → script with server/key baked in (403 bad key).
POST /api/agent/report (header X-PatchGuard-Key, 401 otherwise): upserts system by lowercase hostname with source="agent", normalizes raw packages to advisory names (openssh-server→OpenSSH, libc6→glibc…), strips epochs, adds Linux/Windows Kernel item, runs run_scan (trigger=agent).
Agent hosts: online only if last_seen_at < 2h (effective_status). Deploying their patches sets status "queued" (no simulation). GET /api/agent/jobs?hostname&format=tsv|json → queued jobs (package names only; agent builds the command itself, validates names). POST /api/agent/job-results marks installed/failed. Next report rescans: findings no longer matched → resolved + patch installed; installed patch still matched → back to pending with "re-detected".
Every patch has command (apt/dnf/yum/winget/Windows Update) shown in UI for queued/failed.
Reset Demo deletes demo data only (source != agent) and keeps real hosts.
Distro notices (lib/osv.py): Linux agents on Debian/Ubuntu/RHEL/Rocky/Alma are matched live against OSV (api.osv.dev) by source package + raw version; only notices with a fixed version count; severity from CVSS v3 vector or the distro's word (Moderate/Important…). Results cached in osv_cache 12h; stored on the system as distro_feed="osv" + distro_matches; lookup failure / Windows / macOS / other distros → distro_feed="bundled" (built-in 16 advisories) with feed_note explaining why. Findings carry reference (OSV link).
macOS agent: agent_scripts/patchguard-agent-macos.sh (platform "macos", Homebrew formulae + /Applications apps as "app:Name", "macOS" OS row; installs via brew upgrade / softwareupdate; LaunchAgent schedule).
Maintenance window (lib/maintenance.py, settings doc id="maintenance"): enabled, IANA timezone, default window {start,end,days 0=Mon} + per-environment overrides; windows may cross midnight (days = start day). GET/PUT /api/settings/maintenance. When enabled and closed, GET /api/agent/jobs returns [] (JSON) or "# maintenance window closed — next opens …" (TSV). Demo hosts ignore it.
Slack alerts (lib/notify.py, settings doc id="slack"): method off|connector|webhook. Connector uses SLACK_CONNECTION_ID + EMERGENT_LLM_KEY → Emergent access-token → chat.postMessage to chosen channel_id; webhook uses secret SLACK_WEBHOOK_URL (must start https://hooks.slack.com/). Events: critical_cve (new critical finding on a real agent host), patch_failed / patch_installed (agent job results), agent_offline (cron). Every attempt logged in notifications. GET/PUT /api/settings/slack, GET /api/settings/slack/channels, POST /api/settings/slack/test.
Agent health: .emergent/crons.yml "agent-health" hourly → POST /api/cron/agent-health (Bearer WEBHOOK_CRON_SECRET, idempotent on X-Webhook-Id via cron_runs) → once per outage logs activity + agent_offline alert (offline_alerted_at reset on next report). UI banner (AgentHealthBanner) lists offline real agents with last-seen + reconnect command; dismiss per session.
/settings page: maintenance window + Slack cards.
Patch rings (lib/rings.py, routers/ops.py)
settings doc id="rings" {enabled, quiet_hours 1–168 (24 = a quiet day)}. GET/PUT /api/settings/rings (view adds held count + next_promotion).
With rings on, POST /patches/deploy holds PRODUCTION patches (status "held", ring_note, ring_held_at, ring_promote_at) unless the same CVE fix already ran on every staging server that needs it with no failure for quiet_hours; matching staging pending/approved patches are pushed in the same rollout. No staging server needs it → hold time starts the quiet period. Any staging failure blocks promotion.
Promotion: hourly cron "hourly-tasks" → POST /api/cron/hourly (Bearer WEBHOOK_CRON_SECRET, dedupe via cron_runs "hourly:<run id>") or POST /api/rings/promote.
Release now: POST /patches/deploy {patch_ids, skip_ring:true} (UI "Release now" on Held tab). DeployResult has held.
Weekly digest (lib/digest.py)
settings doc id="digest" {enabled (default on), day 0=Mon, hour, timezone}. Hourly cron sends once when local day+hour match (week_key %G-W%V, trigger scheduled).
Content (last 7 days): new critical CVEs (first_detected_at), patches installed/failed, vulns resolved, servers still exposed (open critical/high), open findings.
Stored in digests; posted to Slack as event weekly_digest when Slack is on (else slack_status skipped). GET /api/digests, GET /api/digests/preview, POST /api/digests/send, GET/PUT /api/settings/digest. Page /digest.
Mac fleet (/macs, GET /api/macs)
macOS agent now also reports updates_checked + updates (softwareupdate --list, brew outdated) → system.available_updates / updates_checked_at.
Row: os_behind = pending macOS update or macOS CVE; outdated_apps = reported updates merged with open CVE findings (package = brew formula). Successful simulated installs pull the matching available update.