# Project status

Read this first at the start of every session. Update it at the end of every session.

**Last updated:** 14 Dec 2026
**Branch:** main (pushed to GitHub)
**n8n instance:** https://swaiganjo.app.n8n.cloud

## How we work on this project

- Start every build session from this folder (Claude desktop app, Code tab, pick this folder). Past sessions then reopen with `claude --resume`.
- Before closing a session: update this file, commit and push.
- Private chat exports go in `conversation-history/` (git ignores it, so it never reaches GitHub).
- The GitHub repo is **public**. Never commit keys, client names or real request data.

## What is done

- Database: migrations 001 to 014 (audit log, governance v2, connectors, executive intelligence, white-label, telemetry, patching, throttle and erasure, Linear tickets, escalation links).
- Workflows exported (14 files in `workflows/`). Active on n8n: 00, 02, 03, 04, 05, 06, 07, 08, 09, 10.
- Legal templates: MSA, DPA, privacy one-pager (drafts, not reviewed by counsel).
- Agency Command Center: separate repo next to this one, database live, scoring test passing (last work 10 Nov).

## What is left, in order

1. **Anthropic API.** Load credits, set a monthly spend cap, create the `anthropicApi` credential in n8n and attach it to: 01 "Classify with Claude", 01 "Write review brief (Opus)", 04 "Write briefing (Claude)".
2. **Reconnect the n8n connector** in Claude and check that what is live on n8n matches the files in `workflows/`.
3. **Activate 01 Intake Router.** It is the core workflow and is still off.
4. **Run the six-case acceptance gate** (`tests-six-case-acceptance-gate`) end to end and fix whatever fails.
5. **Activate 11 Config Patch Receiver** once the gate passes.
6. **Check the abuse throttle.** Migration 011 adds it, but 01 does not appear to call it. Confirm, then wire it in.
7. **Archive the old prototype** `ai-operations-intake.json` so it is not confused with 01.
8. **Run a full month cycle on demo data:** intake, review, SLA escalation, monthly COO report, live dashboard.
9. **Update ARCHITECTURE.md.** It still marks workflows as planned and says migrations 001 to 010.
10. **Public demo:** demo form and dashboard links in README, plus a short screen recording.
11. **Package the offer** as the paid follow-on to the Connect AI assessment: scope, pricing, onboarding steps.
12. **First client pilot:** live-test the connectors that need a client account (Outlook, Slack, Teams, Jira, Zendesk, HubSpot, Salesforce, SharePoint, S3, WhatsApp).
13. **Counsel review** of the MSA and DPA before a client signs.

## Deferred (not needed for v1)

Voice notes, built-in malware scan, automatic FX rate for AI cost.
