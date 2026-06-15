# Enterprise Communication Shield — MVP Build Specification

**Product:** ShieldAI — Enterprise Communication Shield  
**Version:** 1.0  
**Date:** June 2026  
**Type:** 12-Week Sprint Plan  

---

## Table of Contents

1. [MVP Definition](#1-mvp-definition)
2. [Sprint Plan — 12 Weeks](#2-sprint-plan--12-weeks)
3. [Integration Setup Guides](#3-integration-setup-guides)
4. [Database Schema](#4-database-schema)
5. [Folder Structure](#5-folder-structure)
6. [Environment Variables](#6-environment-variables)
7. [External Services & Costs Summary](#7-external-services--costs-summary)
8. [Definition of Done — Launch Checklist](#8-definition-of-done--launch-checklist)

---

## 1. MVP Definition

The MVP proves two things: (1) the detection engine catches real AI-generated attacks on real enterprise email traffic, and (2) the integration with Microsoft 365 and Google Workspace is reliable and setup takes under 4 hours. Everything else is secondary.

### Scope Boundary

| ✅ In MVP | ❌ Not in MVP |
|---|---|
| Microsoft 365 Email monitoring | Slack integration |
| Google Workspace Gmail monitoring | Microsoft Teams integration |
| All 4 detection layers | Voice / vishing detection |
| Three-tier response system | Outbound message scanning |
| SecOps command center dashboard | SIEM integrations (Splunk, Sentinel) |
| Employee warning banners (email) | Browser extension |
| Cross-channel correlation (email only) | On-premise deployment |
| Weekly executive PDF report | SSO / SAML |
| PagerDuty alert integration | Custom data retention policies |
| Free 14-day trial | Enterprise tier / custom contracts |
| Protect + Shield pricing plans | White-label / reseller program |

---

## 2. Sprint Plan — 12 Weeks

---

### Sprint 0 — Foundation (Weeks 1–2)

**Goal:** A fully reproducible development environment, working CI/CD pipeline, and a skeleton API that passes auth. Every engineer can run the full stack locally with one command.

| Task | Owner | Est. Days | Done When |
|---|---|---|---|
| GitHub monorepo setup — branch strategy, PR templates, CODEOWNERS | Lead | 0.5 | Repo live; `main` is protected; PR requires 1 approval |
| Docker Compose — API + Redis + PostgreSQL + Celery worker | Lead | 1 | `docker compose up` starts all services cleanly in < 2 minutes |
| FastAPI skeleton — `/health`, `/v1/status` endpoints | Lead | 0.5 | Both return `{"status": "ok"}` with HTTP 200 |
| PostgreSQL schema v1 — tenants, users, api_keys, audit_log, events | BE | 1.5 | Alembic migrations run cleanly; all tables verified |
| Tenant auth middleware — API key hash + validate | BE | 1.5 | Unauthenticated request returns 401; invalid key returns 403 |
| Rate limiting middleware — Redis sliding window per tenant | BE | 1 | Exceeding limit returns 429 with `Retry-After` header |
| Audit logging — every action logged with tenant, user, timestamp, action | BE | 1 | Confirmed: zero message content ever written to DB |
| CI pipeline — ruff lint, mypy type check, pytest unit tests | Lead | 1 | GitHub Actions green on every push; required to merge |
| Staging environment — ECS Fargate + RDS + ElastiCache on AWS | Lead | 2 | Staging URL live and responding; Terraform plan checked in |
| Datadog agent configured — basic API metrics (latency, error rate) | Lead | 0.5 | Datadog dashboard shows staging API metrics |

**Sprint 0 Exit Criteria:**
- `docker compose up` works for all engineers
- Staging URL live and authenticated
- CI pipeline blocking bad PRs

---

### Sprint 1–3 — Detection Engine (Weeks 3–5)

**Goal:** The core detection engine works. A real message goes in, a real risk score comes out with human-readable signals. This is the hardest sprint — do not compress it.

| Task | Owner | Est. Days | Done When |
|---|---|---|---|
| **Dataset Assembly** | | | |
| Collect 50,000 clean enterprise emails (public datasets + synthetic) | ML | 2 | Dataset versioned in S3 with data card documenting sources |
| Collect 30,000 phishing/BEC samples (APWG eCX, PhishTank, internal red-team) | ML | 2 | Class balance documented; no duplicates |
| Generate 20,000 synthetic LLM-crafted phishing samples (GPT-4, Claude, Mistral) | ML | 3 | Variety of attack types; documented prompt templates |
| Train/val/test split (70/15/15) — stratified by attack type | ML | 0.5 | Split reproducible with fixed random seed |
| **Model Training** | | | |
| DistilBERT fine-tuning pipeline (PyTorch + HuggingFace Trainer) | ML | 3 | Trains to > 88% accuracy on validation set |
| ONNX export + inference benchmark on staging hardware | ML | 1 | ONNX inference < 50ms p99 on staging |
| **Detection Layers** | | | |
| Layer 1 — Linguistic Analyzer (DistilBERT ONNX inference) | ML | 2 | Returns `ai_score` (0–1) + `linguistic_signals[]`; tested |
| Layer 2 — Behavioral Analyzer (spaCy NER + rules engine) | ML | 3 | Detects BEC patterns with < 0.4% FP on clean corpus |
| Layer 3 — Infrastructure Analyzer (WHOIS, DNS, DMARC, AbuseIPDB) | BE | 3 | All checks complete; Redis cache working (TTL 1hr) |
| Layer 4 — Thread Context Analyzer (NER + heuristics) | BE | 2 | Thread hijacking detection > 88% accuracy on test corpus |
| **Scoring & Evaluation** | | | |
| Composite Scoring Engine — weighted ensemble | ML | 2 | Configurable weights; default set validated on benchmark |
| Full benchmark evaluation — FP/TP/F1 on held-out test set | ML | 1 | FP < 0.5%; TP > 90%; results documented in `/ml/results/` |
| Unit tests for all analyzer modules (> 80% coverage) | BE/ML | 2 | pytest coverage report generated in CI |

**Sprint 1–3 Exit Criteria:**
- All four detection layers operational
- FP rate < 0.5% on benchmark
- ONNX inference < 50ms
- Test coverage > 80%

---

### Sprint 4–6 — Microsoft 365 Integration (Weeks 6–8)

**Goal:** ShieldAI monitors a real Microsoft 365 tenant. Messages are analyzed, verdicts are returned, and Tier 3 messages are quarantined. A SecOps engineer can set this up in under 4 hours.

| Task | Owner | Est. Days | Done When |
|---|---|---|---|
| **Azure App Registration** | | | |
| Register ShieldAI app in Azure AD — client ID, secret, required permissions | BE | 0.5 | App registered; permissions listed in setup docs |
| OAuth 2.0 admin consent flow — customer grants ShieldAI access to their tenant | BE | 2 | Admin clicks "Connect Microsoft 365" → grants consent → tenant connected |
| Token storage — encrypted access + refresh tokens per tenant in DB | BE | 1 | Tokens encrypted at rest; refresh runs automatically before expiry |
| **Webhook Infrastructure** | | | |
| Graph API change notification subscription — register for all mailboxes | BE | 2 | Subscriptions created for all users in tenant; stored in DB |
| Webhook receiver endpoint (`/webhooks/m365`) — validate + enqueue | BE | 1.5 | Validates Graph API lifecycle notifications; enqueues valid events |
| Subscription auto-renewal job (Celery beat — runs every 48 hours) | BE | 1 | Subscriptions never expire in production |
| Fallback polling job (every 15 min — catches missed webhook events) | BE | 1 | Tested: messages not missed during simulated webhook outage |
| **Message Processing** | | | |
| Message fetch worker — fetch full message from Graph API on notification | BE | 1.5 | Full message (headers + body) fetched in < 500ms |
| Internal sender filter — skip all same-domain messages | BE | 0.5 | Confirmed: zero internal messages reach detection engine |
| Detection pipeline integration — pass message through all 4 layers | BE | 1 | End-to-end: Graph notification → full analysis → verdict in < 3 seconds |
| **Response Actions** | | | |
| Tier 1 (Silent) — log event, add to watchlist | BE | 0.5 | Event logged with full analysis; no user disruption |
| Tier 2 (Warning) — inject warning banner via Graph API message annotation | BE | 2 | Employee sees clear warning banner in Outlook; verified in test tenant |
| Tier 3 (Quarantine) — move to `ShieldAI-Quarantine` folder via Graph API | BE | 2 | Message invisible in Inbox; SecOps can release via dashboard |
| **Rate Limit Handling** | | | |
| Graph API rate limit handler — exponential backoff on 429s | BE | 1 | No dropped messages during simulated rate-limit testing |
| Request batching — batch Graph API calls where possible | BE | 1 | Reduces API call count by > 60% in load test |

**Sprint 4–6 Exit Criteria:**
- Real Microsoft 365 tenant connected and monitored
- End-to-end latency (notification → verdict) < 3 seconds
- Tier 3 quarantine working in test tenant
- Employee warning banner rendering correctly in Outlook Web + Desktop

---

### Sprint 7–8 — Google Workspace Integration (Weeks 9–10)

**Goal:** ShieldAI monitors Google Workspace Gmail with the same capability as M365. One integration works; two is a product.

| Task | Owner | Est. Days | Done When |
|---|---|---|---|
| **GCP Setup** | | | |
| Create GCP project for ShieldAI; enable Gmail API + Admin SDK + Pub/Sub | BE | 0.5 | GCP project live; APIs enabled |
| Service account creation with domain-wide delegation | BE | 0.5 | Service account JSON key generated; stored in Secrets Manager |
| **Customer OAuth Flow** | | | |
| Google Workspace admin consent flow — customer grants DWD | BE | 2 | Admin clicks "Connect Google Workspace" → grants consent → tenant connected |
| User list fetch via Admin SDK — enumerate all mailboxes in domain | BE | 1 | All mailboxes listed; stored in DB per tenant |
| **Pub/Sub Infrastructure** | | | |
| Create Pub/Sub topic + subscription in ShieldAI's GCP project | BE | 0.5 | Topic and subscription live; IAM permissions correct |
| Register Gmail watch for each user mailbox → Pub/Sub topic | BE | 1.5 | All mailboxes watched; notifications flowing to Pub/Sub |
| Pub/Sub subscriber worker (Celery) — process incoming notifications | BE | 1.5 | Messages processed; delivery confirmed end-to-end |
| Watch renewal job (Celery beat — runs every 6 days) | BE | 1 | Watches never expire; renewal tested |
| **Message Processing** | | | |
| Message fetch from Gmail API on Pub/Sub notification | BE | 1 | Full message fetched; internal sender filter applied |
| Detection pipeline — same 4-layer engine as M365 | BE | 0.5 | Reuse shared engine; channel type passed as context |
| **Response Actions** | | | |
| Tier 1 — log + watchlist (same as M365) | BE | 0.5 | Events logged correctly for Gmail channel |
| Tier 2 — apply `ShieldAI-Warning` label + banner via Gmail API | BE | 1.5 | Employee sees warning label in Gmail; verified in test workspace |
| Tier 3 — apply `ShieldAI-Quarantine` label + remove `INBOX` label | BE | 1.5 | Message invisible in inbox; release restores to inbox |

**Sprint 7–8 Exit Criteria:**
- Real Google Workspace tenant connected and monitored
- Same detection performance as M365 integration
- Gmail quarantine and warning working in test workspace

---

### Sprint 9–10 — SecOps Dashboard & Alerts (Weeks 11–12)

**Goal:** A SecOps engineer can see everything happening, act on Tier 3 incidents immediately, and hand a weekly report to their CISO. This is the product's face — make it excellent.

| Task | Owner | Est. Days | Done When |
|---|---|---|---|
| **Dashboard — Core** | | | |
| Next.js 14 app setup — app router, Tailwind, Shadcn/UI, TypeScript | FE | 1 | Project scaffolded; runs locally; deploys to staging |
| Authentication — NextAuth.js with email/password + magic link | FE | 1.5 | Login/signup working; session persisted correctly |
| **Live Threat Feed** | | | |
| Real-time event feed — WebSocket or SSE from API | FE/BE | 2 | Feed updates in < 2 seconds when new event arrives |
| Event card component — risk score badge, verdict, signal preview, channel icon | FE | 1.5 | Cards render correctly; color-coded by risk level |
| Filters — by channel, risk level, verdict, date range, department | FE | 1 | All filters work correctly; URL state preserved on refresh |
| Full event detail panel — all signals, full message metadata, sender analysis | FE | 2 | Panel opens on click; shows complete analysis without storing content |
| **Incident Actions** | | | |
| One-click: Release | Block Sender | Block Domain | Whitelist | FE/BE | 2 | All actions execute < 1 second; audit log records action + user |
| Confirm release dialog — prevents accidental release of high-risk messages | FE | 0.5 | Dialog shown for risk score > 80; confirmed before execution |
| **Analytics** | | | |
| Overview metrics — messages scanned, threats blocked, FP rate, trend vs prior week | FE | 1.5 | Numbers accurate; refresh every 60 seconds |
| Attack volume chart — daily bar chart, 30-day view, by risk tier | FE | 1 | Chart renders with real data; hover shows daily breakdown |
| Top targeted employees + most impersonated domains tables | FE | 1 | Tables accurate; sortable by count |
| **Setup & Onboarding** | | | |
| Onboarding wizard — connect M365 + Google Workspace in-app | FE/BE | 2 | New customer can connect both channels in < 30 minutes |
| Alert configuration — email recipient, Slack webhook, PagerDuty key | FE/BE | 1 | Alerts delivered correctly via all configured channels |
| Response threshold config — customize Tier 2/3 score cutoffs per tenant | FE/BE | 1 | Threshold changes take effect immediately |
| **PagerDuty Integration** | | | |
| PagerDuty Events API v2 — send Tier 3 alerts as incidents | BE | 1 | PagerDuty incident created with full event detail on Tier 3 trigger |
| **Executive Report** | | | |
| Weekly PDF report generation — attack summary, trends, top risks | BE | 2 | PDF generates correctly; scheduled delivery via email every Monday 9am |

**Sprint 9–10 Exit Criteria:**
- Dashboard renders real data from real tenant
- All incident actions working end-to-end
- PagerDuty alerts firing on Tier 3 events
- Weekly PDF report generating and emailing correctly
- 3 design partners using dashboard on their real tenant

---

## 3. Integration Setup Guides

### 3.1 Microsoft 365 — Admin Setup (Customer-Facing Steps)

```
Step 1 — In ShieldAI dashboard:
  Click "Connect Microsoft 365" → redirects to Microsoft OAuth consent page

Step 2 — In Microsoft 365 Admin Center:
  Sign in as Global Administrator
  Review requested permissions:
    ✓ Mail.Read         — Read all mailbox messages
    ✓ Mail.ReadWrite    — Quarantine suspicious messages
    ✓ User.Read.All     — List all users for coverage
    ✓ Directory.Read.All — Org structure for impersonation context
  Click "Accept" to grant admin consent

Step 3 — Back in ShieldAI:
  ShieldAI enumerates all mailboxes (~2 minutes for 500 users)
  Registers change notification subscriptions
  Begins monitoring — first scan of last 7 days runs silently

Step 4 — Configure alerts:
  Enter security team email address
  Optional: Slack webhook URL, PagerDuty routing key
  Set response mode: Silent (log only) or Active (quarantine + warn)

Total setup time: ~25 minutes
```

### 3.2 Google Workspace — Admin Setup (Customer-Facing Steps)

```
Step 1 — In Google Admin Console (admin.google.com):
  Navigate to: Security → API Controls → Domain-wide Delegation
  Click "Add new" and enter:
    Client ID: [ShieldAI Service Account Client ID]
    OAuth Scopes:
      https://www.googleapis.com/auth/gmail.readonly
      https://www.googleapis.com/auth/gmail.modify
      https://www.googleapis.com/auth/admin.directory.user.readonly

Step 2 — In ShieldAI dashboard:
  Click "Connect Google Workspace"
  Enter your domain (e.g. yourcompany.com)
  ShieldAI validates the delegation → connection confirmed

Step 3 — ShieldAI automatically:
  Lists all mailboxes in the domain
  Registers Gmail watch subscriptions via Pub/Sub
  Begins monitoring

Step 4 — Configure alerts (same as M365)

Total setup time: ~20 minutes
```

---

## 4. Database Schema

```sql
-- Tenants (one row per customer organization)
CREATE TABLE tenants (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name            TEXT NOT NULL,
  domain          TEXT NOT NULL UNIQUE,
  plan            TEXT NOT NULL DEFAULT 'trial',      -- trial | protect | shield | enterprise
  status          TEXT NOT NULL DEFAULT 'active',     -- active | suspended | cancelled
  tier2_threshold INTEGER NOT NULL DEFAULT 45,        -- risk score cutoff for employee warning
  tier3_threshold INTEGER NOT NULL DEFAULT 72,        -- risk score cutoff for quarantine
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Channel integrations per tenant
CREATE TABLE channel_integrations (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id),
  channel         TEXT NOT NULL,                      -- m365 | google | slack | teams
  status          TEXT NOT NULL DEFAULT 'active',     -- active | paused | error | revoked
  access_token    TEXT,                               -- encrypted
  refresh_token   TEXT,                               -- encrypted
  token_expiry    TIMESTAMPTZ,
  config          JSONB NOT NULL DEFAULT '{}',        -- channel-specific config
  last_sync_at    TIMESTAMPTZ,
  error_message   TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Mailbox registrations (one row per monitored mailbox)
CREATE TABLE monitored_mailboxes (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        UUID NOT NULL REFERENCES tenants(id),
  integration_id   UUID NOT NULL REFERENCES channel_integrations(id),
  email_address    TEXT NOT NULL,
  display_name     TEXT,
  department       TEXT,
  subscription_id  TEXT,                             -- Graph API / Gmail watch ID
  subscription_expiry TIMESTAMPTZ,
  status           TEXT NOT NULL DEFAULT 'active',
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(tenant_id, email_address)
);

-- Detection events (one row per analyzed message)
-- CRITICAL: message_content is NEVER stored. Metadata only.
CREATE TABLE detection_events (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        UUID NOT NULL REFERENCES tenants(id),
  channel          TEXT NOT NULL,                    -- m365 | google | slack | teams
  external_msg_id  TEXT NOT NULL,                    -- Message ID in source system
  recipient_email  TEXT NOT NULL,
  recipient_dept   TEXT,
  sender_email     TEXT,
  sender_name      TEXT,
  sender_domain    TEXT,
  subject_hash     TEXT,                             -- SHA-256 of subject — never plaintext
  risk_score       INTEGER NOT NULL,
  verdict          TEXT NOT NULL,                    -- CLEAN | SUSPICIOUS | HIGH_RISK | BLOCKED
  attack_type      TEXT,                             -- BEC | CREDENTIAL_HARVEST | IMPERSONATION | AI_GENERATED
  recommended_action TEXT NOT NULL,
  confidence       NUMERIC(4,3),
  signals          JSONB NOT NULL DEFAULT '[]',
  layer_scores     JSONB NOT NULL DEFAULT '{}',      -- {linguistic, behavioral, infrastructure, context}
  tier_response    INTEGER NOT NULL,                 -- 1 | 2 | 3
  analysis_ms      INTEGER,
  action_taken     TEXT,                             -- RELEASED | BLOCKED | WHITELISTED | AUTO_RELEASED
  action_taken_by  UUID REFERENCES users(id),
  action_taken_at  TIMESTAMPTZ,
  correlation_id   UUID,                             -- Links related events in an attack group
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_events_tenant_created ON detection_events(tenant_id, created_at DESC);
CREATE INDEX idx_events_verdict ON detection_events(tenant_id, verdict, created_at DESC);
CREATE INDEX idx_events_correlation ON detection_events(correlation_id) WHERE correlation_id IS NOT NULL;

-- Attack correlations (groups related events)
CREATE TABLE attack_correlations (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id),
  confidence      NUMERIC(4,3) NOT NULL,
  event_count     INTEGER NOT NULL DEFAULT 1,
  first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  status          TEXT NOT NULL DEFAULT 'active'     -- active | resolved | false_positive
);

-- Users (ShieldAI dashboard users)
CREATE TABLE users (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id),
  email           TEXT NOT NULL UNIQUE,
  name            TEXT,
  role            TEXT NOT NULL DEFAULT 'analyst',   -- admin | analyst | viewer
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Alert configurations per tenant
CREATE TABLE alert_configs (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id),
  alert_type      TEXT NOT NULL,                     -- email | slack | pagerduty | webhook
  config          JSONB NOT NULL,                    -- endpoint, routing key, etc.
  min_risk_score  INTEGER NOT NULL DEFAULT 71,
  active          BOOLEAN NOT NULL DEFAULT true,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit log (immutable — append only)
CREATE TABLE audit_log (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       UUID NOT NULL REFERENCES tenants(id),
  user_id         UUID REFERENCES users(id),
  action          TEXT NOT NULL,
  resource_type   TEXT NOT NULL,
  resource_id     UUID,
  metadata        JSONB NOT NULL DEFAULT '{}',
  ip_address      INET,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Partition by month in production for query performance
```

---

## 5. Folder Structure

```
shieldai/
├── api/                              # FastAPI backend
│   ├── routers/
│   │   ├── webhooks/
│   │   │   ├── m365.py               # POST /webhooks/m365 — Graph API notifications
│   │   │   └── google.py             # POST /webhooks/google — Pub/Sub push
│   │   ├── integrations/
│   │   │   ├── m365.py               # M365 OAuth connect, status, disconnect
│   │   │   └── google.py             # Google Workspace connect, status, disconnect
│   │   ├── events.py                 # GET /v1/events — list, filter, detail
│   │   ├── actions.py                # POST /v1/events/{id}/release|block|whitelist
│   │   ├── analytics.py              # GET /v1/analytics/* — metrics, trends, top-N
│   │   ├── alerts.py                 # GET/POST/DELETE /v1/alerts — alert config
│   │   └── reports.py                # POST /v1/reports/generate
│   ├── detection/
│   │   ├── pipeline.py               # Orchestrates all 4 layers → composite score
│   │   ├── linguistic.py             # Layer 1 — DistilBERT ONNX inference
│   │   ├── behavioral.py             # Layer 2 — spaCy NER + rules engine
│   │   ├── infrastructure.py         # Layer 3 — domain intel, DMARC, IP rep
│   │   ├── thread_context.py         # Layer 4 — thread hijack, impersonation
│   │   └── scoring.py                # Weighted ensemble → risk_score + verdict
│   ├── integrations/
│   │   ├── m365/
│   │   │   ├── client.py             # Graph API client (auth, requests, retry)
│   │   │   ├── subscriptions.py      # Change notification subscription management
│   │   │   ├── messages.py           # Fetch, quarantine, release, annotate messages
│   │   │   └── users.py              # Enumerate tenant mailboxes
│   │   └── google/
│   │       ├── client.py             # Gmail API + Admin SDK client
│   │       ├── pubsub.py             # Pub/Sub topic + subscriber management
│   │       ├── watches.py            # Gmail watch registration + renewal
│   │       └── messages.py           # Fetch, label, release messages
│   ├── workers/
│   │   ├── process_message.py        # Celery task: fetch → detect → respond → log
│   │   ├── renew_subscriptions.py    # Celery beat: renew Graph/Gmail subscriptions
│   │   ├── correlate_attacks.py      # Celery task: cross-event correlation
│   │   ├── generate_report.py        # Celery beat: weekly PDF report
│   │   └── send_alerts.py            # Celery task: PagerDuty, email, Slack alerts
│   ├── models/                       # SQLAlchemy ORM models
│   │   ├── tenant.py
│   │   ├── channel_integration.py
│   │   ├── monitored_mailbox.py
│   │   ├── detection_event.py
│   │   ├── attack_correlation.py
│   │   └── user.py
│   ├── schemas/                      # Pydantic schemas
│   │   ├── events.py
│   │   ├── analytics.py
│   │   └── integrations.py
│   ├── services/
│   │   ├── domain_intel.py           # WHOIS, DNS, cert transparency (+ Redis cache)
│   │   ├── token_manager.py          # Encrypted OAuth token storage + refresh
│   │   ├── correlation_engine.py     # Cross-event attack correlation logic
│   │   └── report_builder.py         # PDF report generation (WeasyPrint)
│   ├── middleware/
│   │   ├── auth.py                   # Session + API key auth
│   │   ├── rate_limit.py             # Per-tenant rate limiting
│   │   └── audit.py                  # Automatic audit log on every mutating request
│   ├── db.py                         # SQLAlchemy async session
│   ├── config.py                     # Pydantic Settings (env vars)
│   ├── celery_app.py                 # Celery app + beat schedule
│   └── main.py                       # FastAPI entrypoint
│
├── ml/                               # ML training pipeline
│   ├── datasets/
│   │   ├── collectors/               # Scripts to fetch public phishing datasets
│   │   └── augmentation.py           # Synthetic LLM phishing sample generation
│   ├── training/
│   │   ├── finetune_distilbert.py    # DistilBERT fine-tuning script
│   │   └── evaluate.py               # FP/TP/F1 benchmark evaluation
│   ├── export/
│   │   └── onnx_export.py            # PyTorch → ONNX + latency benchmark
│   ├── rules/
│   │   └── bec_patterns.yaml         # Behavioral pattern rules (YAML config)
│   └── registry/
│       └── mlflow_client.py          # Model versioning + promotion
│
├── dashboard/                        # Next.js 14 frontend
│   ├── app/
│   │   ├── (auth)/
│   │   │   ├── login/page.tsx
│   │   │   └── signup/page.tsx
│   │   ├── (app)/
│   │   │   ├── dashboard/page.tsx    # Overview + live threat feed
│   │   │   ├── events/
│   │   │   │   ├── page.tsx          # Events list with filters
│   │   │   │   └── [id]/page.tsx     # Event detail + actions
│   │   │   ├── analytics/page.tsx    # Charts + trends
│   │   │   ├── settings/
│   │   │   │   ├── integrations/     # Connect M365 / Google / Slack
│   │   │   │   ├── alerts/           # Alert configuration
│   │   │   │   └── team/             # User management
│   │   │   └── layout.tsx
│   │   └── layout.tsx
│   ├── components/
│   │   ├── threat-feed/
│   │   │   ├── EventCard.tsx
│   │   │   ├── EventDetail.tsx
│   │   │   └── LiveFeed.tsx
│   │   ├── analytics/
│   │   │   ├── AttackVolumeChart.tsx
│   │   │   ├── VerdictBreakdown.tsx
│   │   │   └── TopTargets.tsx
│   │   ├── integrations/
│   │   │   ├── M365Connect.tsx
│   │   │   └── GoogleConnect.tsx
│   │   └── ui/                       # Shadcn/UI base components
│   └── lib/
│       ├── api.ts                    # API client (SWR + fetch)
│       └── types.ts                  # TypeScript interfaces
│
├── infra/                            # Terraform (AWS)
│   ├── main.tf
│   ├── variables.tf
│   └── modules/
│       ├── ecs/                      # ECS Fargate — API + workers
│       ├── rds/                      # PostgreSQL Multi-AZ
│       ├── elasticache/              # Redis cluster
│       ├── alb/                      # Application Load Balancer
│       └── pubsub/                   # GCP Pub/Sub (via Terraform Google provider)
│
├── docs/                             # Mintlify docs
│   ├── quickstart.mdx
│   ├── integrations/
│   │   ├── microsoft-365.mdx
│   │   └── google-workspace.mdx
│   └── api-reference/
│
├── tests/
│   ├── unit/                         # pytest — one file per module
│   ├── integration/                  # Full API + DB integration tests
│   └── load/                         # k6 load tests
│
├── docker-compose.yml
├── Dockerfile
├── .github/workflows/
│   ├── ci.yml
│   └── deploy.yml
└── README.md
```

---

## 6. Environment Variables

```bash
# ── Application ──────────────────────────────────────────────
APP_ENV=production                          # development | staging | production
SECRET_KEY=<256-bit-random-secret>          # Session signing key
ENCRYPTION_KEY=<256-bit-random-secret>      # OAuth token encryption key
ALLOWED_ORIGINS=https://app.shieldai.com

# ── Database ─────────────────────────────────────────────────
DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/shieldai
REDIS_URL=redis://host:6379/0

# ── Microsoft 365 Integration ────────────────────────────────
M365_CLIENT_ID=<Azure AD App client ID>
M365_CLIENT_SECRET=<Azure AD App client secret>
M365_TENANT_ID=common                       # Multi-tenant app
M365_WEBHOOK_SECRET=<random secret>         # Validates Graph API lifecycle events
M365_REDIRECT_URI=https://app.shieldai.com/integrations/m365/callback

# ── Google Workspace Integration ─────────────────────────────
GOOGLE_SERVICE_ACCOUNT_JSON=<base64-encoded service account JSON>
GOOGLE_PUBSUB_PROJECT=shieldai-prod
GOOGLE_PUBSUB_TOPIC=shieldai-gmail-notifications
GOOGLE_PUBSUB_SUBSCRIPTION=shieldai-gmail-sub

# ── ML / Detection ───────────────────────────────────────────
MODEL_PATH=s3://shieldai-models/distilbert-phish-v1.onnx
MLFLOW_TRACKING_URI=http://mlflow:5000
ABUSEIPDB_API_KEY=<key>

# ── Alert Delivery ───────────────────────────────────────────
RESEND_API_KEY=<key>
FROM_EMAIL=alerts@shieldai.com

# ── Billing ──────────────────────────────────────────────────
STRIPE_SECRET_KEY=<key>
STRIPE_WEBHOOK_SECRET=<key>
STRIPE_PROTECT_PRICE_ID=<Stripe price ID>
STRIPE_SHIELD_PRICE_ID=<Stripe price ID>

# ── Observability ────────────────────────────────────────────
DATADOG_API_KEY=<key>
SENTRY_DSN=<dsn>

# ── AWS ──────────────────────────────────────────────────────
AWS_REGION=us-east-1
S3_MODELS_BUCKET=shieldai-models
S3_REPORTS_BUCKET=shieldai-reports
```

---

## 7. External Services & Costs Summary

### Integration Costs to ShieldAI

| Integration | API Cost | Infrastructure | Total/Month (MVP) | Per Customer at Scale |
|---|---|---|---|---|
| Microsoft 365 (Graph API) | **Free** | $30–80 (webhook receiver) | $30–80 | ~$0.50 |
| Google Workspace (Gmail API) | ~$1–5 (Pub/Sub) | Shared infra | $1–5 | ~$0.12 |
| Slack API | **Free** | ~$5–10 incremental | $5–10 | ~$0.10 |
| Microsoft Teams (Graph API) | **Free** | Shared with M365 | $5–15 | ~$0.10 |
| PagerDuty Events API | **Free** | None | $0 | $0 |

### Core Infrastructure Costs

| Service | MVP (5 customers) | 25 Customers | 100 Customers |
|---|---|---|---|
| AWS ECS Fargate | $150–300 | $300–500 | $600–1,000 |
| AWS RDS PostgreSQL | $80–120 | $150–250 | $300–500 |
| AWS ElastiCache Redis | $30–60 | $80–120 | $150–250 |
| AWS S3 | $5–10 | $10–20 | $20–40 |
| Cloudflare | $20 | $20 | $20 |
| GCP Pub/Sub | $1–5 | $5–15 | $15–40 |
| AbuseIPDB | $50 | $50 | $50 |
| Datadog | $150 | $200 | $300 |
| Resend | $20 | $30 | $50 |
| Stripe | ~$45 (at $1.5K MRR) | ~$225 (at $7.5K MRR) | ~$900 (at $30K MRR) |
| Mintlify | $150 | $150 | $150 |
| MLflow (EC2 t3.small) | $15 | $15 | $30 |
| **TOTAL** | **~$716–$950/month** | **~$1,235–$1,595/month** | **~$2,585–$3,330/month** |

### Unit Economics at Scale

| Stage | Customers | MRR | Infra Cost | Gross Margin |
|---|---|---|---|---|
| MVP | 5 | $7,500 | $833 | ~89% |
| Early | 25 | $50,000 | $1,400 | ~97% |
| Growth | 100 | $200,000 | $2,960 | ~98.5% |

### One-Time Compliance Costs (Year 1)

| Item | Cost |
|---|---|
| SOC 2 Type II audit | $15,000–$30,000 |
| GDPR / CCPA legal (DPA drafting) | $3,000–$8,000 |
| External penetration test | $8,000–$15,000 |
| Microsoft 365 App Review | Free |
| Google Workspace Marketplace | $5 one-time |
| **Total Year 1 Compliance** | **$26,005–$53,005** |

---

## 8. Definition of Done — Launch Checklist

### Detection Quality
- [ ] FP rate < 0.5% on held-out benchmark dataset (results documented)
- [ ] TP rate > 90% on known attack pattern test set
- [ ] End-to-end detection latency < 3 seconds (email), measured in load test
- [ ] All 4 detection layers contributing to composite score
- [ ] ONNX inference < 50ms p99 on production hardware

### Microsoft 365 Integration
- [ ] Admin consent flow works in a real customer tenant (not just test)
- [ ] Change notification subscriptions auto-renew without manual intervention
- [ ] Tier 3 quarantine moves message successfully; release restores to Inbox
- [ ] Tier 2 warning banner renders in Outlook Web App and Outlook Desktop
- [ ] Internal sender filter confirmed: zero internal messages reach detection engine
- [ ] Rate limit handling tested: no dropped messages during simulated 429 storm

### Google Workspace Integration
- [ ] Domain-wide delegation setup guide tested by a non-engineer (under 20 minutes)
- [ ] Pub/Sub watch registrations auto-renew without manual intervention
- [ ] Tier 3 quarantine applies correctly; release restores to Inbox
- [ ] Tier 2 warning label renders in Gmail Web
- [ ] Internal sender filter confirmed for Google domain

### Dashboard
- [ ] Live threat feed updates in < 2 seconds from event creation
- [ ] All incident actions (Release / Block / Whitelist) execute correctly with audit trail
- [ ] Weekly PDF report generates with accurate data and emails to configured address
- [ ] Onboarding wizard tested: new customer connects M365 in < 30 minutes unassisted
- [ ] Dashboard load time < 2 seconds on production

### Security & Compliance
- [ ] Zero message content ever written to database (confirmed by DB audit)
- [ ] All secrets in AWS Secrets Manager — no hardcoded credentials anywhere in codebase
- [ ] External penetration test complete — no critical findings
- [ ] GDPR Data Processing Agreement available for customer signature
- [ ] Webhook signature validation working for both M365 and Google push notifications
- [ ] Automated rollback tested and confirmed < 5 minutes to prior version

### Business Readiness
- [ ] 5 design partners using product on real tenant for > 7 days
- [ ] Stripe checkout → plan activation → monitoring start all working end-to-end
- [ ] 14-day free trial with automatic conversion prompt working
- [ ] Support email with < 24hr SLA response defined and staffed
- [ ] Status page live at `status.shieldai.com`
- [ ] Microsoft 365 App submission filed (begin 2–4 week review)
- [ ] Google Workspace Marketplace listing submitted

---

*ShieldAI Enterprise Communication Shield — MVP Spec v1.0 — June 2026*
