# AgentSOC dashboard

A React and TypeScript security workspace with an overview, event history, and log analysis.

## Run locally

From this directory, run `npm install` if dependencies are missing, then `npm run dev`.
From the repository root, start the backend with `.venv/Scripts/python.exe -m uvicorn src.main:app --host 127.0.0.1 --port 8000`.
Open the local URL printed by Vite (normally http://127.0.0.1:5173).

The dashboard uses the current browser hostname on port 8000 by default. To use another backend, copy `.env.example` to `.env.local`, set `VITE_API_URL`, and restart Vite. HTTPS pages require an HTTPS backend with WSS support.

## Workspace

- **Overview:** recorded event counts, flagged events, blocked inputs, average processing time, event activity, and severity distribution. All metrics follow the selected date range.
- **Events:** search by classification, incident ID, address, flag, or payload; filter severity; paginate; and export the exact filtered results as JSON.
- **Analyze log:** paste a log or choose an example. The HTTP request waits for its own completed analysis; websocket delivery updates history independently and is deduplicated by incident ID.
- **Examples:** health checks and prompt injection for fast checks; sign-in activity, credential theft, and lateral movement for AI investigation; ransomware activity as a critical attack scenario. These are log text, never executable actions. Labels describe intended paths; the backend determines the actual route and severity.
- **Layers:** new results record the actual output from preparation, input safety, AI analysis, and response validation. Each layer includes its status, timing, a short explanation, readable findings, and JSON export. Expand several layers together to compare them. Intermediate masked values are preserved before downstream changes and final rehydration.
- **Complete EIO:** the EIO tab shows every field in the final enriched incident object. Switch to Full event for routing, timings, and all recorded layer outputs. Search highlights values without removing content; copy and download export the complete selected object. Earlier events without snapshots remain inspectable through their final EIO.
- **Last analysis:** reopen the result of your last submission from the analysis form. Quick guide has one entry in the sidebar.
- **Event details:** inspect context, original and sanitized evidence, input safety, reasoning, graph validation, and response recommendations. Export a Markdown report or copy backend JSON.
- **Response:** isolation is available only for a known target with a feasible isolation recommendation. It requires a separate review and confirmation. Failures are surfaced, and simulated isolation is explicitly labeled. Backend validation also enforces these constraints.
- **Preview demo:** optional sample data is clearly marked and cannot execute response actions. Demo exports are marked as demo data.
- **Appearance:** dark and light themes, responsive navigation, keyboard focus states, native modal focus management, and reduced-motion support.

## Data behavior

History loads up to 500 completed events from `/api/incidents` and refreshes after websocket reconnection. The backend currently keeps events in memory, so restarting it clears its history. Missing results are shown as unavailable; the dashboard does not manufacture risk scores, attack mappings, timings, or validation success. Timestamps use the browser's local timezone.

The AI model connection is reported separately from backend and event-stream connections. Fast-route checks can run while the AI model is offline; deeper analysis may require manual review.

The ingestion headers retain the repository's development attestation convention. A backend configured with real signing keys will require a corresponding authenticated signing integration.

## Verification

Requires Node.js 24 or newer for the built-in TypeScript test runner.

```sh
npm test
npm run build
npx eslint src/App.tsx src/hooks src/lib src/components/dashboard
```

From the repository root, run the dashboard API tests:

```sh
.venv/Scripts/python.exe -m pytest tests/test_dashboard_api.py -q
```

These tests mock all isolation actions and do not disconnect real hosts. Older dashboard components are retained in the source tree to preserve existing local work; the active app uses `src/components/dashboard` and `src/dashboard.css`.
