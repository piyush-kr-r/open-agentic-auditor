# Open Agentic Header Auditor

A browser-native, zero-backend 3-agent web application built for the **Cognizant Open Agentic Web Challenge**. It parses raw HTTP response headers, audits security posture, generates remediation guidance, and logs an execution trace directly in the client.

## Architecture & Files

- `agent.json` — Public, machine-readable agent network specification (`parser` → `auditor` → `remediator`).
- `runtime.js` — Browser ES6 runtime (`AgenticRuntime`) that loads `agent.json`, runs the multi-agent pipeline, supports deterministic offline mode by default, and optionally uses a user-supplied OpenAI API key (BYOK) in browser memory.
- `index.html` — User interface, sample header loader, BYOK controls, and execution trace viewer.
- `style.css` — Dark-mode styling for the auditor interface.

## Run Locally

From inside the `open-agentic-auditor` directory:

```bash
python3 -m http.server 8000
```

Open `http://localhost:8000` in your browser, click **Load Vulnerable Sample**, and click **Run Agent Network**.

## Deploy on GitHub Pages

1. Push the repository to GitHub (`main` branch).
2. Open **Settings → Pages**.
3. Under **Build and deployment**, set **Source** to **Deploy from a branch**, select **`main`** and **`/ (root)`**, and save.
4. Verify both the app URL and `/agent.json` load over HTTPS.

## Privacy & BYOK Notes

- All header parsing and auditing run client-side.
- Offline deterministic mode requires no API keys.
- If you enter an OpenAI key in the BYOK panel, it stays in page memory for that session and falls back to deterministic rules if the request fails.