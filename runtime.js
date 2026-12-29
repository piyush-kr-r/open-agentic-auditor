export class AgenticRuntime {
  constructor(specUrl = "./agent.json") {
    this.specUrl = specUrl;
    this.spec = null;
    this.trace = [];
  }

  async loadSpec() {
    const res = await fetch(this.specUrl);
    if (!res.ok) throw new Error(`Failed to load ${this.specUrl}: ${res.status}`);
    this.spec = await res.json();
    return this.spec;
  }

  log(agentId, message, data = null) {
    this.trace.push({
      timestamp: new Date().toISOString(),
      agent: agentId,
      message,
      data
    });
  }

  parseHeaders(rawText) {
    const headers = {};
    const lines = rawText.split(/\r?\n/);
    for (const line of lines) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      const value = line.slice(idx + 1).trim();
      if (key) headers[key] = headers[key] ? `${headers[key]}; ${value}` : value;
    }
    this.log("parser", `Parsed ${Object.keys(headers).length} header(s).`, headers);
    return headers;
  }

  auditSecurity(headers) {
    const findings = [];
    const check = (header, severity, passCondition, missingMsg, weakMsg, fix) => {
      if (!headers[header]) {
        findings.push({ header, severity, status: "MISSING", message: missingMsg, fix });
      } else if (passCondition && !passCondition(headers[header])) {
        findings.push({ header, severity, status: "WEAK", message: weakMsg, fix });
      } else {
        findings.push({ header, severity: "INFO", status: "PASS", message: `${header} is configured.`, fix: null });
      }
    };

    check(
      "content-security-policy",
      "HIGH",
      (v) => !v.includes("unsafe-inline") && !v.includes("*"),
      "Missing Content-Security-Policy (increases XSS risk).",
      "CSP allows 'unsafe-inline' or wildcard '*'.",
      "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self';"
    );

    check(
      "strict-transport-security",
      "HIGH",
      (v) => /max-age=(\d+)/i.test(v) && parseInt(v.match(/max-age=(\d+)/i)[1], 10) >= 31536000,
      "Missing HSTS header (allows protocol downgrade).",
      "HSTS max-age is shorter than 1 year (31536000).",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
    );

    check(
      "x-content-type-options",
      "MEDIUM",
      (v) => v.toLowerCase() === "nosniff",
      "Missing X-Content-Type-Options.",
      "X-Content-Type-Options should be set to 'nosniff'.",
      "X-Content-Type-Options: nosniff"
    );

    check(
      "x-frame-options",
      "MEDIUM",
      (v) => /deny|sameorigin/i.test(v),
      "Missing X-Frame-Options (clickjacking exposure).",
      "Use DENY or SAMEORIGIN for X-Frame-Options.",
      "X-Frame-Options: DENY"
    );

    check(
      "referrer-policy",
      "LOW",
      (v) => /no-referrer|strict-origin|same-origin/i.test(v),
      "Missing Referrer-Policy.",
      "Consider a stricter Referrer-Policy.",
      "Referrer-Policy: strict-origin-when-cross-origin"
    );

    if (headers["set-cookie"]) {
      const c = headers["set-cookie"].toLowerCase();
      if (!c.includes("secure") || !c.includes("httponly") || !c.includes("samesite")) {
        findings.push({
          header: "set-cookie",
          severity: "HIGH",
          status: "WEAK",
          message: "Set-Cookie is missing one or more flags: Secure, HttpOnly, SameSite.",
          fix: "Append '; Secure; HttpOnly; SameSite=Lax' to session cookies."
        });
      }
    }

    const score = Math.max(
      0,
      100 -
        findings.reduce((acc, f) => {
          if (f.status === "PASS") return acc;
          return acc + (f.severity === "HIGH" ? 25 : f.severity === "MEDIUM" ? 15 : 5);
        }, 0)
    );

    const result = { score, findings };
    this.log("auditor", `Audit complete. Security score: ${score}/100.`, result);
    return result;
  }

  async remediate(auditResult, llmConfig = {}) {
    const actionable = auditResult.findings.filter((f) => f.status !== "PASS");
    const deterministicSummary = actionable.length
      ? actionable.map((f) => `[${f.severity}] ${f.header} (${f.status}): ${f.fix}`).join("\n")
      : "No major header weaknesses detected in the provided snippet.";

    if (llmConfig.apiKey && llmConfig.provider === "openai") {
      try {
        this.log("remediator", "Calling BYOK OpenAI endpoint for tailored summary...");
        const resp = await fetch("https://api.openai.com/v1/chat/completions", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${llmConfig.apiKey}`
          },
          body: JSON.stringify({
            model: llmConfig.model || "gpt-4o-mini",
            messages: [
              { role: "system", content: "You are a concise web security engineer. Summarize prioritized header fixes in 4 bullets." },
              { role: "user", content: JSON.stringify(actionable) }
            ]
          })
        });
        if (!resp.ok) throw new Error(`API ${resp.status}`);
        const json = await resp.json();
        const text = json.choices?.[0]?.message?.content || deterministicSummary;
        this.log("remediator", "Generated BYOK LLM remediation summary.");
        return { mode: "byok-openai", summary: text, fixes: actionable };
      } catch (err) {
        this.log("remediator", `BYOK call failed (${err.message}); falling back to deterministic mode.`);
      }
    }

    this.log("remediator", "Generated deterministic offline remediation report.");
    return { mode: "deterministic-offline", summary: deterministicSummary, fixes: actionable };
  }

  async run(rawHeaders, llmConfig = {}) {
    this.trace = [];
    if (!this.spec) await this.loadSpec();
    const parsed = this.parseHeaders(rawHeaders);
    const audited = this.auditSecurity(parsed);
    const remediation = await this.remediate(audited, llmConfig);
    return { spec: this.spec, parsed, audited, remediation, trace: this.trace };
  }
}