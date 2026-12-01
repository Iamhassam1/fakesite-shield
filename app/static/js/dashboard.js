const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanBtn = document.getElementById("scan-btn");
const errorBanner = document.getElementById("error-banner");
const resultSection = document.getElementById("result-section");
const enginesSection = document.getElementById("engines-section");

const scoreRing = document.getElementById("score-ring");
const scoreValue = document.getElementById("score-value");
const verdictBadge = document.getElementById("verdict-badge");
const ratioText = document.getElementById("ratio-text");
const scannedUrl = document.getElementById("scanned-url");
const enginesGrid = document.getElementById("engines-grid");
const historyList = document.getElementById("history-list");
const refreshHistoryBtn = document.getElementById("refresh-history-btn");

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove("hidden");
}

function clearError() {
  errorBanner.textContent = "";
  errorBanner.classList.add("hidden");
}

function getScoreColor(score) {
  if (score >= 70) return "#ef4444";
  if (score >= 35) return "#f59e0b";
  return "#10b981";
}

function renderScanResult(data) {
  const score = Number(data.overall_score ?? 0);
  const verdict = String(data.verdict ?? "Safe");
  const flagged = Number(data.flagged_engines ?? 0);
  const total = Number(data.total_engines ?? (data.engines?.length || 0));

  resultSection.classList.remove("hidden");
  enginesSection.classList.remove("hidden");

  scoreValue.textContent = score;
  scoreRing.style.setProperty("--pct", `${Math.min(100, Math.max(0, score))}%`);
  scoreRing.style.setProperty("--ring-color", getScoreColor(score));

  verdictBadge.textContent = verdict;
  verdictBadge.className = `badge ${verdict.toLowerCase()}`;

  ratioText.textContent = `${flagged} / ${total} engines flagged this URL`;
  scannedUrl.textContent = data.normalized_url || data.url || "";

  const engines = Array.isArray(data.engines) ? data.engines : [];
  enginesGrid.innerHTML = engines
    .map((eng) => {
      const pts = Number(eng.risk_points ?? 0);
      const engVerdict = String(eng.verdict ?? "clean");
      const findings = Array.isArray(eng.findings) ? eng.findings : [];

      return `
        <div class="card engine-card">
          <div class="engine-head">
            <span class="engine-name">${eng.engine_name || "Engine"}</span>
            <span class="badge ${engVerdict.toLowerCase()}">${engVerdict.toUpperCase()}</span>
          </div>
          <div class="engine-points">${pts} / 100 risk points</div>
          <div class="progress-bar">
            <div class="progress-fill" style="width: ${Math.min(100, Math.max(0, pts))}%;"></div>
          </div>
          <div class="engine-summary">${eng.summary || ""}</div>
          ${
            findings.length
              ? `<ul class="findings-list">${findings.map((f) => `<li>${f}</li>`).join("")}</ul>`
              : ""
          }
        </div>
      `;
    })
    .join("");
}

async function loadHistory() {
  try {
    const res = await fetch("/api/history?limit=8");
    if (!res.ok) return;
    const items = await res.json();
    if (!Array.isArray(items) || items.length === 0) {
      historyList.innerHTML = `<div class="empty-state">No recent scans yet.</div>`;
      return;
    }

    historyList.innerHTML = items
      .map(
        (item) => `
          <div class="history-item" data-id="${item.id}">
            <div style="min-width: 0;">
              <div class="history-url">${item.normalized_url || item.url}</div>
              <div class="history-meta">${item.verdict} • ${item.flagged_engines}/${item.total_engines} flagged</div>
            </div>
            <strong>${item.overall_score}</strong>
          </div>
        `
      )
      .join("");

    historyList.querySelectorAll(".history-item").forEach((el) => {
      el.addEventListener("click", async () => {
        const scanId = el.getAttribute("data-id");
        const detailRes = await fetch(`/api/scan/${scanId}`);
        if (detailRes.ok) {
          renderScanResult(await detailRes.json());
        }
      });
    });
  } catch (_) {
    // Keep UI responsive if history endpoint is temporarily unreachable
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearError();

  const targetUrl = urlInput.value.trim();
  if (!targetUrl) return;

  scanBtn.disabled = true;
  scanBtn.textContent = "Scanning...";

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
    });

    const payload = await res.json();
    if (!res.ok) {
      showError(payload.detail || "Scan failed. Please check the URL and try again.");
      return;
    }

    renderScanResult(payload);
    await loadHistory();
  } catch (_) {
    showError("Network error while contacting the scanner API.");
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = "Scan URL";
  }
});

refreshHistoryBtn.addEventListener("click", loadHistory);
loadHistory();