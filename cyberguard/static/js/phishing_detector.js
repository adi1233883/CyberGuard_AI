// AI Phishing Detector - client-side logic

(function () {
  const form = document.getElementById("phishingForm");
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("emailFileInput");
  const dropZoneLabel = document.getElementById("dropZoneLabel");
  const textArea = document.getElementById("emailTextArea");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const analyzeBtnText = document.getElementById("analyzeBtnText");
  const resultContainer = document.getElementById("resultContainer");
  const formError = document.getElementById("formError");

  if (!form) return;

  // --- Drag & drop / click-to-browse wiring ---
  dropZone.addEventListener("click", () => fileInput.click());
  ["dragenter", "dragover"].forEach(evt =>
    dropZone.addEventListener(evt, (e) => { e.preventDefault(); dropZone.classList.add("dragover"); })
  );
  ["dragleave", "drop"].forEach(evt =>
    dropZone.addEventListener(evt, (e) => { e.preventDefault(); dropZone.classList.remove("dragover"); })
  );
  dropZone.addEventListener("drop", (e) => {
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      updateDropLabel();
    }
  });
  fileInput.addEventListener("change", updateDropLabel);

  function updateDropLabel() {
    if (fileInput.files.length) {
      dropZoneLabel.textContent = `Selected file: ${fileInput.files[0].name}`;
    } else {
      dropZoneLabel.textContent = "Drag & drop a .txt or .eml file here, or click to browse";
    }
  }

  function getCsrfToken() {
    return document.querySelector('input[name="csrfmiddlewaretoken"]').value;
  }

  function indicatorLabel(key) {
    const labels = {
      fake_sender: "Fake Sender", suspicious_urls: "Suspicious URLs",
      urgent_language: "Urgent Language", fake_login_request: "Fake Login Request",
      banking_scam: "Banking Scam", qr_code_scam: "QR Code Scam",
      attachment_risk: "Attachment Risk", social_engineering: "Social Engineering",
      credential_harvesting: "Credential Harvesting",
    };
    return labels[key] || key;
  }

  function riskBadgeClass(riskLevel) {
    if (riskLevel === "Safe") return "safe";
    if (riskLevel === "Suspicious") return "suspicious";
    if (riskLevel === "High Risk") return "dangerous";
    return "secondary";
  }

  function renderResult(data) {
    const badgeClass = riskBadgeClass(data.risk_level);
    const indicators = data.indicators || {};
    const reasons = data.reasons || [];
    const recommendations = data.recommendations || [];

    const indicatorsHtml = Object.keys(indicators).length
      ? Object.entries(indicators).map(([key, flagged]) => `
          <span class="indicator-pill ${flagged ? "flagged" : "clear"}">
            <i class="bi ${flagged ? "bi-exclamation-triangle-fill" : "bi-check-circle"}"></i>
            ${indicatorLabel(key)}
          </span>`).join("")
      : `<span class="text-muted small">No specific indicators returned.</span>`;

    const reasonsHtml = reasons.length
      ? reasons.map(r => `<li class="small mb-1">${escapeHtml(r)}</li>`).join("")
      : `<li class="small text-muted">No detailed findings provided.</li>`;

    const recsHtml = recommendations.length
      ? recommendations.map(r => `<li class="small mb-1"><i class="bi bi-check2-circle text-accent"></i> ${escapeHtml(r)}</li>`).join("")
      : `<li class="small text-muted">No recommendations available.</li>`;

    const errorNotice = data.ok === false
      ? `<div class="alert alert-warning cg-alert mb-3">${escapeHtml(data.error || "AI analysis could not complete.")}</div>`
      : "";

    resultContainer.innerHTML = `
      ${errorNotice}
      <div class="cg-card">
        <div class="row g-4 align-items-center mb-3">
          <div class="col-md-4 text-center">
            <div class="probability-ring-wrap">
              <svg width="130" height="130" viewBox="0 0 130 130">
                <circle cx="65" cy="65" r="56" stroke="#101d3d" stroke-width="12" fill="none"/>
                <circle cx="65" cy="65" r="56" stroke="url(#pgrad)" stroke-width="12" fill="none"
                  stroke-dasharray="${data.phishing_probability}, 100" pathLength="100"
                  stroke-linecap="round" transform="rotate(-90 65 65)"/>
                <defs><linearGradient id="pgrad" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#f43f5e"/>
                </linearGradient></defs>
              </svg>
              <div class="score-value">
                <span class="num">${data.phishing_probability}%</span>
                <span class="label">Phishing Probability</span>
              </div>
            </div>
          </div>
          <div class="col-md-8">
            <span class="badge badge-risk-${badgeClass} px-3 py-2 fs-6 mb-2">${escapeHtml(data.risk_level)}</span>
            <p class="mb-0 text-muted">${escapeHtml(data.summary || "")}</p>
          </div>
        </div>

        <h6 class="text-muted mb-2">Detected Indicators</h6>
        <div class="mb-3">${indicatorsHtml}</div>

        <div class="row g-4">
          <div class="col-md-6">
            <h6 class="text-muted mb-2">Why This Verdict</h6>
            <ul class="mb-0">${reasonsHtml}</ul>
          </div>
          <div class="col-md-6">
            <h6 class="text-muted mb-2">Recommendations</h6>
            <ul class="mb-0">${recsHtml}</ul>
          </div>
        </div>
      </div>
    `;
    resultContainer.classList.remove("d-none");
    resultContainer.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    formError.classList.add("d-none");

    if (!textArea.value.trim() && !fileInput.files.length) {
      formError.textContent = "Please paste an email or upload a .txt/.eml file.";
      formError.classList.remove("d-none");
      return;
    }

    const formData = new FormData();
    formData.append("csrfmiddlewaretoken", getCsrfToken());
    formData.append("email_text", textArea.value);
    if (fileInput.files.length) {
      formData.append("email_file", fileInput.files[0]);
    }

    analyzeBtn.disabled = true;
    analyzeBtnText.innerHTML = `<span class="ai-spinner"></span> Analyzing with AI...`;

    try {
      const resp = await fetch(window.PHISHING_ANALYZE_URL, {
        method: "POST",
        headers: { "X-Requested-With": "XMLHttpRequest" },
        body: formData,
      });
      const data = await resp.json();

      if (!resp.ok && !data) {
        throw new Error("Server error");
      }
      renderResult(data);
    } catch (err) {
      formError.textContent = "Something went wrong while analyzing. Please try again.";
      formError.classList.remove("d-none");
    } finally {
      analyzeBtn.disabled = false;
      analyzeBtnText.innerHTML = `<i class="bi bi-search"></i> Analyze Email`;
    }
  });
})();
