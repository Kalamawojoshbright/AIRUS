const samples = {
  scam: "URGENT: Your Mobile Money account is blocked. Send your verification code immediately to restore access.",
  benign: "See you at the library after class. I'll bring the book."
};

const messageInput = document.querySelector("#message-input");
const analyzeButton = document.querySelector("#analyze-button");
const resultBox = document.querySelector("#analysis-result");
const exportButton = document.querySelector("#export-button");
const evidenceStatus = document.querySelector("#evidence-status");
const charCount = document.querySelector("#char-count");
let latestAnalysis = null;
let decoySessionId = null;

function showError(container, message) {
  container.className = "result-box review";
  container.replaceChildren();
  const icon = document.createElement("span");
  icon.className = "result-icon";
  icon.textContent = "!";
  const content = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = "Could not complete the request";
  const detail = document.createElement("p");
  detail.textContent = message;
  content.append(title, detail);
  container.append(icon, content);
}

function renderAnalysis(result) {
  const ruleResult = result.rule_analysis || result;
  const aiResult = result.ai_analysis;
  const labels = {
    suspicious: ["Multiple warning signs", "Treat this message cautiously and verify through an official channel."],
    needs_review: ["One warning sign found", "A single indicator is not proof. Verify the request independently."],
    no_rule_match: ["No rule match", "This prototype found no listed warning signs. That does not prove the message is safe."]
  };
  const combined = result.combined_assessment?.classification || result.classification;
  const [titleText, summaryText] = labels[combined] || labels.no_rule_match;
  resultBox.className = `result-box ${combined === "suspicious" ? "suspicious" : combined === "needs_review" || combined === "rule_ai_disagreement" ? "review" : ""}`;
  resultBox.replaceChildren();
  const icon = document.createElement("span");
  icon.className = "result-icon";
  icon.textContent = result.classification === "suspicious" ? "!" : result.classification === "needs_review" ? "?" : "✓";
  const content = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = titleText;
  const summary = document.createElement("p");
  summary.textContent = summaryText;
  content.append(title, summary);

  if (ruleResult.findings.length) {
    const list = document.createElement("ul");
    list.className = "findings";
    for (const finding of ruleResult.findings) {
      const item = document.createElement("li");
      item.textContent = `Rule: ${finding.explanation}`;
      list.append(item);
    }
    content.append(list);
  }
  if (aiResult && aiResult.status === "available") {
    const aiList = document.createElement("ul");
    aiList.className = "findings";
    if (aiResult.findings.length) {
      aiResult.findings.forEach((finding) => {
        const item = document.createElement("li");
        item.textContent = `AI: ${finding.explanation}`;
        aiList.append(item);
      });
    } else {
      const item = document.createElement("li");
      item.textContent = `AI: ${aiResult.classification} · ${aiResult.caveat || "No external verification"}`;
      aiList.append(item);
    }
    content.append(aiList);
  } else if (aiResult) {
    const aiStatus = document.createElement("p");
    aiStatus.className = "result-meta";
    aiStatus.textContent = aiResult.status === "error"
      ? `AI: unavailable (${aiResult.reason || "provider error"}) · rules remain active`
      : "AI: not configured · rules remain active";
    content.append(aiStatus);
  }
  const meta = document.createElement("p");
  meta.className = "result-meta";
  meta.textContent = "RULE FINDINGS · INDEPENDENT AI FINDINGS · NO AUTOMATIC EXTERNAL VERIFICATION";
  content.append(meta);
  resultBox.append(icon, content);

  const dna = ruleResult.scam_dna;
  document.querySelector("#dna-content").className = "dna-empty";
  document.querySelector("#dna-content").textContent = dna.features.length
    ? `SHA-256 · ${dna.sha256}`
    : "No pattern features were detected, so the signature contains no feature labels.";
  document.querySelector("#dna-size").textContent = `${dna.serialized_bytes} bytes`;
  latestAnalysis = result;
  exportButton.disabled = false;
  evidenceStatus.textContent = "Report generation is ready. The server does not retain the report.";
}

async function postJson(path, data) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
  return payload;
}

async function startDecoySession() {
  try {
    const result = await postJson("/api/decoy/start", {});
    decoySessionId = result.session_id;
  } catch (_error) {
    decoySessionId = null;
  }
}

analyzeButton.addEventListener("click", async () => {
  analyzeButton.disabled = true;
  analyzeButton.textContent = "Checking…";
  try {
    const result = await postJson("/api/analyze", { message: messageInput.value });
    renderAnalysis(result);
  } catch (error) {
    showError(resultBox, error.message);
  } finally {
    analyzeButton.disabled = false;
    analyzeButton.innerHTML = 'Analyze message <span aria-hidden="true">→</span>';
  }
});

messageInput.addEventListener("input", () => {
  charCount.textContent = `${messageInput.value.length} / 5000`;
});

for (const button of document.querySelectorAll("[data-sample]")) {
  button.addEventListener("click", () => {
    messageInput.value = samples[button.dataset.sample];
    messageInput.dispatchEvent(new Event("input"));
    messageInput.focus();
  });
}

document.querySelector("#decoy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = document.querySelector("#decoy-input");
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  try {
    if (!decoySessionId) await startDecoySession();
    if (!decoySessionId) throw new Error("Could not start a local decoy session");
    const result = await postJson("/api/decoy/reply", {
      session_id: decoySessionId,
      message: input.value,
    });
    const userBubble = document.createElement("div");
    userBubble.className = "chat-bubble simulated";
    const userLabel = document.createElement("span");
    userLabel.textContent = "TESTER INPUT · LOCAL SIMULATION";
    userBubble.append(userLabel, document.createTextNode(input.value));
    const replyBubble = document.createElement("div");
    replyBubble.className = "chat-bubble airus";
    const replyLabel = document.createElement("span");
    replyLabel.textContent = result.mode === "real_ai"
      ? `AIRUS DECOY · AI · ${result.model}`
      : result.mode === "safety_guard"
        ? "AIRUS DECOY · LOCAL SAFETY GUARD"
        : "AIRUS DECOY · SCRIPTED FALLBACK";
    replyBubble.append(replyLabel, document.createTextNode(result.reply));
    document.querySelector("#conversation").append(userBubble, replyBubble);
    document.querySelector("#conversation").scrollTop = document.querySelector("#conversation").scrollHeight;
    const modeLabel = result.mode === "real_ai"
      ? `${result.provider} · ${result.model}`
      : result.mode === "safety_guard"
        ? "local safety guard"
        : "scripted fallback · AI unavailable";
    document.querySelector("#decoy-tactic").textContent = `Recognized tactic: ${result.tactic.replaceAll("_", " ")} · ${modeLabel}`;
    if (result.end_session) decoySessionId = null;
    input.value = "";
  } catch (error) {
    document.querySelector("#decoy-tactic").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

exportButton.addEventListener("click", async () => {
  exportButton.disabled = true;
  try {
    const report = await postJson("/api/evidence", { message: messageInput.value });
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `airus-incident-${report.created_at.replaceAll(":", "-")}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1_000);
    evidenceStatus.textContent = "Report downloaded. It includes the original message; review before sharing.";
  } catch (error) {
    evidenceStatus.textContent = `Report not generated: ${error.message}`;
  } finally {
    exportButton.disabled = !latestAnalysis;
  }
});

document.querySelector("#theme-toggle").addEventListener("click", () => {
  document.body.classList.toggle("light");
});

document.querySelectorAll(".pillar").forEach((pillar) => {
  pillar.addEventListener("click", () => {
    document.querySelectorAll(".pillar").forEach((item) => item.classList.remove("active"));
    pillar.classList.add("active");
  });
});

fetch("/api/health")
  .then((response) => response.json())
  .then((health) => {
    const mode = document.querySelector("#analysis-mode");
    if (mode) {
      mode.textContent = health.ai_status === "configured"
        ? `RULES + AI · ${health.ai_provider}`.toUpperCase().slice(0, 32)
        : "RULES + AI READY · NOT CONFIGURED";
    }
  })
  .catch(() => {});

startDecoySession();

const immunityForm = document.querySelector("#immunity-form");
const immunityInput = document.querySelector("#immunity-input");
const immunityResult = document.querySelector("#immunity-result");

function addImmunityLine(container, label, value) {
  const paragraph = document.createElement("p");
  const strong = document.createElement("strong");
  strong.textContent = `${label}: `;
  paragraph.append(strong, document.createTextNode(String(value)));
  container.append(paragraph);
}

function featureNames(features) {
  const labels = {
    urgency_pressure: "Urgency / pressure",
    financial_impersonation: "Financial impersonation",
    payment_manipulation: "Payment manipulation",
    credential_seeking: "Credential seeking",
    suspicious_http_link: "Non-HTTPS link",
    shortened_link: "Shortened link",
    account_threat: "Account threat",
    reward_bait: "Reward persuasion",
    threat_coercion: "Threat / coercion",
    userinfo_link: "URL embeds user information"
  };
  return features.length ? features.map((feature) => labels[feature] || feature).join(", ") : "None";
}

async function refreshImmunityOverview() {
  try {
    const response = await fetch("/api/immunity/overview");
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not load local intelligence");
    const stats = data.stats;
    document.querySelector("#stat-signatures").textContent = stats.total_signatures;
    document.querySelector("#stat-verified").textContent = stats.verified_signatures;
    document.querySelector("#stat-reports").textContent = stats.unverified_reports;
    document.querySelector("#stat-revoked").textContent = stats.revoked_signatures;
    document.querySelector("#stat-new").textContent = stats.new_patterns_detected;
    document.querySelector("#stat-related").textContent = stats.related_patterns_detected;
    document.querySelector("#stat-sync").textContent = stats.last_sync_status.replaceAll("_", " ").toUpperCase();
  } catch (error) {
    immunityResult.textContent = `Local immunity database unavailable: ${error.message}`;
  }
}

immunityForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.querySelector("#immunity-analyze");
  button.disabled = true;
  immunityResult.textContent = "Extracting structural features and comparing local signatures…";
  try {
    const result = await postJson("/api/immunity/analyze", { message: immunityInput.value });
    immunityResult.replaceChildren();
    const title = document.createElement("strong");
    title.textContent = `Result · ${result.comparison.result.replaceAll("_", " ")}`;
    immunityResult.append(title);
    addImmunityLine(immunityResult, "Initial rule assessment", result.classification);
    addImmunityLine(immunityResult, "Pattern category", result.pattern.category.replaceAll("_", " "));
    addImmunityLine(immunityResult, "Scam DNA v3", `${result.scam_dna.signature_id} · ${result.scam_dna.serialized_bytes} bytes`);
    addImmunityLine(immunityResult, "Similarity", `${(result.comparison.similarity * 100).toFixed(1)}%`);
    addImmunityLine(immunityResult, "Matching indicators", featureNames(result.comparison.matching_features));
    addImmunityLine(immunityResult, "Incoming-only indicators", featureNames(result.comparison.incoming_only_features));
    addImmunityLine(immunityResult, "Known-only indicators", featureNames(result.comparison.signature_only_features));
    addImmunityLine(immunityResult, "Evidence", featureNames(result.pattern.features));
    addImmunityLine(immunityResult, "Evolution note", result.threat_evolution.authorship_claim);
    const disclaimer = document.createElement("p");
    disclaimer.className = "disclaimer";
    disclaimer.textContent = "Local synthetic fixtures only. Similarity is not proof of shared authorship or verified real-world intelligence.";
    immunityResult.append(disclaimer);
    await refreshImmunityOverview();
  } catch (error) {
    immunityResult.textContent = `Comparison failed: ${error.message}`;
  } finally {
    button.disabled = false;
  }
});

document.querySelector("#network-simulate").addEventListener("click", async () => {
  const button = document.querySelector("#network-simulate");
  button.disabled = true;
  immunityResult.textContent = "Running isolated three-node signature exchange…";
  try {
    const result = await postJson("/api/immunity/simulate", { message: immunityInput.value });
    immunityResult.replaceChildren();
    const title = document.createElement("strong");
    title.textContent = `SIMULATED NETWORK · ${result.nodes_received}/${result.nodes_total} nodes received signature`;
    immunityResult.append(title);
    addImmunityLine(immunityResult, "Exported signature", `${result.shared_signature.signature_id} · ${result.export_bytes} bytes`);
    for (const node of result.nodes) {
      addImmunityLine(
        immunityResult,
        node.node,
        `${node.role.replaceAll("_", " ")} · ${node.received ? "received" : "origin"} · ${node.result.result.replaceAll("_", " ")} (${(node.result.similarity * 100).toFixed(1)}%)`
      );
    }
    addImmunityLine(immunityResult, "Structural features shared", featureNames(result.original_features));
    addImmunityLine(immunityResult, "Raw message shared", "No — feature labels only");
    const disclaimer = document.createElement("p");
    disclaimer.className = "disclaimer";
    disclaimer.textContent = "All nodes and signatures exist only in this local simulation; no external network or real users are involved.";
    immunityResult.append(disclaimer);
    await refreshImmunityOverview();
  } catch (error) {
    immunityResult.textContent = `Network simulation failed: ${error.message}`;
  } finally {
    button.disabled = false;
  }
});

refreshImmunityOverview();

document.querySelectorAll("[data-sample]").forEach((button) => {
  button.addEventListener("click", () => {
    immunityInput.value = samples[button.dataset.sample];
  });
});

let latestApkReport = null;
const apkInput = document.querySelector("#apk-file");
const apkProgress = document.querySelector("#apk-progress");
const apkReport = document.querySelector("#apk-report");
const apkDownload = document.querySelector("#apk-download");

async function inspectApk(file, sample = false) {
  if (!file || file.size > 50 * 1024 * 1024) {
    apkProgress.textContent = "File exceeds the 50 MiB upload limit.";
    return;
  }
  apkProgress.textContent = "Inspecting archive and Android manifest… APK execution is disabled.";
  apkReport.replaceChildren();
  try {
    const response = await fetch("/api/phone-guard/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/vnd.android.package-archive",
        "X-APK-Filename": sample ? "airus-synthetic-fixture.apk" : file.name
      },
      body: file
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Inspection failed (${response.status})`);
    latestApkReport = result;
    renderApkReport(result);
    apkProgress.textContent = result.sample_fixture
      ? "Synthetic fixture analyzed. This is intentionally fabricated and not installable."
      : "Static inspection complete. APK was not executed.";
    apkDownload.disabled = false;
  } catch (error) {
    latestApkReport = null;
    apkDownload.disabled = true;
    apkReport.textContent = `Inspection failed: ${error.message}`;
    apkProgress.textContent = "No report generated.";
  }
}

function renderApkReport(report) {
  apkReport.replaceChildren();
  apkReport.className = "apk-report";
  const heading = document.createElement("div");
  heading.className = `apk-risk ${report.risk_assessment.outcome === "HIGH RISK" ? "risk-high" : report.risk_assessment.outcome === "REVIEW REQUIRED" ? "risk-review" : "risk-low"}`;
  const riskLabel = document.createElement("strong");
  riskLabel.textContent = `${report.risk_assessment.outcome} · ${report.risk_assessment.score}/100`;
  heading.append(riskLabel);
  if (report.sample_fixture) {
    const marker = document.createElement("span");
    marker.textContent = "SYNTHETIC TEST FIXTURE · NOT INSTALLABLE";
    heading.append(marker);
  }
  apkReport.append(heading);

  const addSection = (titleText, rows) => {
    const section = document.createElement("section");
    section.className = "apk-report-section";
    const title = document.createElement("h3");
    title.textContent = titleText;
    section.append(title);
    for (const [label, value] of rows) {
      const row = document.createElement("p");
      const key = document.createElement("strong");
      key.textContent = `${label}: `;
      row.append(key, document.createTextNode(String(value ?? "Not declared")));
      section.append(row);
    }
    apkReport.append(section);
  };
  addSection("Application", [
    ["Name", report.application.application_name],
    ["Package", report.application.package_name],
    ["Version", `${report.application.version_name || "unknown"} (${report.application.version_code || "unknown"})`],
    ["SDK", `min ${report.application.min_sdk || "unknown"} · target ${report.application.target_sdk || "unknown"}`],
    ["File size", `${report.file.size_bytes.toLocaleString()} bytes`],
    ["SHA-256", report.file.sha256],
    ["Execution", report.execution]
  ]);
  addSection("Components", [
    ["Activities / services / receivers / providers", Object.entries(report.component_counts).map(([key, value]) => `${key} ${value}`).join(" · ")],
    ["Exported components", report.components.filter((component) => component.exported).map((component) => component.name).join(", ") || "None declared"]
  ]);
  addSection("Permissions", [
    ["Requested", report.permissions.join(", ") || "None"],
    ["Permission evidence", report.permission_analysis.filter((item) => item.type === "sensitive_permission").map((item) => `${item.permission}: ${item.what_it_allows} ${item.context}`).join(" | ") || "No listed sensitive permissions"]
  ]);
  addSection("Static findings", [
    ["Evidence", report.risk_assessment.findings.map((item) => `${item.type}: ${item.evidence || JSON.stringify(item.evidence ?? "")}`).join(" | ") || "No listed findings"],
    ["Known hash", report.risk_assessment.findings.find((item) => item.type === "known_hash_match")?.indicator?.classification || "No local hash match"],
    ["Embedded domains", report.embedded_domains.join(", ") || "None found"],
    ["Signing certificate", `${report.signing_certificate.status}; certificate details: ${report.signing_certificate.certificates.length}`],
    ["Recommendation", report.risk_assessment.recommendation]
  ]);
  const limitations = document.createElement("p");
  limitations.className = "disclaimer";
  limitations.textContent = report.risk_assessment.limitations.join(" ");
  apkReport.append(limitations);
}

apkInput.addEventListener("change", () => {
  const file = apkInput.files?.[0];
  if (!file) return;
  document.querySelector("#apk-file-name").textContent = `${file.name} · ${file.size.toLocaleString()} bytes`;
  inspectApk(file);
});

document.querySelector("#sample-apk").addEventListener("click", async () => {
  apkProgress.textContent = "Preparing labeled synthetic APK fixture…";
  try {
    const response = await fetch("/api/phone-guard/sample");
    if (!response.ok) throw new Error("Could not load synthetic fixture");
    const blob = await response.blob();
    const file = new File([blob], "airus-synthetic-fixture.apk", { type: "application/vnd.android.package-archive" });
    document.querySelector("#apk-file-name").textContent = `${file.name} · synthetic fixture`;
    await inspectApk(file, true);
  } catch (error) {
    apkProgress.textContent = `Sample fixture unavailable: ${error.message}`;
  }
});

apkDownload.addEventListener("click", () => {
  if (!latestApkReport) return;
  const blob = new Blob([JSON.stringify(latestApkReport, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `airus-phone-guard-${latestApkReport.file.sha256.slice(0, 12)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1_000);
});
