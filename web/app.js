/* AIRUS web client: local-first prototype with optional same-origin backend support. */
"use strict";

// Cache the public demo shell for offline use. API requests remain network-only.
if ("serviceWorker" in navigator && window.location.protocol === "https:") {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("./sw.js").catch(() => {
      // Offline caching is an enhancement; the browser demo still works without it.
    });
  });
}

const $ = (selector) => document.querySelector(selector);
const samples = {
  scam: "URGENT: Your Mobile Money account is blocked. Send your verification code immediately to restore access.",
  benign: "See you at the library after class. I'll bring the book."
};
const featureRules = [
  ["credential_request", /\b(?:pin|otp|one[- ]time password|verification code|password)\b/i, "Requests a PIN, OTP, password, or verification code."],
  ["urgent_action", /\b(?:urgent|immediately|within\s+\d+\s*(?:minutes?|hours?)|act now|account.*(?:blocked|suspended))\b/i, "Uses urgency or a threat of account restriction."],
  ["payment_action", /\b(?:send|pay|transfer|deposit|cash out|refund)\b.{0,60}\b(?:money|cash|shillings|mobile money|fee|account)\b/i, "Pressures the reader to make or redirect a payment."],
  ["impersonation_claim", /\b(?:mobile money|mtn|airtel money|bank|customer care|support team)\b/i, "Claims an association with a financial or support service."]
];
const shorteners = new Set(["bit.ly", "tinyurl.com", "t.co", "shorturl.at"]);
let latestAnalysis = null;
let latestApkReport = null;
let lastFeatures = [];
let decoyTurn = 0;

function setText(selector, value) {
  const element = $(selector);
  if (element) element.textContent = String(value);
}
function showError(container, message) {
  container.className = "result-box review";
  container.replaceChildren();
  const icon = document.createElement("span");
  icon.className = "result-icon";
  icon.textContent = "!";
  const content = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = "Could not complete the check";
  const detail = document.createElement("p");
  detail.textContent = message;
  content.append(title, detail);
  container.append(icon, content);
}
async function sha256(value) {
  const bytes = value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((part) => part.toString(16).padStart(2, "0")).join("");
}
function inspectUrls(text) {
  const matches = text.match(/https?:\/\/[^\s<>'"]+/gi) || [];
  return matches.map((raw) => {
    const candidate = raw.replace(/[.,;:!?)}\]]+$/, "");
    let host = "";
    let suspicious = true;
    try {
      const url = new URL(candidate);
      host = url.hostname.toLowerCase();
      suspicious = url.protocol !== "https:" || !host || shorteners.has(host) || url.username.length > 0 || url.password.length > 0;
    } catch (_error) {}
    return { url: candidate, host, suspicious_indicators: suspicious };
  });
}
async function analyzeMessage(message) {
  if (typeof message !== "string" || !message.trim()) throw new Error("Enter a message first.");
  if (message.length > 5000) throw new Error("Message must be 5,000 characters or fewer.");
  const findings = [];
  for (const rule of featureRules) {
    if (rule[1].test(message)) findings.push({ code: rule[0], explanation: rule[2] });
  }
  const urls = inspectUrls(message);
  if (urls.some((item) => item.suspicious_indicators)) {
    findings.push({ code: "suspicious_url", explanation: "Contains a non-HTTPS, shortened, or malformed link indicator. AIRUS did not open the link." });
  }
  const features = Array.from(new Set(findings.map((item) => item.code))).sort();
  const classification = features.length >= 2 ? "suspicious" : features.length ? "needs_review" : "no_rule_match";
  const canonical = JSON.stringify({ version: 1, features: features });
  const digest = await sha256(canonical);
  return {
    classification: classification,
    analysis_type: "deterministic_rules_in_browser",
    rule_set: "airus-browser-rules-v1",
    findings: findings,
    urls: urls,
    scam_dna: { version: 1, features: features, sha256: digest, serialized_bytes: new TextEncoder().encode(canonical).length, contains_message_content: false },
    caveat: "Heuristic demonstration only. No external AI, reputation lookup, or live threat feed is connected."
  };
}
function renderAnalysis(result) {
  const labels = {
    suspicious: ["Multiple warning signs", "Treat this message cautiously and verify through an official channel."],
    needs_review: ["A warning sign was found", "One indicator is not proof of fraud. Verify independently."],
    no_rule_match: ["No listed warning signs found", "This does not prove the message is safe."]
  };
  const pair = labels[result.classification] || labels.no_rule_match;
  const box = $("#analysis-result");
  box.className = "result-box " + (result.classification === "suspicious" ? "suspicious" : result.classification === "needs_review" ? "review" : "");
  box.replaceChildren();
  const icon = document.createElement("span");
  icon.className = "result-icon";
  icon.textContent = result.classification === "suspicious" ? "!" : result.classification === "needs_review" ? "?" : "✓";
  const content = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = pair[0];
  const summary = document.createElement("p");
  summary.textContent = pair[1];
  content.append(title, summary);
  if (result.findings.length) {
    const list = document.createElement("ul");
    list.className = "findings";
    result.findings.forEach((finding) => {
      const item = document.createElement("li");
      item.textContent = finding.explanation;
      list.append(item);
    });
    content.append(list);
  }
  const meta = document.createElement("p");
  meta.className = "result-meta";
  meta.textContent = "LOCAL RULES ONLY · NO AI INFERENCE · NO LINK OPENED";
  content.append(meta);
  box.append(icon, content);
  setText("#dna-content", result.scam_dna.features.length ? "SHA-256 · " + result.scam_dna.sha256 : "No pattern features detected.");
  $("#dna-content").className = "dna-empty";
  setText("#dna-size", result.scam_dna.serialized_bytes + " bytes");
  latestAnalysis = result;
  lastFeatures = result.scam_dna.features;
  $("#export-button").disabled = false;
  setText("#evidence-status", "Report is ready to download. It contains the original message; review it before sharing.");
}
function addLine(container, label, value) {
  const p = document.createElement("p");
  const strong = document.createElement("strong");
  strong.textContent = label + ": ";
  p.append(strong, document.createTextNode(String(value)));
  container.append(p);
}
function featureNames(features) {
  const labels = {
    credential_request: "Credential request",
    urgent_action: "Urgency / pressure",
    payment_action: "Payment pressure",
    impersonation_claim: "Financial-service impersonation",
    suspicious_url: "Suspicious URL indicator",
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
  return features.length ? features.map((item) => labels[item] || item).join(", ") : "None";
}

$("#analysis-mode").textContent = "BROWSER RULES · OFFLINE-CAPABLE";
$("#message-input").addEventListener("input", () => setText("#char-count", $("#message-input").value.length + " / 5000"));
$("#analyze-button").addEventListener("click", async () => {
  const button = $("#analyze-button");
  button.disabled = true;
  button.textContent = "Checking…";
  try {
    const result = await analyzeMessage($("#message-input").value);
    renderAnalysis(result);
  } catch (error) {
    showError($("#analysis-result"), error.message);
  } finally {
    button.disabled = false;
    button.textContent = "Analyze message →";
  }
});
document.querySelectorAll("[data-sample]").forEach((button) => {
  button.addEventListener("click", () => {
    const sample = samples[button.dataset.sample];
    $("#message-input").value = sample;
    $("#message-input").dispatchEvent(new Event("input"));
    $("#immunity-input").value = sample;
    $("#message-input").focus();
  });
});

/* TRAP is a safe, scripted decoy conversation. It never contacts anyone. */
function tacticFor(text) {
  if (/\b(pin|otp|password|verification code|code)\b/i.test(text)) return "credential_seeking";
  if (/\b(urgent|now|immediately|blocked|suspended|expire)\b/i.test(text)) return "urgency_pressure";
  if (/\b(pay|send|transfer|deposit|fee|money)\b/i.test(text)) return "payment_pressure";
  if (/\b(bank|mtn|airtel|mobile money|customer care|support)\b/i.test(text)) return "impersonation_claim";
  return "unspecified_scam_tactic";
}
function decoyReply(text) {
  const tactic = tacticFor(text);
  const replies = [
    "I will not share a PIN, password or one-time code. I will verify through the official service.",
    "Please provide the official public contact channel. I will not use a link sent in this chat.",
    "I do not make urgent payments based on messages. I will check independently first."
  ];
  return { tactic: tactic, reply: replies[decoyTurn++ % replies.length] };
}
let activeTrapSessionId = null;
$("#decoy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("#decoy-input");
  const value = input.value.trim();
  if (!value) return;
  let result = null;
  let modeLabel = "SCRIPTED BROWSER FALLBACK";
  if (activeTrapSessionId) {
    try {
      const response = await fetch("/api/decoy/reply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: activeTrapSessionId, message: value })
      });
      if (!response.ok) throw new Error("backend session unavailable");
      result = await response.json();
      modeLabel = "BACKEND DECOY · " + String(result.mode || "SCRIPTED").toUpperCase();
    } catch (_error) {
      activeTrapSessionId = null;
    }
  }
  if (!result) result = decoyReply(value);
  let followUpAnalysis = result.analysis || null;
  if (!followUpAnalysis) {
    try { followUpAnalysis = await analyzeMessage(value); } catch (_error) { followUpAnalysis = null; }
  }
  if (latestTrapReport && followUpAnalysis) {
    const followUpFeatures = followUpAnalysis.scam_dna.features || [];
    const mergedFeatures = Array.from(new Set([...(latestTrapReport.indicators || []), ...followUpFeatures])).sort();
    const mergedFindings = new Map();
    [...(latestTrapReport.findings || []), ...(followUpAnalysis.findings || [])].forEach((finding) => {
      if (finding && finding.code) mergedFindings.set(finding.code, finding);
    });
    latestTrapReport.indicators = mergedFeatures;
    latestTrapReport.findings = Array.from(mergedFindings.values());
    latestTrapReport.scam_dna_sha256 = await sha256(JSON.stringify({ version: 1, features: mergedFeatures }));
    latestTrapReport.follow_up_events = latestTrapReport.follow_up_events || [];
    latestTrapReport.follow_up_events.push({
      message_sha256: await sha256(value),
      classification: followUpAnalysis.classification,
      indicators: followUpFeatures,
      mode: modeLabel,
      original_message_stored: false
    });
    const aggregate = { scam_dna: { features: mergedFeatures } };
    const aggregateRisk = trapRiskScore(aggregate);
    latestTrapReport.risk_score = aggregateRisk.score;
    latestTrapReport.risk_level = aggregateRisk.level;
    latestTrapReport.classification = mergedFeatures.length >= 2 ? "suspicious" : mergedFeatures.length ? "needs_review" : "no_rule_match";
    setText("#trap-risk-score", aggregateRisk.score + "/100");
    setText("#trap-risk-level", aggregateRisk.level);
    setText("#trap-indicator-count", latestTrapReport.findings.length);
    setText("#trap-event-count", 5 + latestTrapReport.follow_up_events.length);
    renderTrapFindings({ findings: latestTrapReport.findings });
    appendTrapTimeline("FOLLOW-UP INDICATORS RECORDED", followUpFeatures.length ? featureNames(followUpFeatures) : "No configured warning patterns matched in this turn.");
  }
  const userBubble = document.createElement("div");
  userBubble.className = "chat-bubble simulated";
  const userLabel = document.createElement("span");
  userLabel.textContent = "SIMULATED SENDER INPUT";
  userBubble.append(userLabel, document.createTextNode(value));
  const replyBubble = document.createElement("div");
  replyBubble.className = "chat-bubble airus";
  const replyLabel = document.createElement("span");
  replyLabel.textContent = "AIRUS DECOY · " + modeLabel;
  replyBubble.append(replyLabel, document.createTextNode(result.reply));
  $("#conversation").append(userBubble, replyBubble);
  $("#conversation").scrollTop = $("#conversation").scrollHeight;
  setText("#decoy-tactic", "Recognized tactic: " + String(result.tactic || "unclassified").replaceAll("_", " ") + " · " + modeLabel.toLowerCase());
  input.value = "";
});


/* TRAP HUNTER: local-only triage plus a scripted decoy engagement simulation. */
let latestTrapReport = null;
async function endTrapSession() {
  const sessionId = activeTrapSessionId;
  activeTrapSessionId = null;
  $("#trap-end-button").disabled = true;
  if (sessionId) {
    try {
      await fetch("/api/decoy/end", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ session_id: sessionId })
      });
    } catch (_error) {}
  }
  setText("#trap-hunt-status", "SESSION ENDED · No external contact was made.");
  if (latestTrapReport) {
    latestTrapReport.session_ended_by_user = true;
    appendTrapTimeline("SESSION ENDED", "The contained decoy session was closed by the user.");
    setText("#trap-event-count", 5 + (latestTrapReport.follow_up_events || []).length + 1);
  }
}
$("#trap-end-button").addEventListener("click", endTrapSession);
function trapRiskScore(analysis) {
  const weights = { credential_request: 30, urgent_action: 18, payment_action: 24, impersonation_claim: 14, suspicious_url: 18 };
  const score = Math.min(100, analysis.scam_dna.features.reduce((sum, feature) => sum + (weights[feature] || 8), 0));
  return { score: score, level: score >= 65 ? "HIGH" : score >= 30 ? "REVIEW" : "LOW" };
}
function appendTrapTimeline(title, detail) {
  const item = document.createElement("li");
  const strong = document.createElement("strong");
  strong.textContent = title;
  const span = document.createElement("span");
  span.textContent = detail;
  item.append(strong, span);
  $("#trap-timeline").append(item);
}
function renderTrapFindings(analysis) {
  const container = $("#trap-findings");
  container.replaceChildren();
  if (!analysis.findings.length) {
    container.textContent = "No configured warning patterns matched. This is not proof that the message is safe.";
    return;
  }
  const list = document.createElement("ul");
  analysis.findings.forEach((finding) => {
    const item = document.createElement("li");
    item.textContent = finding.explanation;
    list.append(item);
  });
  container.append(list);
}
function createTrapSequence(features) {
  return [
    ["DECOY ACTIVATED", "A synthetic phone profile is loaded. No real contacts, files, accounts or payments are exposed."],
    ["ENGAGEMENT STEP 1", "Decoy reply: “I want to verify this properly. Which official service should I check?”"],
    ["ENGAGEMENT STEP 2", "Decoy reply: “I cannot share private codes or make a rushed payment. Can you explain the request?”"],
    ["INDICATORS RECORDED", "Detected pattern labels: " + (features.length ? featureNames(features) : "no configured indicators")],
    ["SESSION CONTAINED", "Simulation ended locally. No message was sent and no external device was accessed."]
  ];
}
$("#trap-scan-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#trap-scan-button");
  const message = $("#trap-message").value.trim();
  if (!message) return;
  button.disabled = true;
  button.textContent = "Scanning locally…";
  if (activeTrapSessionId) await endTrapSession();
  $("#trap-hunt-status").textContent = "Checking message patterns and preparing an isolated decoy simulation…";
  $("#trap-timeline").replaceChildren();
  try {
    let backend = null;
    try {
      const response = await fetch("/api/trap/engage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message })
      });
      if (response.ok) backend = await response.json();
    } catch (_error) {
      backend = null;
    }
    const analysis = backend ? {
      classification: backend.classification,
      findings: backend.findings,
      urls: backend.urls,
      scam_dna: backend.scam_dna
    } : await analyzeMessage(message);
    activeTrapSessionId = backend ? backend.session_id : null;
    const risk = trapRiskScore(analysis);
    const features = analysis.scam_dna.features;
    const sequence = backend ? [
      ["BACKEND DECOY SESSION OPENED", "A controlled session is active. No real phone, account or contact is accessed."],
      ["FIRST DECOY RESPONSE", backend.decoy.reply],
      ["SCAM INDICATORS", features.length ? featureNames(features) : "No configured indicators matched."],
      ["LOCAL INTELLIGENCE MATCH", backend.threat_intelligence.comparison.result + " · " + Math.round((backend.threat_intelligence.comparison.similarity || 0) * 100) + "% similarity"],
      ["SESSION READY", "Enter the next simulated sender message in the conversation above to continue the decoy session."]
    ] : createTrapSequence(features);
    setText("#trap-risk-score", risk.score + "/100");
    setText("#trap-risk-level", risk.level);
    setText("#trap-indicator-count", analysis.findings.length);
    setText("#trap-event-count", sequence.length);
    renderTrapFindings(analysis);
    sequence.forEach((step) => appendTrapTimeline(step[0], step[1]));
    $("#trap-hunt-status").textContent = backend
      ? "BACKEND ENGAGEMENT ACTIVE · NO OUTBOUND CONTACT"
      : "BROWSER-ONLY FALLBACK · NO BACKEND SESSION";
    latestTrapReport = {
      report_version: 1,
      created_at: new Date().toISOString(),
      mode: backend ? "backend_decoy_session" : "local_rules_and_scripted_simulation",
      session_id: backend ? backend.session_id : null,
      message_sha256: await sha256(message),
      original_message_stored: false,
      risk_score: risk.score,
      risk_level: risk.level,
      classification: analysis.classification,
      indicators: features,
      findings: analysis.findings,
      scam_dna_sha256: analysis.scam_dna.sha256,
      threat_intelligence: backend ? backend.threat_intelligence : "browser_fallback_no_backend",
      simulated_events: sequence,
      follow_up_events: [],
      limitations: [
        "The risk score is an unvalidated heuristic, not a probability of fraud.",
        "No sender identity, location, account ownership or guilt is established.",
        "No message is sent to a third party and no external device or account is accessed.",
        backend ? "Backend session content is held in server memory until ended or expired." : "This run used the browser-only fallback, not the backend."
      ]
    };
    $("#trap-export-button").disabled = false;
    $("#trap-end-button").disabled = false;
  } catch (error) {
    $("#trap-hunt-status").textContent = "Scan failed: " + error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Scan & run decoy simulation →";
  }
});
$("#trap-export-button").addEventListener("click", async () => {
  if (!latestTrapReport) return;
  const button = $("#trap-export-button");
  button.disabled = true;
  try {
    const report = { ...latestTrapReport };
    report.report_sha256 = await sha256(JSON.stringify(report));
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "airus-trap-report-" + Date.now() + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    $("#trap-hunt-status").textContent = "Privacy-minimized report downloaded. Original message text was not included.";
  } catch (error) {
    $("#trap-hunt-status").textContent = "Report export failed: " + error.message;
  } finally {
    button.disabled = false;
  }
});

/* PROSECUTE: create an evidence file locally; nothing is uploaded. */
$("#export-button").addEventListener("click", async () => {
  if (!latestAnalysis) return;
  const button = $("#export-button");
  button.disabled = true;
  try {
    const message = $("#message-input").value;
    const report = {
      report_version: 1,
      created_at: new Date().toISOString(),
      source: "AIRUS_GitHub_Pages_browser_demo",
      original_message: message,
      original_message_sha256: await sha256(message),
      analysis: latestAnalysis,
      retention: "created_in_browser_downloaded_by_user_not_uploaded",
      limitations: ["Rule-based prototype only", "No AI provider or live threat-intelligence feed", "This report is not an official police report"]
    };
    report.report_sha256 = await sha256(JSON.stringify(report));
    report.integrity_note = "SHA-256 covers the report fields before report_sha256 and integrity_note were added. This helps detect later changes; it does not prove who created the report.";
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "airus-incident-" + Date.now() + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setText("#evidence-status", "Evidence JSON downloaded. It includes the original message; review it before sharing.");
  } catch (error) {
    setText("#evidence-status", "Report could not be generated: " + error.message);
  } finally {
    button.disabled = false;
  }
});

/* IMMUNITY: local browser-only signatures. The message itself is never stored. */
const STORAGE_KEY = "airus-pages-patterns-v1";
const seedPatterns = [
  ["credential_request", "urgent_action", "impersonation_claim"],
  ["payment_action", "impersonation_claim"],
  ["suspicious_url", "urgent_action"]
];
function readPatterns() {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    return Array.isArray(value) ? value.filter((entry) => entry && Array.isArray(entry.features)) : [];
  } catch (_error) { return []; }
}
function writePatterns(entries) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(-40))); } catch (_error) {}
}
function jaccard(a, b) {
  const left = new Set(a), right = new Set(b);
  if (!left.size && !right.size) return 1;
  if (!left.size || !right.size) return 0;
  let intersection = 0;
  left.forEach((item) => { if (right.has(item)) intersection += 1; });
  return intersection / new Set([...left, ...right]).size;
}
function updateImmunityStats() {
  const entries = readPatterns();
  setText("#stat-signatures", entries.length + seedPatterns.length);
  setText("#stat-verified", seedPatterns.length + " fixtures");
  setText("#stat-reports", entries.length);
  setText("#stat-revoked", "0");
  setText("#stat-new", entries.length);
  setText("#stat-related", entries.filter((entry) => entry.related).length);
  setText("#stat-sync", "BROWSER ONLY");
}
$("#immunity-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#immunity-analyze");
  button.disabled = true;
  const container = $("#immunity-result");
  container.textContent = "Comparing pattern labels locally…";
  try {
    const analysis = await analyzeMessage($("#immunity-input").value);
    const features = analysis.scam_dna.features;
    const known = seedPatterns.concat(readPatterns().map((entry) => entry.features));
    const matches = known.map((pattern) => ({ features: pattern, similarity: jaccard(features, pattern) })).sort((a, b) => b.similarity - a.similarity);
    const best = matches[0] || { features: [], similarity: 0 };
    const entries = readPatterns();
    let related = best.similarity >= 0.5;
    if (features.length) entries.push({ features: features, fingerprint: analysis.scam_dna.sha256, created_at: new Date().toISOString(), related: related });
    writePatterns(entries);
    container.replaceChildren();
    const title = document.createElement("strong");
    title.textContent = "Result · " + (related ? "related pattern found" : "new or unknown pattern");
    container.append(title);
    addLine(container, "Rule assessment", analysis.classification);
    addLine(container, "Pattern signature", analysis.scam_dna.sha256);
    addLine(container, "Similarity to closest fixture", (best.similarity * 100).toFixed(1) + "%");
    addLine(container, "Incoming indicators", featureNames(features));
    addLine(container, "Shared indicators", featureNames(features.filter((item) => best.features.includes(item))));
    addLine(container, "Message content stored", "No — feature labels and digest only");
    const note = document.createElement("p");
    note.className = "disclaimer";
    note.textContent = "This is a local browser comparison against three synthetic fixtures and this browser's saved patterns. Similarity does not prove common authorship or real-world threat intelligence.";
    container.append(note);
    updateImmunityStats();
  } catch (error) { container.textContent = "Comparison failed: " + error.message; }
  finally { button.disabled = false; }
});
$("#network-simulate").addEventListener("click", async () => {
  const button = $("#network-simulate");
  button.disabled = true;
  const container = $("#immunity-result");
  try {
    const analysis = await analyzeMessage($("#immunity-input").value);
    if (!analysis.scam_dna.features.length) throw new Error("Enter a sample with at least one warning sign first.");
    const signature = analysis.scam_dna.sha256;
    container.replaceChildren();
    const title = document.createElement("strong");
    title.textContent = "SIMULATED NETWORK · 3 / 3 NODES RECEIVED SIGNATURE";
    container.append(title);
    ["KAMULI-EDGE", "BUSOGA-RELAY", "UG-RESEARCH-NODE"].forEach((node, index) => {
      addLine(container, node, (index === 0 ? "origin" : "simulated peer") + " · signature " + signature.slice(0, 16) + " · received");
    });
    addLine(container, "Shared structural indicators", featureNames(analysis.scam_dna.features));
    addLine(container, "Raw message shared", "No");
    const note = document.createElement("p");
    note.className = "disclaimer";
    note.textContent = "Illustrative simulation only. These are not real servers, devices, districts, or a live network.";
    container.append(note);
  } catch (error) { container.textContent = "Simulation could not run: " + error.message; }
  finally { button.disabled = false; }
});
updateImmunityStats();

/* PHONE GUARD: local hash + printable-string triage. Not a full manifest parser. */
function printableStrings(bytes) {
  const results = [];
  let current = "";
  for (const byte of bytes) {
    if (byte >= 32 && byte <= 126) current += String.fromCharCode(byte);
    else {
      if (current.length >= 5) results.push(current);
      current = "";
    }
  }
  if (current.length >= 5) results.push(current);
  return results.join("\n");
}
async function inspectApk(file, synthetic) {
  if (!file || file.size > 50 * 1024 * 1024) throw new Error("APK must be smaller than 50 MiB.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!synthetic && !(bytes[0] === 0x50 && bytes[1] === 0x4b)) throw new Error("This file does not look like a ZIP-based APK.");
  const digest = await sha256(bytes);
  const strings = printableStrings(bytes);
  const permissionNames = [
    "READ_SMS","RECEIVE_SMS","SEND_SMS","READ_CONTACTS","RECORD_AUDIO","CAMERA","ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION","READ_PHONE_STATE","CALL_PHONE","READ_CALL_LOG","WRITE_CALL_LOG",
    "REQUEST_INSTALL_PACKAGES","SYSTEM_ALERT_WINDOW","RECEIVE_BOOT_COMPLETED","POST_NOTIFICATIONS"
  ];
  const permissions = permissionNames.filter((name) => strings.includes("android.permission." + name)).map((name) => "android.permission." + name);
  const urls = (strings.match(/https?:\/\/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}/gi) || []).slice(0, 30);
  const findings = [];
  if (permissions.some((name) => /READ_SMS|RECEIVE_SMS|SEND_SMS|READ_CONTACTS|RECORD_AUDIO|ACCESS_FINE_LOCATION|READ_CALL_LOG|SYSTEM_ALERT_WINDOW/.test(name))) findings.push("Sensitive permission strings found in readable file data.");
  if (strings.includes("android.permission.REQUEST_INSTALL_PACKAGES")) findings.push("Package-install request permission string found.");
  if (!permissions.length) findings.push("No listed permission strings were visible in the scanned printable data. Binary/compressed manifest content may be missed.");
  return {
    file: { name: file.name, size_bytes: file.size, sha256: digest },
    execution: "not_executed",
    sample_fixture: Boolean(synthetic),
    inspection_type: "browser_printable_string_triage",
    permissions_visible_in_strings: permissions,
    urls_visible_in_strings: urls,
    findings: findings,
    limitations: [
      "This GitHub Pages build does not run the Python APK parser.",
      "This is limited printable-string triage, not full AndroidManifest.xml decoding.",
      "Compressed or binary manifest data may not be detected.",
      "Permission presence is context, not proof of malware.",
      "The APK was not installed or executed."
    ]
  };
}
function renderApkReport(report) {
  const box = $("#apk-report");
  box.replaceChildren();
  box.className = "apk-report";
  const heading = document.createElement("div");
  heading.className = "apk-risk risk-review";
  const strong = document.createElement("strong");
  strong.textContent = "LIMITED STATIC TRIAGE · REVIEW REQUIRED";
  heading.append(strong);
  if (report.sample_fixture) {
    const marker = document.createElement("span");
    marker.textContent = "SYNTHETIC SAMPLE · NOT AN INSTALLABLE APK";
    heading.append(marker);
  }
  box.append(heading);
  const section = document.createElement("section");
  section.className = "apk-report-section";
  const title = document.createElement("h3");
  title.textContent = "File identity";
  section.append(title);
  addLine(section, "Name", report.file.name);
  addLine(section, "Size", report.file.size_bytes + " bytes");
  addLine(section, "SHA-256", report.file.sha256);
  addLine(section, "Execution", report.execution);
  addLine(section, "Visible permission strings", featureNames(report.permissions_visible_in_strings));
  addLine(section, "Visible URLs", report.urls_visible_in_strings.join(", ") || "None found");
  addLine(section, "Findings", report.findings.join(" "));
  box.append(section);
  const note = document.createElement("p");
  note.className = "disclaimer";
  note.textContent = report.limitations.join(" ");
  box.append(note);
}
async function processApk(file, synthetic) {
  setText("#apk-progress", "Inspecting file locally. APK execution is disabled.");
  $("#apk-report").textContent = "";
  try {
    latestApkReport = await inspectApk(file, synthetic);
    renderApkReport(latestApkReport);
    $("#apk-download").disabled = false;
    setText("#apk-progress", "Local triage complete. This is not a full manifest inspection.");
  } catch (error) {
    latestApkReport = null;
    $("#apk-download").disabled = true;
    setText("#apk-progress", "Inspection failed: " + error.message);
  }
}
$("#apk-file").addEventListener("change", () => {
  const file = $("#apk-file").files && $("#apk-file").files[0];
  if (!file) return;
  setText("#apk-file-name", file.name + " · " + file.size.toLocaleString() + " bytes");
  processApk(file, false);
});
$("#sample-apk").addEventListener("click", () => {
  const content = "AIRUS SYNTHETIC APK FIXTURE\nandroid.permission.READ_SMS\nandroid.permission.RECEIVE_SMS\nhttps://example.invalid/demo";
  const file = new File([content], "airus-synthetic-fixture.apk", { type: "application/octet-stream" });
  setText("#apk-file-name", file.name + " · synthetic fixture");
  processApk(file, true);
});
$("#apk-download").addEventListener("click", () => {
  if (!latestApkReport) return;
  const blob = new Blob([JSON.stringify(latestApkReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "airus-phone-guard-" + latestApkReport.file.sha256.slice(0, 12) + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$("#theme-toggle").addEventListener("click", () => document.body.classList.toggle("light"));
document.querySelectorAll(".pillar").forEach((pillar) => {
  pillar.addEventListener("click", () => {
    document.querySelectorAll(".pillar").forEach((item) => item.classList.remove("active"));
    pillar.classList.add("active");
  });
});


/* LINK GUARD: deterministic URL-structure inspection. Never fetches or opens a URL. */
const knownShorteners = new Set(["bit.ly","tinyurl.com","t.co","is.gd","ow.ly","cutt.ly","rb.gy","tiny.cc"]);
const brandDomains = {
  "mtn": ["mtn.co.ug"],
  "airtel": ["airtel.co.ug"],
  "stanbic": ["stanbicbank.co.ug"],
  "dfcu": ["dfcugroup.com"],
  "centenary": ["centenarybank.co.ug"],
  "ura": ["ura.go.ug"],
  "umeme": ["umeme.co.ug"],
  "postbank": ["postbank.co.ug"]
};
const riskyTlds = new Set(["zip","mov","top","click","work","support","live","rest"]);
function isIpHost(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || /^\[[0-9a-f:]+\]$/i.test(host);
}
function inspectLink(raw) {
  const input = raw.trim();
  if (!input || input.length > 2048) throw new Error("Enter a URL under 2,048 characters.");
  let parsed;
  try { parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : "https://" + input); }
  catch (_error) { throw new Error("That does not look like a valid web address."); }
  if (!["http:","https:"].includes(parsed.protocol)) throw new Error("Only HTTP and HTTPS addresses can be inspected.");
  if (!parsed.hostname || !parsed.hostname.includes(".")) throw new Error("Enter a complete domain name.");
  const host = parsed.hostname.toLowerCase();
  const labels = host.split(".");
  const findings = [];
  let score = 0;
  const addFinding = (points, label, detail) => { score += points; findings.push({ points, label, detail }); };
  if (parsed.protocol === "http:") addFinding(25, "Unencrypted HTTP", "The address does not use HTTPS. This does not alone prove fraud.");
  if (knownShorteners.has(host)) addFinding(25, "Link shortener", "The final destination is hidden behind a shortening service.");
  if (parsed.username || parsed.password || input.includes("@")) addFinding(25, "Embedded user information", "The URL contains an @ sign or user information that can disguise the destination.");
  if (isIpHost(host)) addFinding(20, "IP-address destination", "The link points directly to an IP address rather than a conventional domain.");
  if (host.split(".").some((part) => part.startsWith("xn--"))) addFinding(20, "Internationalized domain label", "A punycode label may conceal look-alike characters. Inspect the domain carefully.");
  if (labels.length >= 5) addFinding(10, "Many subdomains", "The address has several subdomain levels; check the actual registered domain.");
  if (parsed.port && !["80","443"].includes(parsed.port)) addFinding(10, "Unusual port", "The address uses a non-standard web port.");
  const pathQuery = (parsed.pathname + " " + parsed.search).toLowerCase();
  if (/(login|verify|verification|secure|wallet|claim|reward|refund|account|password|otp|update)/i.test(pathQuery)) {
    addFinding(10, "Sensitive-action wording", "The path or query mentions login, verification, rewards, or account actions.");
  }
  const tld = labels[labels.length - 1];
  if (riskyTlds.has(tld)) addFinding(10, "Less common top-level domain", "This top-level domain is sometimes abused, but legitimate sites may also use it.");
  for (const [brand, officialDomains] of Object.entries(brandDomains)) {
    if (host.includes(brand) && !officialDomains.some((domain) => host === domain || host.endsWith("." + domain))) {
      addFinding(25, "Possible brand impersonation", "The hostname contains '" + brand + "' but does not match the limited AIRUS reference-domain list. The list may be incomplete.");
      break;
    }
  }
  score = Math.min(100, score);
  const level = score >= 50 ? "high" : score >= 25 ? "review" : "low";
  return {
    input: input,
    normalized_url: parsed.href,
    hostname: host,
    protocol: parsed.protocol,
    score: score,
    level: level,
    findings: findings,
    checked_at: new Date().toISOString(),
    method: "local_url_structure_rules",
    caveat: "This is not a probability of fraud. AIRUS did not visit the URL, resolve DNS, inspect redirects, check certificates, or query a reputation service."
  };
}
function renderLinkResult(result) {
  const box = $("#link-result");
  box.replaceChildren();
  box.className = "link-result " + (result.level === "high" ? "risk-high" : result.level === "review" ? "risk-review" : "risk-low");
  const head = document.createElement("div");
  head.className = "link-risk-head";
  const label = document.createElement("strong");
  label.textContent = result.level === "high" ? "Multiple structural warning signs" : result.level === "review" ? "Review this address carefully" : "Few structural warning signs detected";
  const score = document.createElement("span");
  score.className = "link-score";
  score.textContent = result.score + " / 100";
  head.append(label, score);
  box.append(head);
  const host = document.createElement("div");
  host.className = "link-host";
  host.textContent = result.normalized_url;
  box.append(host);
  const list = document.createElement("ul");
  list.className = "link-findings";
  if (result.findings.length) {
    result.findings.forEach((finding) => {
      const item = document.createElement("li");
      item.textContent = finding.label + " (+" + finding.points + "): " + finding.detail;
      list.append(item);
    });
  } else {
    const item = document.createElement("li");
    item.textContent = "No configured structural warning rule matched. This does not establish that the site is trustworthy.";
    list.append(item);
  }
  box.append(list);
  const note = document.createElement("p");
  note.className = "disclaimer";
  note.textContent = result.caveat;
  box.append(note);
}
$("#link-form").addEventListener("submit", (event) => {
  event.preventDefault();
  try { renderLinkResult(inspectLink($("#link-input").value)); }
  catch (error) {
    const box = $("#link-result");
    box.className = "link-result risk-review";
    box.textContent = "Could not inspect URL: " + error.message;
  }
});

/* PREDICT: synthetic district dataset used to demonstrate aggregation only. */
const syntheticDistrictSignals = {
  Kamuli: { total: 38, change: "+8% sample variation", categories: [["Mobile-money impersonation",14],["Credential requests",10],["Fake jobs / rewards",8],["Suspicious links",6]] },
  Jinja: { total: 52, change: "+4% sample variation", categories: [["Mobile-money impersonation",18],["Credential requests",12],["Fake jobs / rewards",9],["Suspicious links",13]] },
  Mbale: { total: 31, change: "−3% sample variation", categories: [["Mobile-money impersonation",9],["Credential requests",8],["Fake jobs / rewards",7],["Suspicious links",7]] },
  Kampala: { total: 76, change: "+11% sample variation", categories: [["Mobile-money impersonation",24],["Credential requests",19],["Fake jobs / rewards",14],["Suspicious links",19]] }
};
function renderThreatRadar(district) {
  const data = syntheticDistrictSignals[district] || syntheticDistrictSignals.Kamuli;
  const summary = $("#radar-summary");
  summary.replaceChildren();
  [
    ["SAMPLE SIGNALS", data.total],
    ["SAMPLE VARIATION", data.change],
    ["DATA STATUS", "SYNTHETIC"]
  ].forEach(([label,value]) => {
    const metric = document.createElement("div");
    metric.className = "radar-metric";
    const strong = document.createElement("strong");
    strong.textContent = String(value);
    const span = document.createElement("span");
    span.textContent = label;
    metric.append(strong,span);
    summary.append(metric);
  });
  const bars = $("#radar-bars");
  bars.replaceChildren();
  const maximum = Math.max(...data.categories.map((item) => item[1]), 1);
  data.categories.forEach(([label,value]) => {
    const row = document.createElement("div");
    row.className = "radar-row";
    const name = document.createElement("span");
    name.textContent = label;
    const track = document.createElement("div");
    track.className = "radar-track";
    const fill = document.createElement("div");
    fill.className = "radar-fill";
    fill.style.width = Math.round(value / maximum * 100) + "%";
    track.append(fill);
    const count = document.createElement("strong");
    count.textContent = String(value);
    row.append(name,track,count);
    bars.append(row);
  });
}
$("#district-select").addEventListener("change", (event) => renderThreatRadar(event.target.value));
renderThreatRadar($("#district-select").value);
