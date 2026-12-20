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
  const labels = {
    suspicious: ["Multiple warning signs", "Treat this message cautiously and verify through an official channel."],
    needs_review: ["One warning sign found", "A single indicator is not proof. Verify the request independently."],
    no_rule_match: ["No rule match", "This prototype found no listed warning signs. That does not prove the message is safe."]
  };
  const [titleText, summaryText] = labels[result.classification] || labels.no_rule_match;
  resultBox.className = `result-box ${result.classification === "suspicious" ? "suspicious" : result.classification === "needs_review" ? "review" : ""}`;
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

  if (result.findings.length) {
    const list = document.createElement("ul");
    list.className = "findings";
    for (const finding of result.findings) {
      const item = document.createElement("li");
      item.textContent = finding.explanation;
      list.append(item);
    }
    content.append(list);
  }
  const meta = document.createElement("p");
  meta.className = "result-meta";
  meta.textContent = "DETERMINISTIC RULES · NOT AI · NOT VERIFIED INTELLIGENCE";
  content.append(meta);
  resultBox.append(icon, content);

  const dna = result.scam_dna;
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
    const result = await postJson("/api/decoy/reply", { message: input.value });
    const userBubble = document.createElement("div");
    userBubble.className = "chat-bubble simulated";
    const userLabel = document.createElement("span");
    userLabel.textContent = "YOUR TEST MESSAGE";
    userBubble.append(userLabel, document.createTextNode(input.value));
    const replyBubble = document.createElement("div");
    replyBubble.className = "chat-bubble airus";
    const replyLabel = document.createElement("span");
    replyLabel.textContent = "AIRUS DECOY · SCRIPTED";
    replyBubble.append(replyLabel, document.createTextNode(result.reply));
    document.querySelector("#conversation").append(userBubble, replyBubble);
    document.querySelector("#conversation").scrollTop = document.querySelector("#conversation").scrollHeight;
    document.querySelector("#decoy-tactic").textContent = `Recognized tactic: ${result.tactic.replaceAll("_", " ")} · local script`;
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
