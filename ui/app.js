const form = document.querySelector("#run-form");
const repoUrlInput = document.querySelector("#repo-url");
const branchInput = document.querySelector("#branch-name");
const generateButton = document.querySelector("#generate-button");
const emptyState = document.querySelector("#empty-state");
const loadingState = document.querySelector("#loading-state");
const resultContent = document.querySelector("#result-content");
const statusBadge = document.querySelector("#status-badge");
const metaChip = document.querySelector("#meta-chip");
const reviewBox = document.querySelector("#review-box");
const extraFlags = document.querySelector("#extra-flags");
const explanationsPanel = document.querySelector("#explanations-panel");
const explanationsList = document.querySelector("#explanations-list");
const copyButton = document.querySelector("#copy-button");
const downloadButton = document.querySelector("#download-button");
const revertButton = document.querySelector("#revert-button");
const toast = document.querySelector("#toast");

const useLlmInput = document.querySelector("#use-llm");
const includeLintInput = document.querySelector("#include-lint");
const includeSecurityInput = document.querySelector("#include-security");
const includeDeployInput = document.querySelector("#include-deploy");
const environmentGroup = document.querySelector("#environment-group");
const environmentInput = document.querySelector("#environment-name");

const yamlEditor = document.querySelector("#yaml-editor");
const yamlOriginalView = document.querySelector("#yaml-original-view");
const yamlOriginalCode = document.querySelector("#yaml-original-code");
const yamlDiffView = document.querySelector("#yaml-diff-view");
const branchBadge = document.querySelector("#branch-badge");
const branchDot = document.querySelector("#branch-dot");
const validationBar = document.querySelector("#validation-bar");
const validationStatus = document.querySelector("#validation-status");
const validationDetail = document.querySelector("#validation-detail");
const viewTabs = document.querySelectorAll(".view-tab");
const progressSteps = document.querySelectorAll(".progress-step");

// Protected baseline snapshot + live editable draft copy.
const state = {
  originalYaml: "",
  draftYaml: "",
  target: "github_actions",
  activeView: "edit",
  hasResult: false,
  validateTimer: null,
  validateRequestId: 0,
  progressTimer: null,
};

function isDirty() {
  return state.hasResult && state.draftYaml !== state.originalYaml;
}

function startProgressSteps() {
  let idx = 0;
  progressSteps.forEach((step, i) => {
    step.classList.toggle("active", i === 0);
    step.classList.remove("done");
  });
  window.clearInterval(state.progressTimer);
  state.progressTimer = window.setInterval(() => {
    if (idx < progressSteps.length - 1) {
      progressSteps[idx].classList.remove("active");
      progressSteps[idx].classList.add("done");
      idx += 1;
      progressSteps[idx].classList.add("active");
    }
  }, 650);
}

function stopProgressSteps() {
  window.clearInterval(state.progressTimer);
  progressSteps.forEach((step) => {
    step.classList.remove("active");
    step.classList.add("done");
  });
}

document.querySelectorAll(".target-card").forEach((card) => {
  card.addEventListener("click", () => {
    document.querySelectorAll(".target-card").forEach((item) => item.classList.remove("selected"));
    card.classList.add("selected");
  });
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    repoUrlInput.value = chip.dataset.repo;
    branchInput.value = "";
    form.requestSubmit();
  });
});

includeDeployInput.addEventListener("change", () => {
  environmentGroup.hidden = !includeDeployInput.checked;
});

window.addEventListener("beforeunload", (event) => {
  if (isDirty()) {
    event.preventDefault();
    event.returnValue = "";
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  if (isDirty()) {
    const proceed = window.confirm(
      "You have unsaved edits in your pipeline draft. Generating a new pipeline will replace both your draft and saved original snapshot. Continue?"
    );
    if (!proceed) return;
  }

  const repoUrl = repoUrlInput.value.trim();
  const branch = branchInput.value.trim() || null;
  const target = document.querySelector('input[name="target"]:checked').value;
  const useLlm = useLlmInput ? useLlmInput.checked : true;
  const includeLint = includeLintInput.checked;
  const includeSecurity = includeSecurityInput.checked;
  const includeDeploy = includeDeployInput.checked;
  const environment = includeDeploy ? environmentInput.value.trim() || null : null;

  if (!repoUrl) {
    showToast("Enter a repository URL");
    return;
  }

  generateButton.disabled = true;
  generateButton.querySelector("span").textContent = "Analyzing repository...";
  statusBadge.className = "status-badge idle";
  statusBadge.textContent = "Running";
  metaChip.hidden = true;
  emptyState.hidden = true;
  resultContent.hidden = true;
  loadingState.hidden = false;
  startProgressSteps();

  try {
    const response = await fetch("/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        input: {
          repo_url: repoUrl,
          target,
          options: {
            use_llm: useLlm,
            include_lint: includeLint,
            include_security: includeSecurity,
            include_deploy: includeDeploy,
            environment,
            branch,
          },
        },
      }),
    });

    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Unable to generate the pipeline");
    }

    stopProgressSteps();
    renderResult(body, target);
  } catch (error) {
    stopProgressSteps();
    const msg = error && error.message ? error.message : "Unable to generate the pipeline";
    const friendly =
      msg === "Load failed" || msg === "Failed to fetch"
        ? "Request timed out or the connection dropped (common on very large repos on serverless). Try disabling Groq AI or using a smaller repository."
        : msg;
    renderError(friendly);
  } finally {
    loadingState.hidden = true;
    generateButton.disabled = false;
    generateButton.querySelector("span").textContent = "Generate pipeline";
  }
});

function formatEngineLabel(engine) {
  if (engine === "actionlint") return "actionlint";
  if (engine === "harness-schema") return "Harness schema";
  return "Semantic+schema";
}

function renderResult(body, target) {
  const detected = body.artifacts.detected;
  const report = body.report;
  const ev = detected.evidence || {};
  const versions = detected.versions || {};

  emptyState.hidden = true;
  resultContent.hidden = false;

  document.querySelector("#confidence").textContent = `${Math.round(body.confidence * 100)}%`;
  document.querySelector("#stage-count").textContent = report.stages.length;
  document.querySelector("#validator-engine").textContent = formatEngineLabel(report.validator_engine);

  const parts = [];
  if (report.generation_mode === "groq") {
    parts.push(`groq${report.repairs_needed ? ` · ${report.repairs_needed}r` : ""}`);
  } else if (report.generation_mode === "deterministic_fallback") {
    parts.push("fallback");
  }
  if (report.branch) parts.push(report.branch);
  if (report.commit_sha) parts.push(report.commit_sha.slice(0, 7));
  if (report.cached) parts.push("cached");
  if (parts.length > 0) {
    metaChip.textContent = parts.join(" · ");
    metaChip.hidden = false;
  } else {
    metaChip.hidden = true;
  }

  const langLabel = detected.language
    ? `${detected.language}${versions.python ? ` ${versions.python}` : versions.node ? ` (Node ${versions.node})` : versions.java ? ` ${versions.java}` : ""}`
    : "Unknown";
  document.querySelector("#detected-language").textContent = langLabel;
  document.querySelector("#evidence-language").textContent = ev.version || ev.language || "not detected";

  document.querySelector("#detected-build").textContent = detected.build_tool || "Unknown";
  document.querySelector("#evidence-build").textContent = detected.lockfile
    ? `lockfile: ${detected.lockfile}`
    : ev.build_tool || "no manifest";

  document.querySelector("#detected-tests").textContent = detected.test_framework || "None";
  document.querySelector("#evidence-tests").textContent = ev.test_framework || "not detected";

  document.querySelector("#detected-docker").textContent = detected.dockerfile ? "Yes" : "No";
  document.querySelector("#evidence-docker").textContent = ev.dockerfile || "no root Dockerfile";

  // Extra architectural flags (monorepo, multi-language, missing lockfile)
  const flags = [];
  if (detected.monorepo) flags.push(`MONOREPO (${(detected.services || []).length} services)`);
  if ((detected.languages || []).length > 1) flags.push(`MULTI-LANG: ${detected.languages.join(", ")}`);
  if (detected.language === "javascript" && !detected.lockfile) flags.push("NO LOCKFILE");
  if (detected.linter) flags.push(`LINTER: ${detected.linter}`);
  extraFlags.replaceChildren();
  flags.forEach((text) => {
    const chip = document.createElement("span");
    chip.className = "flag-chip";
    chip.textContent = text;
    extraFlags.appendChild(chip);
  });
  extraFlags.hidden = flags.length === 0;

  // Lock immutable original snapshot and initialize live draft copy from it.
  const yamlText = body.artifacts.pipeline_yaml || "";
  state.originalYaml = yamlText;
  state.draftYaml = yamlText;
  state.target = target;
  state.hasResult = true;

  yamlEditor.value = state.draftYaml;
  yamlOriginalCode.textContent = state.originalYaml || "# No pipeline was generated";

  setActiveView("edit");
  syncBranchState();

  if (report.schema_valid) {
    const engineLabel =
      report.validator_engine === "actionlint"
        ? "actionlint passed"
        : report.validator_engine === "harness-schema"
          ? "Harness schema valid (experimental)"
          : "Semantic + schema valid (actionlint not installed)";
    setValidationBar("valid", engineLabel, "Original snapshot saved. Edit freely.");
  } else {
    setValidationBar("invalid", "Validation issues", "Review the warnings above or edit the YAML below.");
  }

  if (body.needs_human_review) {
    statusBadge.className = "status-badge warning";
    statusBadge.textContent = "Review";
  } else {
    statusBadge.className = "status-badge success";
    statusBadge.textContent = "Generated";
  }

  const reasons = body.review_reasons || report.assumptions || [];
  const reasonList = document.querySelector("#review-reasons");
  reasonList.replaceChildren();
  reasons.forEach((reason) => {
    const item = document.createElement("li");
    item.textContent = reason;
    reasonList.appendChild(item);
  });
  reviewBox.hidden = reasons.length === 0;

  const explanations = report.explanations || [];
  explanationsList.replaceChildren();
  explanations.forEach((exp) => {
    const li = document.createElement("li");
    const stageSpan = document.createElement("span");
    stageSpan.className = "exp-stage";
    stageSpan.textContent = exp.stage;
    const bodyDiv = document.createElement("div");
    bodyDiv.className = "exp-body";
    const choiceEl = document.createElement("strong");
    choiceEl.textContent = exp.choice;
    const reasonEl = document.createElement("span");
    reasonEl.textContent = exp.reason;
    bodyDiv.append(choiceEl, reasonEl);
    if (exp.evidence) {
      const evEl = document.createElement("small");
      evEl.textContent = `Source: ${exp.evidence}`;
      bodyDiv.appendChild(evEl);
    }
    li.append(stageSpan, bodyDiv);
    explanationsList.appendChild(li);
  });
  explanationsPanel.hidden = explanations.length === 0;
}

function renderError(message) {
  emptyState.hidden = false;
  resultContent.hidden = true;
  emptyState.querySelector("h3").textContent = "Generation failed";
  emptyState.querySelector("p").textContent = message;
  statusBadge.className = "status-badge error";
  statusBadge.textContent = "Error";
  showToast(message);
}

// Live editing with automatic dirty tracking and debounced server validation.
yamlEditor.addEventListener("input", () => {
  state.draftYaml = yamlEditor.value;
  syncBranchState();
  scheduleValidation();
});

yamlEditor.addEventListener("keydown", (event) => {
  if (event.key !== "Tab") return;
  event.preventDefault();
  const start = yamlEditor.selectionStart;
  const end = yamlEditor.selectionEnd;
  const value = yamlEditor.value;
  yamlEditor.value = `${value.slice(0, start)}  ${value.slice(end)}`;
  yamlEditor.selectionStart = yamlEditor.selectionEnd = start + 2;
  state.draftYaml = yamlEditor.value;
  syncBranchState();
  scheduleValidation();
});

viewTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    setActiveView(tab.dataset.view);
  });
});

function setActiveView(view) {
  state.activeView = view;
  viewTabs.forEach((tab) => {
    const active = tab.dataset.view === view;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
  });

  yamlEditor.hidden = view !== "edit";
  yamlOriginalView.hidden = view !== "original";
  yamlDiffView.hidden = view !== "diff";

  if (view === "diff") {
    renderDiff(state.originalYaml, state.draftYaml);
  }
}

function syncBranchState() {
  const dirty = isDirty();
  revertButton.disabled = !dirty;
  branchDot.classList.toggle("dirty", dirty);
  branchBadge.classList.toggle("dirty", dirty);
  branchBadge.textContent = dirty ? "draft · modified" : "original";
  branchBadge.title = dirty
    ? "Editing draft copy — original snapshot is safe and can be restored"
    : "Protected baseline copy saved";

  if (state.activeView === "diff") {
    renderDiff(state.originalYaml, state.draftYaml);
  }
}

revertButton.addEventListener("click", () => {
  if (!isDirty()) return;
  state.draftYaml = state.originalYaml;
  yamlEditor.value = state.originalYaml;
  setActiveView("edit");
  syncBranchState();
  showToast("Reset to generated pipeline");
  validateDraftNow();
});

function scheduleValidation() {
  window.clearTimeout(state.validateTimer);
  setValidationBar("pending", "Validating...", "Checking syntax, semantic rules, and secrets");
  state.validateTimer = window.setTimeout(validateDraftNow, 350);
}

async function validateDraftNow() {
  if (!state.hasResult) return;
  const requestId = ++state.validateRequestId;
  try {
    const response = await fetch("/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: state.target,
        pipeline_yaml: state.draftYaml,
      }),
    });
    if (requestId !== state.validateRequestId) return;
    const body = await response.json();
    if (!response.ok) {
      setValidationBar("invalid", "Validation error", body.detail || "Unable to validate YAML");
      return;
    }

    if (body.valid) {
      const engine = body.used_actionlint
        ? "actionlint + schema"
        : body.validator_engine === "harness-schema"
          ? "Harness schema"
          : "semantic + schema";
      const warnings = body.warnings || [];
      if (warnings.length > 0) {
        setValidationBar("pending", `Valid (${warnings.length} warning)`, warnings[0]);
      } else {
        setValidationBar("valid", "Valid YAML", `Passed ${engine}${isDirty() ? " (draft)" : " (original)"}`);
      }
    } else {
      const summary = (body.errors || []).slice(0, 2).join(" • ") || "Invalid pipeline YAML";
      setValidationBar("invalid", "Needs fix", summary);
    }
  } catch {
    if (requestId !== state.validateRequestId) return;
    setValidationBar("invalid", "Offline", "Could not reach validation endpoint");
  }
}

function setValidationBar(kind, statusText, detailText) {
  validationBar.className = `validation-bar ${kind}`;
  validationStatus.textContent = statusText;
  validationDetail.textContent = detailText;
}

function renderDiff(originalText, draftText) {
  yamlDiffView.replaceChildren();
  if (originalText === draftText) {
    const empty = document.createElement("div");
    empty.className = "diff-empty";
    empty.textContent = "No changes yet — your draft matches the saved original pipeline.";
    yamlDiffView.appendChild(empty);
    return;
  }

  const a = originalText.replace(/\r\n/g, "\n").split("\n");
  const b = draftText.replace(/\r\n/g, "\n").split("\n");
  const ops = computeLineDiff(a, b);

  const fragment = document.createDocumentFragment();
  ops.forEach(({ type, line }) => {
    const row = document.createElement("div");
    row.className = `diff-line ${type}`;
    const marker = document.createElement("span");
    marker.className = "diff-marker";
    marker.textContent = type === "add" ? "+" : type === "del" ? "-" : " ";
    const text = document.createElement("span");
    text.textContent = line;
    row.appendChild(marker);
    row.appendChild(text);
    fragment.appendChild(row);
  });
  yamlDiffView.appendChild(fragment);
}

function computeLineDiff(a, b) {
  if (a.length * b.length > 90000) {
    const out = [];
    a.forEach((line) => out.push({ type: "del", line }));
    b.forEach((line) => out.push({ type: "add", line }));
    return out;
  }

  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Uint16Array(n + 1));

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ type: "ctx", line: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "del", line: a[i] });
      i += 1;
    } else {
      ops.push({ type: "add", line: b[j] });
      j += 1;
    }
  }
  while (i < m) ops.push({ type: "del", line: a[i++] });
  while (j < n) ops.push({ type: "add", line: b[j++] });
  return ops;
}

copyButton.addEventListener("click", async () => {
  const yaml = state.activeView === "original" ? state.originalYaml : state.draftYaml;
  try {
    await navigator.clipboard.writeText(yaml);
    showToast(state.activeView === "original" ? "Original pipeline copied" : "Pipeline copied to clipboard");
  } catch {
    showToast("Unable to access the clipboard");
  }
});

downloadButton.addEventListener("click", () => {
  const yaml = state.activeView === "original" ? state.originalYaml : state.draftYaml;
  const filename = state.activeView === "original" ? "pipeline.original.yaml" : "pipeline.yaml";
  const blob = new Blob([yaml], { type: "text/yaml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  showToast(`Saved ${filename}`);
});

function showToast(message) {
  toast.textContent = message;
  toast.classList.add("show");
  window.clearTimeout(showToast.timer);
  showToast.timer = window.setTimeout(() => toast.classList.remove("show"), 2600);
}
