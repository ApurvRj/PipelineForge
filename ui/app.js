const form = document.querySelector("#run-form");
const generateButton = document.querySelector("#generate-button");
const emptyState = document.querySelector("#empty-state");
const resultContent = document.querySelector("#result-content");
const statusBadge = document.querySelector("#status-badge");
const reviewBox = document.querySelector("#review-box");
const copyButton = document.querySelector("#copy-button");
const downloadButton = document.querySelector("#download-button");
const revertButton = document.querySelector("#revert-button");
const toast = document.querySelector("#toast");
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

// Protected baseline snapshot + live editable draft copy.
const state = {
  originalYaml: "",
  draftYaml: "",
  target: "github_actions",
  activeView: "edit",
  hasResult: false,
  validateTimer: null,
  validateRequestId: 0,
};

function isDirty() {
  return state.hasResult && state.draftYaml !== state.originalYaml;
}

document.querySelectorAll(".target-card").forEach((card) => {
  card.addEventListener("click", () => {
    document.querySelectorAll(".target-card").forEach((item) => item.classList.remove("selected"));
    card.classList.add("selected");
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

  const repoUrl = document.querySelector("#repo-url").value.trim();
  const target = document.querySelector('input[name="target"]:checked').value;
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

  try {
    const response = await fetch("/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        input: {
          repo_url: repoUrl,
          target,
          options: {
            include_deploy: includeDeploy,
            environment,
          },
        },
      }),
    });

    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.detail || "Unable to generate the pipeline");
    }

    renderResult(body, target);
  } catch (error) {
    renderError(error.message);
  } finally {
    generateButton.disabled = false;
    generateButton.querySelector("span").textContent = "Generate pipeline";
  }
});

function renderResult(body, target) {
  const detected = body.artifacts.detected;
  emptyState.hidden = true;
  resultContent.hidden = false;

  document.querySelector("#confidence").textContent = `${Math.round(body.confidence * 100)}%`;
  document.querySelector("#stage-count").textContent = body.report.stages.length;
  document.querySelector("#repairs").textContent = body.report.repairs_needed;
  document.querySelector("#detected-language").textContent = detected.language || "Unknown";
  document.querySelector("#detected-build").textContent = detected.build_tool || "Unknown";
  document.querySelector("#detected-tests").textContent = detected.test_framework || "None";
  document.querySelector("#detected-docker").textContent = detected.dockerfile ? "Yes" : "No";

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

  if (body.report.schema_valid) {
    setValidationBar("valid", "Schema valid", "Original snapshot is safely backed up. Edit freely.");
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

  const reasons = body.review_reasons || [];
  const reasonList = document.querySelector("#review-reasons");
  reasonList.replaceChildren();
  reasons.forEach((reason) => {
    const item = document.createElement("li");
    item.textContent = reason;
    reasonList.appendChild(item);
  });
  reviewBox.hidden = reasons.length === 0;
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

// Insert two spaces when pressing Tab inside the YAML editor.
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

// Single-click revert back to the safe original snapshot.
revertButton.addEventListener("click", () => {
  if (!isDirty()) return;
  state.draftYaml = state.originalYaml;
  yamlEditor.value = state.originalYaml;
  setActiveView("edit");
  syncBranchState();
  showToast("Reverted to original pipeline");
  validateDraftNow();
});

function scheduleValidation() {
  window.clearTimeout(state.validateTimer);
  setValidationBar("pending", "Validating...", "Checking YAML schema and secrets");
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
      const engine = body.used_actionlint ? "actionlint + schema" : "schema + secret scan";
      const suffix = isDirty() ? " (draft)" : " (original)";
      setValidationBar("valid", "Valid YAML", `Passed ${engine}${suffix}`);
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

// Compute and safely render a line-by-line diff (no innerHTML).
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
  // Bound DP matrix size to keep the browser snappy on very large files.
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
