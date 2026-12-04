/**
 * Main Frontend Orchestrator.
 * Connects horizontal sliding panels, initial title/lock/scanner choreography,
 * and live Flask POST /api/analyze integration (?demo=1 opt-in only).
 */
import { getHealthEndpoint, isDemoModeEnabled } from "./config.js";
import { analyzeUrlLive } from "./apiClient.js";
import { mapApiAnalyzeResponse } from "./responseMapper.js";
import { initHeroChoreography } from "./heroTitle.js";
import { initPanelController } from "./panels.js";
import { DEMO_PRESETS, buildDemoOutcome } from "./mockData.js";
import { createScannerProgressController } from "./scannerProgress.js";
import { createResultsRenderer } from "./resultsRenderer.js";
import { createSessionHistoryManager } from "./historyManager.js";
import { validateUrlInput } from "./validators.js";

function initResponsiveNav() {
  const toggleBtn = document.getElementById("nav-toggle");
  const nav = document.getElementById("primary-nav");
  if (!toggleBtn || !nav) return;

  toggleBtn.addEventListener("click", () => {
    const isOpen = nav.classList.toggle("is-open");
    toggleBtn.setAttribute("aria-expanded", String(isOpen));
  });
}

function initScannerApp() {
  const homePanel = document.getElementById("panel-home");
  const heroStage = document.getElementById("home-hero-stage");
  const heroTitle = document.getElementById("hero-title");
  const emblemEl = document.getElementById("emblem-medallion");
  const homeScrollBox = homePanel?.querySelector(".home-scroll-box");

  const introCtrl = initHeroChoreography({
    heroStage,
    titleEl: heroTitle,
    emblemEl,
  });

  const panelsCtrl = initPanelController({
    trackEl: document.getElementById("panels-track"),
    onBeforeLeaveHome: () => introCtrl.finishNow(),
  });

  const demoActive = isDemoModeEnabled();
  document.getElementById("demo-mode-badge")?.classList.toggle("hidden", !demoActive);
  document.getElementById("demo-presets-bar")?.classList.toggle("hidden", !demoActive);

  const form = document.getElementById("scanner-form");
  const urlInput = document.getElementById("url");
  const clearInputBtn = document.getElementById("clear-url-btn");
  const submitBtn = document.getElementById("scan-submit-btn");
  const submitLabel = submitBtn?.querySelector(".btn-scan-label");
  const clientErrorBox = document.getElementById("client-validation-error");
  if (!form || !urlInput || !submitBtn) return;

  const progressCtrl = createScannerProgressController({
    card: document.getElementById("scan-progress-card"),
    badgeEl: document.getElementById("scan-progress-badge"),
    targetUrlEl: document.getElementById("scan-target-url"),
    fillEl: document.getElementById("scan-progress-fill"),
    stepListEl: document.getElementById("scan-steps-list"),
    cancelBtn: document.getElementById("cancel-scan-btn"),
  });

  const renderer = createResultsRenderer({
    dashboardSection: document.getElementById("results-dashboard"),
    toolbarInfoEl: document.getElementById("dashboard-toolbar-info"),
    errorAlertCard: document.getElementById("scan-state-alert"),
    errorTitleEl: document.getElementById("alert-title"),
    errorMessageEl: document.getElementById("alert-message"),
    verdictCard: document.getElementById("result-verdict-card"),
    verdictWordEl: document.getElementById("result-verdict-word"),
    scoreValueEl: document.getElementById("result-score-value"),
    riskMarkerEl: document.getElementById("result-risk-marker"),
    recommendationTextEl: document.getElementById("result-recommendation-text"),
    recommendationNoteEl: document.getElementById("result-recommendation-note"),
    dissectUrlEl: document.getElementById("result-dissect-url"),
    dissectHostEl: document.getElementById("result-dissect-host"),
    metaSubmittedEl: document.getElementById("meta-submitted-url"),
    metaNormalizedEl: document.getElementById("meta-normalized-url"),
    metaFinalRowEl: document.getElementById("meta-final-row"),
    metaFinalEl: document.getElementById("meta-final-url"),
    notesContainerEl: document.getElementById("live-notes-container"),
    stage1StatusEl: document.getElementById("result-stage1-status"),
    stage1SummaryEl: document.getElementById("result-stage1-summary"),
    stage1ListEl: document.getElementById("result-stage1-indicators"),
    stage2StatusEl: document.getElementById("result-stage2-status"),
    stage2SummaryEl: document.getElementById("result-stage2-summary"),
    stage2ListEl: document.getElementById("result-stage2-indicators"),
    explainBadgeEl: document.getElementById("explain-badge"),
    explainListEl: document.getElementById("result-explain-list"),
    explainEmptyEl: document.getElementById("result-explain-empty"),
    formsCardEl: document.getElementById("result-forms-card"),
    formsTbodyEl: document.getElementById("result-forms-tbody"),
    techDetailsEl: document.getElementById("result-tech-details"),
    techTableBodyEl: document.getElementById("result-tech-tbody"),
  });

  function enterWorkspaceMode() {
    introCtrl.finishNow();
    homePanel?.classList.add("is-workspace-active");
  }

  function exitWorkspaceMode() {
    homePanel?.classList.remove("is-workspace-active");
    if (homeScrollBox) homeScrollBox.scrollTop = 0;
  }

  const sessionHistory = createSessionHistoryManager(
    {
      emptyEl: document.getElementById("session-history-empty"),
      tableWrapEl: document.getElementById("session-history-table-wrap"),
      tbodyEl: document.getElementById("session-history-tbody"),
      clearBtn: document.getElementById("session-history-clear"),
    },
    (savedOutcome) => {
      progressCtrl.reset();
      hideValidationError();
      urlInput.value = savedOutcome.inputUrl || savedOutcome.url;
      updateClearButtonVisibility();
      enterWorkspaceMode();
      renderer.renderSuccess(savedOutcome);
      panelsCtrl.goToPanel(0);
    }
  );

  let isScanning = false;
  let activeAbortController = null;

  function showValidationError(message) {
    if (!clientErrorBox) return;
    clientErrorBox.textContent = message;
    clientErrorBox.classList.remove("hidden");
  }

  function hideValidationError() {
    if (!clientErrorBox) return;
    clientErrorBox.textContent = "";
    clientErrorBox.classList.add("hidden");
  }

  function updateClearButtonVisibility() {
    if (!clearInputBtn) return;
    clearInputBtn.classList.toggle("hidden", urlInput.value.trim().length === 0);
  }

  function selectedDeepMode() {
    const checked = form.querySelector('input[name="deep"]:checked');
    return checked ? checked.value : "auto";
  }

  function setSubmitBusy(busy) {
    submitBtn.disabled = busy;
    if (submitLabel) {
      submitLabel.textContent = busy ? "Scanning…" : "Scan URL";
    } else {
      submitBtn.textContent = busy ? "Scanning…" : "Scan URL";
    }
  }

  function resetToPrompt() {
    if (isScanning) return;
    progressCtrl.reset();
    renderer.hideAll();
    hideValidationError();
    document.getElementById("ssr-result-section")?.classList.add("hidden");
    exitWorkspaceMode();
    urlInput.value = "";
    updateClearButtonVisibility();
    urlInput.focus();
  }

  async function executeDemoScan(normalizedUrl, deepMode, forcedScenario) {
    const completed = await progressCtrl.runDemoSequence(normalizedUrl, { deepMode });
    if (!completed) return;
    const outcome = buildDemoOutcome(normalizedUrl, deepMode, forcedScenario);
    progressCtrl.reset();
    if (outcome.ok) {
      renderer.renderSuccess(outcome);
      sessionHistory.record(outcome);
    } else {
      renderer.renderErrorState(outcome);
    }
  }

  async function executeLiveScan(rawUrl, normalizedUrl, deepMode) {
    activeAbortController = new AbortController();
    progressCtrl.startLivePending(normalizedUrl, () => {
      activeAbortController?.abort("user");
    });

    const apiResp = await analyzeUrlLive(rawUrl, deepMode, activeAbortController.signal);
    if (!apiResp.ok) {
      progressCtrl.reset();
      renderer.renderErrorState(apiResp);
      return;
    }

    const mapped = mapApiAnalyzeResponse(apiResp.data);
    progressCtrl.finishLiveFromOutcome(mapped);
    progressCtrl.reset();
    renderer.renderSuccess(mapped);
    sessionHistory.record(mapped);
  }

  async function executeScanFlow(forcedDemoScenario = null) {
    if (isScanning) return;

    const rawTrimmed = urlInput.value.trim();
    const validation = validateUrlInput(rawTrimmed);
    if (!validation.ok) {
      progressCtrl.reset();
      renderer.hideAll();
      showValidationError(validation.error);
      urlInput.focus();
      return;
    }

    hideValidationError();
    renderer.hideAll();
    document.getElementById("ssr-result-section")?.classList.add("hidden");
    enterWorkspaceMode();

    isScanning = true;
    setSubmitBusy(true);
    urlInput.readOnly = true;

    const deepMode = selectedDeepMode();
    try {
      if (demoActive || forcedDemoScenario !== null) {
        await executeDemoScan(validation.normalizedUrl, deepMode, forcedDemoScenario);
      } else {
        await executeLiveScan(rawTrimmed, validation.normalizedUrl, deepMode);
      }
    } finally {
      activeAbortController = null;
      isScanning = false;
      setSubmitBusy(false);
      urlInput.readOnly = false;
      updateClearButtonVisibility();
    }
  }

  urlInput.addEventListener("input", () => {
    hideValidationError();
    updateClearButtonVisibility();
  });

  clearInputBtn?.addEventListener("click", () => {
    if (isScanning) return;
    urlInput.value = "";
    hideValidationError();
    updateClearButtonVisibility();
    urlInput.focus();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void executeScanFlow(null);
  });

  document.getElementById("scan-another-btn")?.addEventListener("click", resetToPrompt);
  document.getElementById("alert-retry-btn")?.addEventListener("click", resetToPrompt);

  if (demoActive) {
    document.querySelectorAll("[data-demo-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (isScanning) return;
        const key = btn.getAttribute("data-demo-preset");
        const preset = DEMO_PRESETS[key];
        if (!preset) return;

        urlInput.value = preset.url;
        const radio = form.querySelector(`input[name="deep"][value="${preset.deep}"]`);
        if (radio) radio.checked = true;
        updateClearButtonVisibility();
        void executeScanFlow(preset.kind);
      });
    });
  }

  updateClearButtonVisibility();
}

function triggerSilentWarmup() {
  if (isDemoModeEnabled() || typeof fetch !== "function") return;
  try {
    void fetch(getHealthEndpoint(), {
      method: "GET",
      mode: "cors",
      cache: "no-store",
      keepalive: true,
    }).catch(() => {});
  } catch {
    // Non-blocking warm-up ping; ignore errors silently.
  }
}

function bootstrap() {
  initResponsiveNav();
  initScannerApp();
  triggerSilentWarmup();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
