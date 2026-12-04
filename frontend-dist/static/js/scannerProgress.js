/**
 * Scanning Progress Controller.
 * In live API mode, exposes honest validation -> pending backend execution ->
 * real stage outcomes derived after /api/analyze resolves (no fake stage timers).
 * Retains timed 5-step sequence strictly for explicit ?demo=1 mode.
 */
import { PHISHORA_CONFIG } from "./config.js";

function delay(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

export function createScannerProgressController(elements) {
  const { card, badgeEl, targetUrlEl, fillEl, stepListEl, cancelBtn } = elements;
  let activeRunId = 0;

  function renderSteps(stateMap) {
    if (!stepListEl) return;
    stepListEl.innerHTML = "";
    PHISHORA_CONFIG.SCAN_STEPS.forEach((step) => {
      const cfg = stateMap[step.id] || { cls: "", label: "Pending" };
      const li = document.createElement("li");
      li.className = `scan-step ${cfg.cls}`.trim();

      const dot = document.createElement("span");
      dot.className = "scan-step-indicator";
      dot.setAttribute("aria-hidden", "true");

      const txt = document.createElement("span");
      txt.textContent = step.label;

      const state = document.createElement("span");
      state.className = "scan-step-state";
      state.textContent = cfg.label;

      li.append(dot, txt, state);
      stepListEl.appendChild(li);
    });
  }

  function reset() {
    activeRunId += 1;
    card?.classList.add("hidden");
    fillEl?.classList.remove("is-indeterminate");
    if (fillEl) fillEl.style.width = "0%";
    if (stepListEl) stepListEl.innerHTML = "";
    cancelBtn?.classList.add("hidden");
  }

  function startLivePending(submittedUrl, onCancel) {
    activeRunId += 1;
    card.classList.remove("hidden");
    if (badgeEl) badgeEl.textContent = "Live Passive Analysis";
    targetUrlEl.textContent = submittedUrl;

    if (fillEl) {
      fillEl.style.width = "40%";
      fillEl.classList.add("is-indeterminate");
    }

    if (cancelBtn) {
      cancelBtn.classList.remove("hidden");
      cancelBtn.disabled = false;
      cancelBtn.onclick = () => {
        cancelBtn.disabled = true;
        if (typeof onCancel === "function") onCancel();
      };
    }

    renderSteps({
      validate: { cls: "is-done", label: "Done" },
      request: { cls: "is-active", label: "Awaiting server" },
      stage1: { cls: "", label: "Pending response" },
      stage2: { cls: "", label: "If applicable" },
      fuse: { cls: "", label: "Pending response" },
    });
  }

  function finishLiveFromOutcome(mappedOutcome) {
    fillEl?.classList.remove("is-indeterminate");
    cancelBtn?.classList.add("hidden");

    if (!mappedOutcome || !mappedOutcome.ok) {
      reset();
      return;
    }

    if (fillEl) fillEl.style.width = "100%";

    const s2 = mappedOutcome.stage2 || {};
    let s2Cfg = { cls: "is-done", label: "Completed" };
    if (s2.status === "not_performed") {
      s2Cfg = { cls: "is-skipped", label: "Not performed" };
    } else if (s2.status === "failed") {
      s2Cfg = { cls: "is-skipped", label: "Failed" };
    } else if (s2.status === "unavailable") {
      s2Cfg = { cls: "is-skipped", label: "Unavailable" };
    }

    renderSteps({
      validate: { cls: "is-done", label: "Done" },
      request: { cls: "is-done", label: "Done" },
      stage1: { cls: "is-done", label: "Completed" },
      stage2: s2Cfg,
      fuse: { cls: "is-done", label: "Done" },
    });
  }

  async function runDemoSequence(submittedUrl, options = {}) {
    const runId = ++activeRunId;
    const skipStage2 = options.deepMode === "never";
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const stepDelayMs = reduceMotion ? 110 : 420;

    card.classList.remove("hidden");
    if (badgeEl) badgeEl.textContent = "Demo Simulation";
    targetUrlEl.textContent = submittedUrl;
    cancelBtn?.classList.add("hidden");
    fillEl?.classList.remove("is-indeterminate");
    if (fillEl) fillEl.style.width = "0%";

    const states = {};
    PHISHORA_CONFIG.SCAN_STEPS.forEach((s) => {
      states[s.id] = { cls: "", label: "Queued" };
    });
    renderSteps(states);

    const total = PHISHORA_CONFIG.SCAN_STEPS.length;
    for (let idx = 0; idx < total; idx += 1) {
      if (runId !== activeRunId) return false;
      const step = PHISHORA_CONFIG.SCAN_STEPS[idx];

      if (step.id === "stage2" && skipStage2) {
        states[step.id] = { cls: "is-skipped", label: "Skipped" };
        renderSteps(states);
        if (fillEl) fillEl.style.width = `${Math.round(((idx + 1) / total) * 100)}%`;
        await delay(Math.round(stepDelayMs * 0.55));
        continue;
      }

      states[step.id] = { cls: "is-active", label: "Running" };
      renderSteps(states);
      if (fillEl) fillEl.style.width = `${Math.round(((idx + 0.45) / total) * 100)}%`;
      await delay(stepDelayMs);
      if (runId !== activeRunId) return false;

      states[step.id] = { cls: "is-done", label: "Done" };
      renderSteps(states);
      if (fillEl) fillEl.style.width = `${Math.round(((idx + 1) / total) * 100)}%`;
    }

    await delay(reduceMotion ? 60 : 180);
    return runId === activeRunId;
  }

  return { startLivePending, finishLiveFromOutcome, runDemoSequence, reset };
}
