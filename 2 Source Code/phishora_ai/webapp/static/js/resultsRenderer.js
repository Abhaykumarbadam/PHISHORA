/**
 * Results Dashboard & Structured Error/Timeout/Cancellation Renderer.
 * Strictly XSS-safe: renders untrusted URLs, page titles, reasons, and errors via textContent.
 */
import { PHISHORA_CONFIG } from "./config.js";
import { dissectUrl } from "./validators.js";

function clearChildren(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

function stage2BadgeClass(status) {
  switch (status) {
    case "completed":
      return "status-badge status-completed";
    case "failed":
      return "status-badge status-failed";
    case "unavailable":
      return "status-badge status-unavailable";
    default:
      return "status-badge status-not-performed";
  }
}

function formatScore(rawScore) {
  const n = Number(rawScore);
  if (!Number.isFinite(n)) return "0";
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

export function createResultsRenderer(refs) {
  const {
    dashboardSection,
    toolbarInfoEl,
    errorAlertCard,
    errorTitleEl,
    errorMessageEl,
    verdictCard,
    verdictWordEl,
    scoreValueEl,
    riskMarkerEl,
    recommendationTextEl,
    recommendationNoteEl,
    dissectUrlEl,
    dissectHostEl,
    metaSubmittedEl,
    metaNormalizedEl,
    metaFinalRowEl,
    metaFinalEl,
    notesContainerEl,
    stage1StatusEl,
    stage1SummaryEl,
    stage1ListEl,
    stage2StatusEl,
    stage2SummaryEl,
    stage2ListEl,
    explainBadgeEl,
    explainListEl,
    explainEmptyEl,
    formsCardEl,
    formsTbodyEl,
    techDetailsEl,
    techTableBodyEl,
  } = refs;

  function hideAll() {
    dashboardSection?.classList.add("hidden");
    errorAlertCard?.classList.add("hidden");
  }

  function renderErrorState(outcome) {
    dashboardSection?.classList.add("hidden");
    errorAlertCard.classList.remove("hidden", "is-timeout");
    if (outcome.errorKind === "timeout" || outcome.errorKind === "cancelled") {
      errorAlertCard.classList.add("is-timeout");
    }
    errorTitleEl.textContent = outcome.errorTitle || "Scan Request Failed";
    errorMessageEl.textContent = outcome.errorMessage || "Unable to complete website analysis.";
    errorAlertCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function renderSuccess(outcome) {
    errorAlertCard?.classList.add("hidden");
    dashboardSection.classList.remove("hidden");

    if (toolbarInfoEl) {
      toolbarInfoEl.textContent = outcome.isDemo
        ? "Developer Demonstration Result — Mock data active (?demo=1 preview)"
        : "Live Passive Analysis Result — Phishora AI Detection Pipeline";
    }

    const validVerdict = ["Safe", "Suspicious", "Phishing"].includes(outcome.verdict)
      ? outcome.verdict
      : "Suspicious";
    verdictCard.classList.remove("v-Safe", "v-Suspicious", "v-Phishing");
    verdictCard.classList.add(`v-${validVerdict}`);
    verdictWordEl.textContent = validVerdict;

    const clampedScore = Math.max(0, Math.min(100, Number(outcome.score) || 0));
    scoreValueEl.textContent = formatScore(outcome.score);
    riskMarkerEl.style.left = `${clampedScore}%`;

    const rec = PHISHORA_CONFIG.RECOMMENDATIONS[validVerdict] || PHISHORA_CONFIG.RECOMMENDATIONS.Suspicious;
    recommendationTextEl.textContent = rec.text;
    recommendationNoteEl.textContent = rec.note;

    // URL dissection (always textContent spans — never clickable href for untrusted links)
    clearChildren(dissectUrlEl);
    const { parts, host } = dissectUrl(outcome.url);
    parts.forEach((seg) => {
      const span = document.createElement("span");
      span.className = `seg-${seg.kind}`;
      span.textContent = seg.text;
      dissectUrlEl.appendChild(span);
    });
    dissectHostEl.textContent = host;

    if (metaSubmittedEl) metaSubmittedEl.textContent = outcome.inputUrl || outcome.url;
    if (metaNormalizedEl) metaNormalizedEl.textContent = outcome.url;
    if (metaFinalRowEl && metaFinalEl) {
      if (outcome.finalUrl) {
        metaFinalRowEl.classList.remove("hidden");
        metaFinalEl.textContent = outcome.finalUrl;
      } else {
        metaFinalRowEl.classList.add("hidden");
        metaFinalEl.textContent = "";
      }
    }

    // Backend diagnostic notes
    if (notesContainerEl) {
      clearChildren(notesContainerEl);
      if (Array.isArray(outcome.notes)) {
        outcome.notes.forEach((noteText) => {
          if (typeof noteText === "string" && noteText.trim()) {
            const div = document.createElement("div");
            div.className = "note-banner";
            div.textContent = noteText;
            notesContainerEl.appendChild(div);
          }
        });
      }
    }

    // Stage 1 — URL Analysis
    stage1StatusEl.className = "status-badge status-completed";
    stage1StatusEl.textContent = "Completed";
    stage1SummaryEl.textContent = outcome.stage1.summary || "Stage 1 URL analysis completed.";
    clearChildren(stage1ListEl);
    if (outcome.stage1.indicators && outcome.stage1.indicators.length > 0) {
      outcome.stage1.indicators.forEach((item) => {
        const li = document.createElement("li");
        li.className = "indicator-item";
        li.textContent = item;
        stage1ListEl.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "indicator-item";
      li.textContent = "No elevated URL risk indicators detected.";
      stage1ListEl.appendChild(li);
    }

    // Stage 2 — Webpage Inspection
    stage2StatusEl.className = stage2BadgeClass(outcome.stage2.status);
    stage2StatusEl.textContent = outcome.stage2.statusLabel;
    stage2SummaryEl.textContent = outcome.stage2.summary;
    clearChildren(stage2ListEl);
    if (outcome.stage2.indicators && outcome.stage2.indicators.length > 0) {
      outcome.stage2.indicators.forEach((item) => {
        const li = document.createElement("li");
        li.className = "indicator-item";
        li.textContent = item;
        stage2ListEl.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "indicator-item";
      if (outcome.stage2.status === "not_performed") {
        li.textContent = "Webpage inspection was not performed.";
      } else if (outcome.stage2.status === "completed") {
        li.textContent = "No suspicious rule-triggered DOM indicators reported.";
      } else {
        li.textContent = "No DOM indicators available in this state.";
      }
      stage2ListEl.appendChild(li);
    }

    // Explainability Section
    if (explainBadgeEl) {
      explainBadgeEl.textContent = outcome.isDemo ? "Demonstration Placeholder" : "TreeSHAP & Rule Explainability";
    }
    clearChildren(explainListEl);
    if (outcome.explanations && outcome.explanations.length > 0) {
      explainEmptyEl.classList.add("hidden");
      outcome.explanations.forEach((exp) => {
        const li = document.createElement("li");
        li.className = exp.direction || "up";

        const txt = document.createElement("span");
        txt.textContent = exp.text;

        const src = document.createElement("span");
        src.className = "reason-src";
        src.textContent = exp.source;

        li.append(txt, src);
        explainListEl.appendChild(li);
      });
    } else {
      explainEmptyEl.textContent = "No individual model explanation drivers were returned for this scan.";
      explainEmptyEl.classList.remove("hidden");
    }

    // Forms table (if fetched page returned form metadata)
    if (formsCardEl && formsTbodyEl) {
      clearChildren(formsTbodyEl);
      if (Array.isArray(outcome.forms) && outcome.forms.length > 0) {
        formsCardEl.classList.remove("hidden");
        outcome.forms.forEach((f) => {
          const tr = document.createElement("tr");
          const tdAct = document.createElement("td");
          tdAct.className = "mono";
          tdAct.textContent = String(f.action || "(self)");
          const tdMethod = document.createElement("td");
          tdMethod.textContent = String(f.method || "GET").toUpperCase();
          const tdPwd = document.createElement("td");
          tdPwd.textContent = f.has_password ? "Yes" : "No";
          const tdExt = document.createElement("td");
          tdExt.textContent = f.external ? "Yes" : "No";
          tr.append(tdAct, tdMethod, tdPwd, tdExt);
          formsTbodyEl.appendChild(tr);
        });
      } else {
        formsCardEl.classList.add("hidden");
      }
    }

    // Collapsible technical metrics & URL features
    if (techDetailsEl && techTableBodyEl) {
      clearChildren(techTableBodyEl);
      const rows = [];
      if (outcome.id !== null && outcome.id !== undefined) rows.push(["Scan record ID", `#${outcome.id}`]);
      if (outcome.rulePoints !== undefined) rows.push(["Rule points", String(outcome.rulePoints)]);
      if (outcome.totalMs !== undefined) rows.push(["Total backend time", `${outcome.totalMs} ms`]);
      if (outcome.pageTitle !== null && outcome.pageTitle !== undefined) rows.push(["Page title", outcome.pageTitle]);
      if (outcome.redirectCount !== null && outcome.redirectCount !== undefined) rows.push(["HTTP redirects followed", String(outcome.redirectCount)]);
      if (outcome.urlFeatures) {
        Object.entries(outcome.urlFeatures).forEach(([k, v]) => {
          const formatted = typeof v === "number" ? Number(v).toPrecision(3) : String(v);
          rows.push([k, formatted, true]);
        });
      }

      if (rows.length > 0) {
        techDetailsEl.classList.remove("hidden");
        rows.forEach(([label, val, isMono]) => {
          const tr = document.createElement("tr");
          const th = document.createElement("th");
          if (isMono) th.className = "mono";
          th.textContent = label;
          const td = document.createElement("td");
          td.textContent = val;
          tr.append(th, td);
          techTableBodyEl.appendChild(tr);
        });
      } else {
        techDetailsEl.classList.add("hidden");
      }
    }

    dashboardSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  return { hideAll, renderErrorState, renderSuccess };
}
