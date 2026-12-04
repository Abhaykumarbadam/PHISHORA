/**
 * Maps genuine Flask POST /api/analyze JSON payloads into view-ready dashboard state.
 * Preserves exact backend score, verdict, stage flags, indicators, and SHAP reasons
 * without recalculating risk scores or fabricating missing evidence.
 */
function stage2SummaryFromApi(data) {
  if (!data.stage2_run) {
    return {
      status: "not_performed",
      statusLabel: "Not performed",
      summary:
        (Array.isArray(data.notes) && data.notes[0]) ||
        "Stage 2 webpage inspection was not performed for this scan.",
      indicators: [],
    };
  }

  const page = data.page || {};
  const rawIndicators = Array.isArray(page.indicators)
    ? page.indicators.map((ind) => {
        const msg = ind?.message || ind?.code || "Connection indicator";
        return ind?.points > 0 ? `${msg} (+${ind.points} rule pts)` : msg;
      })
    : [];

  if (!data.stage2_fetched) {
    const errText = page.error ? `Fetch error: ${page.error}` : "Target webpage could not be fetched.";
    return {
      status: "failed",
      statusLabel: "Failed",
      summary: errText,
      indicators: rawIndicators,
    };
  }

  if (data.p_page === null || data.p_page === undefined) {
    return {
      status: "unavailable",
      statusLabel: "Unavailable",
      summary: page.unreliable_reason
        ? `Page content withheld: ${page.unreliable_reason}`
        : "Page content withheld from Stage 2 scoring.",
      indicators: rawIndicators,
    };
  }

  const pct = (Number(data.p_page) * 100).toFixed(1);
  const statusStr = page.status_code ? ` · HTTP ${page.status_code}` : "";
  const elapsedStr = typeof page.elapsed_ms === "number" ? ` · ${Math.round(page.elapsed_ms)} ms` : "";
  const modelStr = data.page_model ? ` (${data.page_model})` : "";

  return {
    status: "completed",
    statusLabel: "Completed",
    summary: `Stage 2 passive model${modelStr}: ${pct}% phishing probability${statusStr}${elapsedStr}.`,
    indicators: rawIndicators,
  };
}

export function mapApiAnalyzeResponse(data) {
  const urlReasons = Array.isArray(data.url_reasons) ? data.url_reasons : [];
  const pageReasons = Array.isArray(data.page_reasons) ? data.page_reasons : [];
  const ruleReasons = Array.isArray(data.rule_reasons) ? data.rule_reasons : [];
  const stage1Pct = typeof data.p_url === "number" ? Number((data.p_url * 100).toFixed(1)) : null;

  const urlIndicators = urlReasons
    .filter((r) => Number(r?.contribution) > 0 && typeof r?.text === "string")
    .map((r) => r.text);

  const explanations = [];
  ruleReasons.forEach((txt) => {
    if (typeof txt === "string" && txt.trim()) {
      explanations.push({ direction: "rule", source: "page inspection rule", text: txt });
    }
  });
  urlReasons.forEach((r) => {
    if (r && typeof r.text === "string") {
      explanations.push({
        direction: Number(r.contribution) > 0 ? "up" : "down",
        source: `url · ${r.direction || (Number(r.contribution) > 0 ? "raises" : "lowers")} risk`,
        text: r.text,
      });
    }
  });
  pageReasons.forEach((r) => {
    if (r && typeof r.text === "string") {
      explanations.push({
        direction: Number(r.contribution) > 0 ? "up" : "down",
        source: `page · ${r.direction || (Number(r.contribution) > 0 ? "raises" : "lowers")} risk`,
        text: r.text,
      });
    }
  });

  const page = data.page || null;
  const redirectCount =
    page && Array.isArray(page.redirect_chain) && page.redirect_chain.length > 0
      ? page.redirect_chain.length - 1
      : null;

  return {
    ok: true,
    isDemo: false,
    id: typeof data.id === "number" ? data.id : null,
    inputUrl: typeof data.input === "string" && data.input ? data.input : data.url,
    url: data.url,
    finalUrl: page && page.fetched && page.final_url ? page.final_url : null,
    score: Number(data.score),
    verdict: data.verdict,
    rulePoints: data.rule_points,
    stage1Ms: data.stage1_ms,
    totalMs: data.total_ms,
    notes: Array.isArray(data.notes) ? data.notes : [],
    stage1: {
      status: "completed",
      probabilityPct: stage1Pct,
      summary:
        stage1Pct !== null
          ? `${stage1Pct.toFixed(1)}% phishing probability · ${data.model_label || data.model || "URL model"} · ${data.stage1_ms ?? "–"} ms.`
          : `URL analysis completed · ${data.model_label || data.model || "URL model"}.`,
      indicators: urlIndicators,
    },
    stage2: stage2SummaryFromApi(data),
    explanations,
    pageTitle: page && page.fetched ? page.title || "(none)" : null,
    redirectCount,
    forms: page && Array.isArray(page.forms) ? page.forms : [],
    urlFeatures: data.url_features && typeof data.url_features === "object" ? data.url_features : null,
  };
}
