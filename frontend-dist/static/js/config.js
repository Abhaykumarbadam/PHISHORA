/**
 * Frontend Configuration.
 * Production behavior uses real Flask /api/analyze requests by default (DEMO_MODE = false).
 * Developer demonstration presets require explicit opt-in (?demo=1).
 * Thresholds match backend risk_config.json / risk_engine.py without altering scoring.
 */
import { PHISHORA_API_BASE_URL } from "./apiConfig.js";

export const PHISHORA_CONFIG = Object.freeze({
  DEMO_MODE: false,
  API_BASE_URL: PHISHORA_API_BASE_URL,
  API_ANALYZE_ENDPOINT: "/api/analyze",
  API_HEALTH_ENDPOINT: "/health",
  // Allows Render Free (~50-60s cold wake) while keeping Gunicorn active scan timeout at 30s.
  REQUEST_TIMEOUT_MS: 65000,
  MAX_URL_LENGTH: 4096,
  SAFE_UPPER: 35,
  PHISHING_LOWER: 65,
  SCAN_STEPS: Object.freeze([
    { id: "validate", label: "Validating URL input" },
    { id: "request", label: "Running backend Phishora AI analysis (Stage 1 & Stage 2 as applicable)" },
    { id: "stage1", label: "Stage 1 — URL lexical & XGBoost analysis" },
    { id: "stage2", label: "Stage 2 — Passive webpage inspection" },
    { id: "fuse", label: "Risk fusion & explainability summary" },
  ]),
  RECOMMENDATIONS: Object.freeze({
    Safe: {
      text: "No significant phishing indicators were detected. Continue to exercise normal caution.",
      note: "A Safe classification is a risk estimate based on inspected signals and is not a guarantee against newly emerging threats.",
    },
    Suspicious: {
      text: "This website contains indicators that require further verification.",
      note: "Confirm the domain independently through an official bookmark or trusted directory before signing in or sharing data.",
    },
    Phishing: {
      text: "This website has a high phishing risk. Avoid entering personal or financial information.",
      note: "Close the page immediately and report the suspicious link to your security team if it arrived unexpectedly.",
    },
  }),
});

export function getAnalyzeEndpoint() {
  const rawBase = typeof PHISHORA_CONFIG.API_BASE_URL === "string" ? PHISHORA_CONFIG.API_BASE_URL.trim() : "";
  const cleanBase = rawBase.replace(/\/+$/, "");
  return `${cleanBase}${PHISHORA_CONFIG.API_ANALYZE_ENDPOINT}`;
}

export function getHealthEndpoint() {
  const rawBase = typeof PHISHORA_CONFIG.API_BASE_URL === "string" ? PHISHORA_CONFIG.API_BASE_URL.trim() : "";
  const cleanBase = rawBase.replace(/\/+$/, "");
  return `${cleanBase}${PHISHORA_CONFIG.API_HEALTH_ENDPOINT}`;
}

export function isDemoModeEnabled() {
  if (PHISHORA_CONFIG.DEMO_MODE) return true;
  if (typeof window === "undefined") return false;
  try {
    return new URLSearchParams(window.location.search).get("demo") === "1";
  } catch {
    return false;
  }
}
