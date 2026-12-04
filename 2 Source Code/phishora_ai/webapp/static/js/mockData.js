/**
 * Isolated Frontend Demonstration Datasets (Phase D5.0 Only).
 * Strictly separated from production response handling in apiClient.js.
 * Covers Safe, Suspicious, Phishing, Stage 2 status variants, Timeout, and API Error.
 */
import { PHISHORA_CONFIG } from "./config.js";

function verdictFromScore(score) {
  if (score >= PHISHORA_CONFIG.PHISHING_LOWER) return "Phishing";
  if (score >= PHISHORA_CONFIG.SAFE_UPPER) return "Suspicious";
  return "Safe";
}

export const DEMO_PRESETS = Object.freeze({
  safe: {
    url: "https://www.wikipedia.org/wiki/Main_Page",
    deep: "auto",
    kind: "safe",
  },
  suspicious: {
    url: "https://portal-billing-review.example-service.net/account/verify?session=demo",
    deep: "auto",
    kind: "suspicious",
  },
  phishing: {
    url: "http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login",
    deep: "always",
    kind: "phishing",
  },
  stage2_failed: {
    url: "https://unresponsive-portal-check.invalid/auth",
    deep: "always",
    kind: "stage2_failed",
  },
  timeout: {
    url: "https://slow-sandbox-timeout-demo.invalid/login",
    deep: "auto",
    kind: "timeout",
  },
  api_error: {
    url: "https://service-unavailable-demo.invalid/check",
    deep: "auto",
    kind: "api_error",
  },
});

export function buildDemoOutcome(normalizedUrl, deepMode = "auto", forcedScenario = null) {
  const lower = normalizedUrl.toLowerCase();

  let scenario = forcedScenario;
  if (!scenario) {
    if (lower.includes("timeout-demo")) {
      scenario = "timeout";
    } else if (lower.includes("service-unavailable-demo")) {
      scenario = "api_error";
    } else if (lower.includes("unresponsive-portal-check")) {
      scenario = "stage2_failed";
    } else if (
      lower.includes("paypal") ||
      lower.includes("secure-login") ||
      lower.includes("verify") ||
      lower.includes("phish") ||
      lower.endsWith(".tk/") ||
      lower.includes(".tk/")
    ) {
      scenario = lower.includes("portal-billing-review") ? "suspicious" : "phishing";
    } else if (
      lower.includes("login") ||
      lower.includes("account") ||
      lower.includes("billing") ||
      lower.includes("update")
    ) {
      scenario = "suspicious";
    } else {
      scenario = "safe";
    }
  }

  if (scenario === "timeout") {
    return {
      ok: false,
      errorKind: "timeout",
      errorTitle: "Demonstration Timeout State",
      errorMessage: "Simulated request exceeded the inspection time limit. In production D5.1 integration, Phishora retains any available Stage 1 signal cleanly without blocking.",
      url: normalizedUrl,
    };
  }

  if (scenario === "api_error") {
    return {
      ok: false,
      errorKind: "api_error",
      errorTitle: "Demonstration API Error State",
      errorMessage: "Simulated temporary analysis endpoint failure (HTTP 503). Verify inputs and retry scan, or inspect the error state design safely.",
      url: normalizedUrl,
    };
  }

  if (scenario === "safe") {
    const score = 12;
    const stage2Completed = deepMode === "always";
    return {
      ok: true,
      isDemo: true,
      url: normalizedUrl,
      score,
      verdict: verdictFromScore(score),
      stage1: {
        status: "completed",
        probabilityPct: 1.8,
        summary: "Stage 1 URL analysis completed with low phishing probability (demo placeholder).",
        indicators: [
          "Standard HTTPS scheme and established domain length.",
          "Zero deceptive brand subdomain or IP-literal obfuscation tokens.",
        ],
      },
      stage2: stage2Completed
        ? {
            status: "completed",
            statusLabel: "Completed",
            summary: "Demonstration webpage inspection completed passively with clean static markup.",
            indicators: [
              "Matched title metadata with primary domain.",
              "No cross-origin credential submission forms present.",
            ],
          }
        : {
            status: "not_performed",
            statusLabel: "Not performed",
            summary: "Skipped Stage 2 inspection because Stage 1 risk stayed below escalation threshold and depth was not set to Always.",
            indicators: [],
          },
      explanations: [
        { direction: "down", source: "demo · url driver", text: "Trusted structural path depth and absence of credential-harvesting keywords." },
        { direction: "down", source: "demo · url driver", text: "No misleading brand token detected inside subdomain segments." },
      ],
    };
  }

  if (scenario === "suspicious") {
    const score = 48;
    return {
      ok: true,
      isDemo: true,
      url: normalizedUrl,
      score,
      verdict: verdictFromScore(score),
      stage1: {
        status: "completed",
        probabilityPct: 44.5,
        summary: "Stage 1 flagged moderately elevated lexical tokens (demo placeholder).",
        indicators: [
          "Multi-token subdomain pattern containing billing/account terminology.",
          "Query string contains tracking/session parameter.",
        ],
      },
      stage2:
        deepMode === "never"
          ? {
              status: "not_performed",
              statusLabel: "Not performed",
              summary: "Stage 2 webpage inspection disabled by Address-Only scan option.",
              indicators: [],
            }
          : {
              status: "unavailable",
              statusLabel: "Unavailable",
              summary: "Demonstration scenario: Target page returned a challenge gate or incomplete content; Stage 2 DOM scoring is withheld.",
              indicators: [],
            },
      explanations: [
        { direction: "up", source: "demo · url driver", text: "Elevated hyphenation and account-review keywords increase phishing risk score." },
        { direction: "up", source: "demo · url driver", text: "Subdomain length exceeds baseline safe profile." },
        { direction: "down", source: "demo · url driver", text: "Standard HTTPS transport observed." },
      ],
    };
  }

  if (scenario === "stage2_failed") {
    const score = 52;
    return {
      ok: true,
      isDemo: true,
      url: normalizedUrl,
      score,
      verdict: verdictFromScore(score),
      stage1: {
        status: "completed",
        probabilityPct: 52.0,
        summary: "Stage 1 URL model estimated moderate risk before webpage fetch failure (demo placeholder).",
        indicators: [
          "Suspicious auth path phrasing on unverified hostname.",
        ],
      },
      stage2: {
        status: "failed",
        statusLabel: "Failed",
        summary: "Demonstration scenario: Webpage fetch failed safely before timeout. No DOM indicators fabricated; score preserves Stage 1 evidence.",
        indicators: [],
      },
      explanations: [
        { direction: "up", source: "demo · url driver", text: "Authentication path tokens on non-standard host." },
      ],
    };
  }

  // Phishing scenario
  const score = 91;
  return {
    ok: true,
    isDemo: true,
    url: normalizedUrl,
    score,
    verdict: verdictFromScore(score),
    stage1: {
      status: "completed",
      probabilityPct: 93.4,
      summary: "Stage 1 flagged high lexical impersonation probability (demo placeholder).",
      indicators: [
        "Brand keyword embedded inside deceptive multi-level subdomain.",
        "High-risk top-level domain paired with login script query string.",
      ],
    },
    stage2:
      deepMode === "never"
        ? {
            status: "not_performed",
            statusLabel: "Not performed",
            summary: "Stage 2 webpage inspection skipped under Address-Only scan selection.",
            indicators: [],
          }
        : {
            status: "completed",
            statusLabel: "Completed",
            summary: "Demonstration passive DOM inspection detected high-risk credential collection patterns.",
            indicators: [
              "Password input transmitted over insecure plain HTTP scheme.",
              "Form submission action targets external unassociated domain.",
              "Page brand title mismatches hosting domain.",
            ],
          },
    explanations: [
      { direction: "rule", source: "demo · inspection rule", text: "Credential form over insecure HTTP or targeting external domain (+rule impact)." },
      { direction: "up", source: "demo · url driver", text: "Impersonated brand name inside host subdomain strongly raises risk score." },
      { direction: "up", source: "demo · page driver", text: "Minimal benign page references paired with hidden form inputs." },
    ],
  };
}
