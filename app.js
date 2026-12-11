const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const clearBtn = document.getElementById("clear-btn");
const presetChips = document.querySelectorAll(".chip");

const resultSection = document.getElementById("result");
const riskBadge = document.getElementById("risk-badge");
const riskScoreEl = document.getElementById("risk-score");
const riskMeterFill = document.getElementById("risk-meter-fill");

const anatomyProtocolEl = document.getElementById("anatomy-protocol");
const anatomySubdomainEl = document.getElementById("anatomy-subdomain");
const anatomyCoreEl = document.getElementById("anatomy-core");
const anatomyPathEl = document.getElementById("anatomy-path");

const findingsListEl = document.getElementById("findings-list");

const historySection = document.getElementById("history-section");
const historyListEl = document.getElementById("history-list");
const clearHistoryBtn = document.getElementById("clear-history-btn");

const recentScans = [];

const SECOND_LEVEL_SUFFIXES = new Set([
  "co.za",
  "org.za",
  "gov.za",
  "net.za",
  "co.uk",
  "org.uk",
  "com.au",
  "co.nz"
]);

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "ow.ly",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "rebrand.ly",
  "bl.ink",
  "qrsu.io"
]);

const PATTERNS = {
  urgency: /\b(urgent|urgently|immediately|final\s+notice|last\s+warning|expires?\s+(today|soon|in\s+\d+)|suspended|locked|deactivated|action\s+required|act\s+now|respond\s+now)\b/i,
  actionCall: /\b(click\s+(here|link|below)|tap\s+here|verify\s+(your\s+)?(account|identity|details|card)|confirm\s+(your\s+)?(account|payment|details)|log\s*in|sign\s*in|update\s+(your\s+)?(details|info|payment)|claim\s+(now|reward|prize))\b/i,
  moneyOrAmount: /(?:(?:R|ZAR|USD|\$|EUR|€|GBP|£)\s?\d[\d,\s]*(?:\.\d{1,2})?|\b\d+(?:[.,]\d+)?\s?(?:rand|rands|dollars?|usd|eur|gbp|k\b|million|billion))\b/i,
  paymentOrReward: /\b(settle|pay|fee|fees|fine|fines|charge|invoice|overdue|balance|debt|refund|cashback|bonus|prize|reward|won|winner|jackpot|loan|grant|airdrop|crypto|investment)\b/i,
  lureContext: /\b(parcel|package|shipment|delivery|deliver|courier|customs|tracking|bank|banking|card|pin|otp|password|account|tax|sars|revenue|employment|job\s+offer|interview|hr|police|warrant|court)\b/i
};

function extractUrlsFromText(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed) return [];

  const matches = trimmed.match(/https?:\/\/[^\s<>"']+/gi) || [];
  const cleaned = matches.map((u) => u.replace(/[),.;!?]+$/, ""));

  if (cleaned.length > 0) {
    return cleaned;
  }

  if (!/\s/.test(trimmed) && (trimmed.includes(".") || /^\d{1,3}(\.\d{1,3}){3}/.test(trimmed))) {
    return [`https://${trimmed.replace(/[),.;!?]+$/, "")}`];
  }

  const bareMatches = trimmed.match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>"']*)?/gi) || [];
  return bareMatches.map((d) => `https://${d.replace(/[),.;!?]+$/, "")}`);
}

function isIpv4Host(hostname) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

function extractDomainParts(hostname) {
  if (isIpv4Host(hostname)) {
    return {
      subdomain: "(none - IP)",
      coreName: hostname,
      registrableDomain: hostname
    };
  }

  const parts = hostname.split(".").filter(Boolean);
  if (parts.length < 2) {
    return {
      subdomain: "(none)",
      coreName: parts[0] || hostname,
      registrableDomain: hostname
    };
  }

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  let registrableCount = 2;
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    registrableCount = 3;
  }

  const registrableParts = parts.slice(-registrableCount);
  const subdomainParts = parts.slice(0, -registrableCount);

  return {
    subdomain: subdomainParts.length > 0 ? subdomainParts.join(".") : "(none)",
    coreName: registrableParts[0],
    registrableDomain: registrableParts.join(".")
  };
}

function scoreSingleUrl(urlStr) {
  let delta = 0;
  const reasons = [];
  let parsed;

  try {
    parsed = new URL(urlStr);
  } catch {
    return { delta: 25, reasons: ["Contains a malformed or unusual URL string."], parsed: null, domainParts: null };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || (!hostname.includes(".") && !isIpv4Host(hostname))) {
    return { delta: 20, reasons: ["URL host is incomplete or lacks a valid domain structure."], parsed, domainParts: null };
  }

  const domainParts = extractDomainParts(hostname);
  const labels = hostname.split(".").filter(Boolean);

  if (parsed.protocol !== "https:") {
    delta += 15;
    reasons.push(`Link uses ${parsed.protocol} instead of HTTPS.`);
  }

  if (isIpv4Host(hostname)) {
    delta += 35;
    reasons.push("Link points directly to a raw IP address instead of a named domain.");
  }

  if (parsed.username || parsed.password || urlStr.includes("@")) {
    delta += 35;
    reasons.push("Link includes '@', which can disguise the real host.");
  }

  if (SHORTENER_DOMAINS.has(hostname) || SHORTENER_DOMAINS.has(domainParts.registrableDomain)) {
    delta += 30;
    reasons.push(`Uses shortener/redirect domain "${domainParts.registrableDomain}" that masks the final destination.`);
  }

  if (labels.some((lbl) => lbl.startsWith("xn--"))) {
    delta += 40;
    reasons.push("Uses Punycode (xn--) encoding that can mimic lookalike characters.");
  }

  if (labels.length >= 4) {
    delta += 15;
    reasons.push(`Deep subdomain chain (${labels.length} dot-separated parts).`);
  }

  const hyphenCount = (domainParts.coreName.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    delta += 20;
    reasons.push(`Core domain "${domainParts.coreName}" uses multiple hyphens—common in spoofed/impersonation domains.`);
  }

  if (domainParts.coreName.length >= 20) {
    delta += 15;
    reasons.push(`Unusually long core domain name (${domainParts.coreName.length} characters).`);
  }

  return { delta, reasons, parsed, domainParts };
}

function scoreMessageText(text, urlsFoundCount) {
  let delta = 0;
  const reasons = [];

  const hasUrgency = PATTERNS.urgency.test(text);
  const hasAction = PATTERNS.actionCall.test(text);
  const hasAmount = PATTERNS.moneyOrAmount.test(text);
  const hasMoneyWord = PATTERNS.paymentOrReward.test(text);
  const hasLureContext = PATTERNS.lureContext.test(text);

  if (hasUrgency && hasAction) {
    delta += 25;
    reasons.push("Combines urgency/deadline pressure with a call to click, verify, or log in.");
  } else {
    if (hasUrgency) {
      delta += 15;
      reasons.push("Uses urgency or account-threat phrasing to rush a response.");
    }
    if (hasAction) {
      delta += 15;
      reasons.push("Prompts immediate action (clicking a link, verifying details, or signing in).");
    }
  }

  if (hasAmount && hasMoneyWord) {
    delta += 30;
    reasons.push("Mentions a specific monetary amount alongside a payment, fee, fine, or reward claim.");
  } else if (hasMoneyWord && urlsFoundCount > 0) {
    delta += 20;
    reasons.push("Pairs financial/payment/reward language with an external link.");
  } else if (hasAmount) {
    delta += 10;
    reasons.push("Contains a currency or numerical amount.");
  }

  if (hasLureContext && (hasAmount || hasMoneyWord || urlsFoundCount > 0)) {
    delta += 15;
    reasons.push("Frames message around a high-target scenario (delivery, banking, tax, job, or security) with a link or money hook.");
  }

  if (urlsFoundCount >= 2) {
    delta += 15;
    reasons.push(`Contains ${urlsFoundCount} links in one message.`);
  }

  const words = text.split(/\s+/).filter(Boolean);
  const allCapsWords = words.filter((w) => /^[A-Z]{3,}$/.test(w.replace(/[^A-Za-z]/g, "")));
  if (allCapsWords.length >= 3) {
    delta += 10;
    reasons.push("Uses heavy ALL-CAPS emphasis across multiple words.");
  }

  if (/[!?]{2,}/.test(text)) {
    delta += 10;
    reasons.push("Uses repeated punctuation (such as '!!' or '??') for emphasis.");
  }

  const obfuscatedTokens = words.filter((w) => {
    const clean = w.replace(/^https?:\/\/\S+/i, "");
    if (!clean || clean.length < 3 || clean.length > 14) return false;
    return /[a-z]/i.test(clean) && /[0-9@]/.test(clean) && !/^\d+[a-z]{1,3}$/i.test(clean);
  });
  if (obfuscatedTokens.length >= 2) {
    delta += 15;
    reasons.push("Contains mixed letter/number/symbol tokens that may mask keywords.");
  }

  return { delta, reasons };
}

function analyzeInput(rawInput) {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { error: "Please paste a URL or message to scan." };
  }

  const urls = extractUrlsFromText(trimmed);
  let score = 0;
  const findings = [];

  let primaryParsed = null;
  let primaryDomainParts = {
    subdomain: "-",
    coreName: "-",
    registrableDomain: "(no link found)"
  };

  if (urls.length > 0) {
    urls.forEach((u, index) => {
      const res = scoreSingleUrl(u);
      score += index === 0 ? res.delta : Math.round(res.delta * 0.6);
      res.reasons.forEach((r) => {
        findings.push(urls.length > 1 ? `[Link ${index + 1}] ${r}` : r);
      });
      if (index === 0) {
        primaryParsed = res.parsed;
        if (res.domainParts) {
          primaryDomainParts = res.domainParts;
        }
      }
    });
  } else {
    findings.push("No link found in message; evaluating text patterns only.");
  }

  const textRes = scoreMessageText(trimmed, urls.length);
  score += textRes.delta;
  findings.push(...textRes.reasons);

  score = Math.min(100, Math.max(0, score));

  let level = "Low Risk";
  if (score >= 55) {
    level = "High Risk";
  } else if (score >= 25) {
    level = "Suspicious";
  }

  const displayLabel = urls[0] || trimmed.slice(0, 60);

  return {
    error: null,
    displayLabel,
    level,
    score,
    parsed: primaryParsed,
    domainParts: primaryDomainParts,
    findings
  };
}

function renderHistory() {
  if (recentScans.length === 0) {
    historySection.classList.add("hidden");
    historyListEl.innerHTML = "";
    return;
  }

  historySection.classList.remove("hidden");
  historyListEl.innerHTML = "";

  for (const item of recentScans) {
    const li = document.createElement("li");
    li.style.display = "flex";
    li.style.justifyContent = "space-between";
    li.style.alignItems = "center";
    li.style.gap = "0.75rem";
    li.style.padding = "0.55rem 0";
    li.style.borderBottom = "1px solid #334155";
    li.style.fontSize = "0.88rem";

    const urlSpan = document.createElement("span");
    urlSpan.textContent = item.url;
    urlSpan.style.wordBreak = "break-all";
    urlSpan.style.color = "#e2e8f0";

    const metaSpan = document.createElement("span");
    metaSpan.textContent = `${item.level} (${item.score}/100)`;
    metaSpan.style.whiteSpace = "nowrap";
    metaSpan.style.fontWeight = "600";
    metaSpan.style.color = "#94a3b8";

    li.appendChild(urlSpan);
    li.appendChild(metaSpan);
    historyListEl.appendChild(li);
  }
}

function addToHistory(analysis) {
  const existingIndex = recentScans.findIndex((item) => item.url === analysis.displayLabel);
  if (existingIndex !== -1) {
    recentScans.splice(existingIndex, 1);
  }

  recentScans.unshift({
    url: analysis.displayLabel,
    level: analysis.level,
    score: analysis.score
  });

  if (recentScans.length > 5) {
    recentScans.pop();
  }

  renderHistory();
}

function renderResult(analysis) {
  resultSection.classList.remove("hidden");
  findingsListEl.innerHTML = "";

  if (analysis.error) {
    riskBadge.textContent = "Invalid Input";
    riskBadge.dataset.level = "High Risk";
    riskScoreEl.textContent = "Score: --";
    riskMeterFill.style.width = "0%";

    anatomyProtocolEl.textContent = "-";
    anatomySubdomainEl.textContent = "-";
    anatomyCoreEl.textContent = "-";
    anatomyPathEl.textContent = "-";

    const li = document.createElement("li");
    li.textContent = analysis.error;
    findingsListEl.appendChild(li);
    return;
  }

  riskBadge.textContent = analysis.level;
  riskBadge.dataset.level = analysis.level;
  riskScoreEl.textContent = `Score: ${analysis.score}/100`;

  riskMeterFill.style.width = `${analysis.score}%`;
  riskMeterFill.dataset.level = analysis.level;

  if (analysis.parsed) {
    anatomyProtocolEl.textContent = analysis.parsed.protocol;
    anatomySubdomainEl.textContent = analysis.domainParts.subdomain;
    anatomyCoreEl.textContent = analysis.domainParts.registrableDomain;
    anatomyPathEl.textContent = `${analysis.parsed.pathname || "/"}${analysis.parsed.search || ""}`;
  } else {
    anatomyProtocolEl.textContent = "(none)";
    anatomySubdomainEl.textContent = "(none)";
    anatomyCoreEl.textContent = "(no link)";
    anatomyPathEl.textContent = "(none)";
  }

  if (analysis.findings.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No high-risk structural or behavioral spam patterns detected.";
    findingsListEl.appendChild(li);
  } else {
    for (const item of analysis.findings) {
      const li = document.createElement("li");
      li.textContent = item;
      findingsListEl.appendChild(li);
    }
  }

  addToHistory(analysis);
}

function runScan(rawValue) {
  const analysis = analyzeInput(rawValue);
  renderResult(analysis);
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  runScan(urlInput.value);
});

clearBtn.addEventListener("click", () => {
  urlInput.value = "";
  resultSection.classList.add("hidden");
  urlInput.focus();
});

presetChips.forEach((chip) => {
  chip.addEventListener("click", () => {
    const sampleUrl = chip.dataset.url;
    urlInput.value = sampleUrl;
    runScan(sampleUrl);
  });
});

clearHistoryBtn.addEventListener("click", () => {
  recentScans.length = 0;
  renderHistory();
});