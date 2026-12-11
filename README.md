# Phishing Link & Lookalike Domain Detector

A lightweight, zero-dependency web application for inspecting suspicious URLs and full SMS/chat messages locally in the browser. Built with vanilla HTML, CSS, and JavaScript, it extracts embedded links from pasted text, breaks down domain structure, and scores behavioral smishing patterns without sending user data to external servers.

## Live Demo
Access the live scanner on desktop or mobile via GitHub Pages:  
`https://kinnocent597.github.io/phishing-link-detector/`

---

## Features

- **Full SMS & Chat Text Scanning:** Paste an entire suspicious SMS or message—the engine automatically extracts `http://`, `https://`, and bare domain links while analyzing the surrounding text.
- **4-Part URL Anatomy Breakdown:** Separates any detected link into **Protocol**, **Subdomain**, **True Core Domain** (handling multi-part suffixes like `.co.za` and `.co.uk`), and **Path & Query** so disguised hosts stand out immediately.
- **Structural URL Checks:** Flags unencrypted `http://` links, raw IPv4 addresses, `@` host-obscuring tricks, Punycode (`xn--`) homoglyph domains, deep subdomain chains, multi-hyphenated domains, and common link shorteners/redirects (`bit.ly`, `tinyurl.com`, `qrsu.io`, etc.).
- **Brand-Agnostic Smishing Heuristics:** Detects general social-engineering patterns rather than relying solely on static company names:
  - Urgency and account-suspension pressure
  - Call-to-action prompts (`verify`, `confirm`, `sign in`, `claim now`)
  - Monetary amounts paired with payment, fee, fine, or reward hooks
  - Delivery, banking, tax, and job-lure framing
  - Excessive ALL-CAPS, repeated punctuation, and mixed character obfuscation
- **Quick-Test Sample Chips & Scan History:** Includes one-click sample payloads (safe links, combosquatting, subdomain spoofing, Punycode homoglyphs, and courier smishing SMS) plus a local session history of recent scans.
- **100% Client-Side Privacy:** Runs entirely in your browser with zero backend dependencies or third-party tracking.

---

## Project Structure

```text
phishing-link-detector/
├── index.html   # Semantic dashboard layout, input form, preset chips, and results UI
├── style.css    # Responsive dark-mode styling for desktop and mobile browsers
├── app.js       # URL extraction, domain parsing, heuristic scoring, and DOM rendering
└── README.md    # Project documentation
