<div align="center">

# 🫧 Bubbble

### *Every link, wrapped safe before you click.*

**Bubbble** is a cross-platform security tool that wraps around any link before you open it — analysing its legitimacy in real time and creating a protective "bubble" around the destination, so you can visit any URL without exposing yourself to phishing, malware, or credential-harvesting attacks.

[![Python](https://img.shields.io/badge/backend-Python-blue.svg)](https://python.org)
[![TypeScript](https://img.shields.io/badge/extension-TypeScript-blue.svg)](https://typescriptlang.org)
[![Kotlin](https://img.shields.io/badge/android-Kotlin-purple.svg)](https://kotlinlang.org)
[![Swift](https://img.shields.io/badge/ios-Swift-orange.svg)](https://swift.org)
[![Status](https://img.shields.io/badge/status-active%20development-brightgreen.svg)]()

[What is Bubbble?](#what-is-bubbble) · [How It Works](#how-it-works) · [Platforms](#platforms) · [Quick Start](#quick-start) · [Roadmap](#roadmap)

</div>

---

## What is Bubbble?

Every day, people click links sent through WhatsApp, email, SMS, and social media without any way to verify where that link actually leads before it's too late. Shortened URLs hide their real destination. Lookalike domains mimic trusted brands. By the time a user realises something is wrong, the damage — a stolen credential, a malware download, a drained account — is already done.

**Bubbble inserts a verification layer between the click and the destination.**

Instead of opening directly, every link tapped through Bubbble is first analysed: domain reputation, redirect chains, SSL validity, known threat intelligence feeds, and pattern-matching against common phishing structures. If the link is safe, it opens normally inside a protective "bubble" — an isolated browsing context that contains the page until the user has had a chance to see Bubbble's verdict. If it's flagged, the user sees a clear warning before any content loads.

---

## How It Works

```
1. INTERCEPT   →  User taps/clicks a link in the browser extension,
                   Android app, or iOS app

2. ANALYSE     →  Backend service checks:
                   - Domain age and reputation
                   - Full redirect chain (no hidden hops)
                   - SSL certificate validity
                   - Known threat intelligence databases
                   - Structural similarity to known phishing patterns

3. VERDICT     →  Safe   → link opens normally inside the bubble
                   Risky  → warning shown with specific reasons
                   Unknown → cautious mode, user can proceed informed

4. BUBBLE      →  The destination loads in an isolated context,
                   preventing any malicious script from affecting
                   the user's existing session or stored data
```

---

## Platforms

Bubbble is built natively across every surface where people click links:

| Platform | Technology | Purpose |
|---|---|---|
| **Backend** | Python | Core link analysis engine, threat intelligence aggregation, API |
| **Browser Extension** | TypeScript | Intercepts clicks in Chrome/Firefox/Edge, shows inline verdicts |
| **Android** | Kotlin | Native app + share-sheet integration for links from any app |
| **iOS** | Swift | Native app + share-sheet integration via iOS share extension |

A link tapped in WhatsApp on Android routes through Bubbble's Android app via the share sheet. A link clicked in Gmail on desktop routes through the browser extension. Same backend, same verdict logic, every surface.

---

## Quick Start

### Backend

```bash
git clone https://github.com/merlynzawadi/Bubbble.git
cd Bubbble
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# Optional: configure GOOGLE_SAFE_BROWSING_API_KEY, VIRUSTOTAL_API_KEY,
# and REDIS_URL in the environment before starting the API.
uvicorn backend.app:app --reload
```

The API listens on `http://127.0.0.1:8000`. Check `GET /health` and submit
`POST /v1/scan` with `{"url":"https://example.com","sensitivity":"medium"}`.
Supported sensitivity values are `low`, `medium`, and `high`. If no configured
provider completes a check, the response verdict is `unknown` and `safe` is
`false`; an unavailable scan is not treated as a clean result.

The initial pipeline uses Safe Browsing, VirusTotal, and Redis-backed threat
feeds/blocklists when configured. Redirect following, TLS probing, and browser
previews are not enabled in the API yet; they need isolated outbound networking
before the service can safely fetch untrusted destinations. The API does not
yet provide authentication or rate limiting, so do not expose it directly to
the public internet.

### Browser Extension

```bash
cd Bubbble/extension
npm install
npm run build
```
Then load `extension/dist` as an unpacked extension in Chrome/Edge developer mode, or `extension/dist-firefox` in Firefox.

### Android

Open `Bubbble/android` in Android Studio, sync Gradle, and run on a device or emulator. Requires API level 26+.

### iOS

Open `Bubbble/ios/Bubbble.xcodeproj` in Xcode, configure your signing team, and build to a device or simulator. Requires iOS 15+.

---

## Why Bubbble Matters

Phishing remains one of the most effective attack vectors precisely because it doesn't rely on technical vulnerabilities — it relies on a human clicking before thinking. Most security tools operate at the network or email-filter level, catching threats before they reach the user's inbox. Bubbble operates at the moment of intent — the click itself — which is the layer closest to where the actual decision happens.

This positions Bubbble as a genuine security project, not just a utility. It closes the gap between detecting a threat and a user actually encountering one in the wild, regardless of which app or platform the link arrived through.

---

## Repository Structure

```
Bubbble/
├── backend/              # Python analysis engine and API
├── extension/            # TypeScript browser extension
├── android/              # Native Android app (Kotlin)
├── ios/Bubbble/           # Native iOS app (Swift)
├── PLAN.md               # Development roadmap
├── feasibility_report.md # Technical feasibility analysis
├── market_research.md    # Market and competitive research
└── README.md
```

See [PLAN.md](PLAN.md) for the full development roadmap, [feasibility_report.md](feasibility_report.md) for the technical feasibility analysis, and [market_research.md](market_research.md) for the competitive landscape.

---

## Roadmap

**Near-term**
- [ ] Core backend link analysis engine
- [ ] Browser extension MVP (Chrome)
- [ ] Threat intelligence feed integration
- [ ] Basic verdict UI across all platforms

**Medium-term**
- [ ] Android app with share-sheet integration
- [ ] iOS app with share extension
- [ ] Firefox and Edge extension parity
- [ ] Historical link verdict caching

**Long-term**
- [ ] Real-time collaborative threat reporting
- [ ] Enterprise deployment (team-wide link policies)
- [ ] API for third-party integration

---

## Contributing

```bash
git clone https://github.com/merlynzawadi/Bubbble.git
cd Bubbble
git checkout -b feature/your-feature-name
```

Each platform has its own dependency setup — see the Quick Start section for your target platform before contributing.

---

## License

License to be determined.

---

<div align="center">

Built by [Merlyn Zawadi](https://github.com/merlynzawadi) · Backend Engineer & Software Security Researcher

*Click with confidence.*

</div>
