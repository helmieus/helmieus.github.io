---
title: "Android Bug Bounty Zero to Hero — Part 0: The Resources I'm Actually Using"
date: 2026-08-06
categories: [Bug Bounty, Mobile Security]
tags: [android, bug bounty, mobile, roadmap, frida, owasp]
author: Mohamad Helmi
description: "Before touching a single real target, here's everything I collected to actually learn this properly instead of just vibing with random Medium articles."
---

# Part 0: The Resources I'm Actually Using

## Why this series exists

So I spent an entire night going down a rabbit hole trying to test a mobile app for bugs, and about three hours in I realized I was just randomly poking things without any actual methodology. Patched an APK, broke it, patched it again, broke it differently, got Windows Defender to nuke my own tools, fought with Frida for two hours over a version mismatch I didn't even know existed. All useful experience, but also just... chaotic.

So before I touch another real app, I'm doing this properly. Reading the actual guides, not just "10 tools every hacker needs" clickbait posts. This part is just the reading list — the actual methodology posts (env setup, recon, each vuln class) come after.

If you're starting from zero like I basically am on mobile (I've done web/CTF stuff, mobile is new-ish territory for me), bookmark this post first.

---

## The one guide that matters more than all the others

**[OWASP MASTG](https://mas.owasp.org/MASTG/)** (Mobile Application Security Testing Guide). This is basically the bible. It's free, it's community-maintained, and every single legit mobile pentest methodology traces back to it in some form.

The companion standard is **MASVS** (Mobile Application Security Verification Standard) — this is what defines *what* to test, and MASTG is *how* to test it. MASVS splits everything into categories, and honestly this became my mental checklist for structuring this whole series:

| Category | What it covers |
|---|---|
| MASVS-STORAGE | Local data — shared prefs, SQLite, keystore misuse, logs, caches |
| MASVS-CRYPTO | Crypto implementation, hardcoded keys, weak algos |
| MASVS-AUTH | Authentication, session handling, biometric bypass |
| MASVS-NETWORK | TLS config, cert pinning, network_security_config |
| MASVS-PLATFORM | IPC, WebViews, deep links, exported components |
| MASVS-CODE | Code quality, injection points, input validation |
| MASVS-RESILIENCE | Anti-tampering, root detection, obfuscation, anti-Frida |

There's also L1 vs L2 verification levels — L1 is baseline stuff every app should have, L2 is the paranoid defense-in-depth stuff you'd expect from banking/insurance apps. Good to know because it tells you where a program is likely to actually pay — a missing L2 control on a fintech app is a real finding, the same gap on a random game app is probably a won't-fix.

---

## Checklists I'm keeping open in a tab

- **[HackTricks Android Pentesting](https://hacktricks.wiki/en/mobile-pentesting/android-app-pentesting/index.html)** — less formal than MASTG, more "here's the actual command to run right now." Good for when I know *what* I want to test but forgot the exact syntax.
- **[Android-Pentesting-Checklist (Hrishikesh7665)](https://github.com/Hrishikesh7665/Android-Pentesting-Checklist)** — straightforward checklist format, good to tick through so I don't skip a category out of laziness.
- **[Android-Mobile-Pentesting-Roadmap (BugTracker-BH)](https://github.com/BugTracker-BH/Android-Mobile-Pentesting-Roadmap)** — structured zero-to-live-targets roadmap, closest thing to what this blog series is trying to be.

---

## Books (the ones that actually came up more than once)

I'm not buying all of these upfront, going library/PDF-legal-preview route where possible and actually committing to maybe 2 of these properly:

- **Android Hacker's Handbook** — Drake et al. Older but still the reference everyone cites. More on the vuln research / exploitation side than bug bounty specifically.
- **Hacking Android** — Imran & Kotipalli (Packt). Beginner-friendlier, covers rooting, static/dynamic analysis, and malware analysis basics.
- **Android Security Internals** — Nikolay Elenkov. This one's not a "how to hack" book, it's a "how Android actually works under the hood" book. Honestly probably the most useful one long-term because half my confusion tonight was not understanding *why* something behaved the way it did (looking at you, `android:exported` defaults and Frida's wait-for-attach behavior).

---

## Tools I already know I'll need (setup post is next)

Quick list before the deep dive — Part 1 goes through actually getting these working, including every dumb error I hit tonight:

- **jadx / apktool** — static decompilation
- **drozer** — IPC/attack surface enumeration, still maintained under WithSecure/ReversecLabs
- **Frida + objection** — dynamic instrumentation, SSL pinning bypass
- **Burp Suite / mitmproxy** — traffic interception
- **Ghidra** — native `.so` reverse engineering, for when the interesting stuff isn't in Java/Kotlin/Dart at all

---

## The mindset shift I need to make

Reading through YesWeHack's [Android recon guide](https://www.yeswehack.com/learn-bug-bounty/android-recon-bug-bounty-guide) and a few roadmap posts, the thing that stuck with me is this: **recon on mobile isn't "run one scanner and read the output."** It's static analysis → manifest/permission review → attack surface mapping → *then* dynamic testing → *then* backend API testing (because most mobile bugs these days aren't even "mobile bugs," they're API bugs that happen to be reachable from a mobile client).

That last point actually explains a lot of what went sideways for me tonight — I spent hours fighting the client-side hardening (SSL pinning, anti-Frida native code) when the actual juicy bugs on a modern app are more likely sitting on the backend API the app talks to, which doesn't care how the request was crafted as long as it's valid. Client-side hardening is a wall you sometimes have to get through, but it's not usually where the bug *is*.

Noting that down so future me doesn't repeat the mistake.

---

## What's next

- **Part 1** — Environment setup, and yes I'm going to document the Windows Defender saga because someone else will hit this too
- **Part 2** — Recon and attack surface mapping (static + drozer)
- **Part 3 onward** — one part per vuln class, following the MASVS categories roughly

Not promising a schedule on this one (see: every other post on this blog), but the notes are already half-written from tonight's mess, so it shouldn't take forever.
