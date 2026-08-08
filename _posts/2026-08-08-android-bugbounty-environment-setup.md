---
title: "Android Bug Bounty Zero to Hero — Part 1: Environment Setup (and Everything That Broke)"
date: 2026-08-07
categories: [Bug Bounty, Mobile Security]
tags: [android, bug bounty, adb, burp, frida, drozer, windows]
author: Mohamad Helmi
description: "Setting up a mobile testing rig on Windows sounds simple until Defender starts quarantining your own tools mid-build."
---

# Part 1: Environment Setup (and Everything That Broke)

Part 0 was the reading list. This one's the actual setup — and I'm keeping every dumb mistake in here on purpose, because half of what took me hours tonight was stuff nobody warns you about in the "10 minute Frida setup" YouTube videos.

Quick context: I'm doing this on Windows, physical Android device over USB, non-rooted (deliberately — more on that later). If you're on Linux/Mac or have a rooted device, some of this won't apply to you, lucky you.

---

## 1. ADB — the foundation, and also the first thing that ruins your night

Everything downstream depends on a stable adb connection. Mine wasn't. USB kept dropping mid-command, randomly, no pattern I could find. Every time:

```
adb: error: failed to get feature set: no devices/emulators found
```

Fix is always the same drill:

```bash
adb kill-server
adb start-server
adb devices -l
```

If it comes back `unauthorized` instead of `device`, the phone needs you to physically tap "Allow" on the USB debugging prompt again — happens on reconnect sometimes even after you already allowed it once.

**Lesson for later:** anything you set up per-session (`adb reverse`, global proxy settings) gets wiped when the USB connection drops and reconnects — new transport ID, clean slate. I lost count of how many times I had to redo `adb reverse tcp:8080 tcp:8080` tonight because of this. If your proxy/Frida setup suddenly "stops working" for no reason, check `adb devices -l` first before assuming your tooling broke.

---

## 2. Burp / mitmproxy — getting traffic visibility

Two options, pick based on what you're doing:

- **Burp Suite** — better for manual poking, Repeater, and if you're already comfortable in it.
- **mitmproxy / mitmdump** — free, scriptable, lighter weight. I ended up using both in the same session for different things.

The setup is the same shape either way:

```bash
# tunnel the proxy port over USB (works even if phone's WiFi is a different network than your PC)
adb reverse tcp:8080 tcp:8080

# point the device at it
adb shell settings put global http_proxy 127.0.0.1:8080
```

`adb reverse` over USB instead of setting a WiFi proxy IP directly — this matters more than I expected. My test tablet was tethered to a mobile hotspot, completely different network from my laptop. WiFi-proxy-IP approach would've just failed silently. USB reverse tunnel doesn't care what network either device is on.

### Installing the CA cert is more annoying than it should be

Android 11+ blocks direct `file://` intents for CA cert installation — scoped storage strikes again. If you `adb shell am start -a android.intent.action.VIEW -d file:///sdcard/...` a `.crt` file at `CertInstaller`, you'll just get:

```
CertInstaller: FileNotFoundException: EACCES (Permission denied)
```

The working path is going through Settings' own document picker, which has proper SAF (Storage Access Framework) permissions:

```
Settings → Security → More security settings → Install a certificate → CA certificate
→ browse to Downloads → pick the .crt file
```

I automated getting to the Settings screen (`adb shell am start -a android.settings.SECURITY_SETTINGS`) but the actual file pick has to be done by hand. No way around it that I found.

Also — if you try to screenshot the cert-install screen (or any auth screen, same thing) to verify it worked, `adb shell screencap` will silently give you a blank/homescreen image instead of an error. Most apps (and system security screens) set `FLAG_SECURE` on sensitive windows specifically to block screenshots, including via adb. If your screenshot looks wrong, that's probably why — dump the UI hierarchy instead:

```bash
adb shell uiautomator dump /sdcard/ui.xml
adb pull /sdcard/ui.xml
```

Parse the XML for `text=` and `content-desc=` attributes to figure out what's actually on screen. Not as satisfying as a screenshot but it works around FLAG_SECURE.

---

## 3. Static analysis tools — jadx and apktool

Both do decompilation, different output:

- **jadx** — decompiles to (mostly) readable Java. Good for reading logic.
- **apktool** — decodes to smali + resources. You need this one if you're going to *modify and rebuild* the APK, since jadx's output isn't directly reassembleable.

Only reach for apktool's rebuild (`apktool b`) when you actually need to change something and reinstall. If you just want to read code, decompile once and leave it — rebuilding is where all the pain lives (see below).

### The APK-patching trap

If the app has SSL pinning or doesn't trust user-installed CAs, the "standard" fix is patching `network_security_config.xml` into the APK (tools like `apk-mitm` automate this) and reinstalling. Sounds simple. It is not always simple.

On a heavily obfuscated/hardened app, decompiling and rebuilding through apktool can genuinely corrupt the app in ways that only show up at runtime, not at build time. I hit two separate flavors of this on the same app in one night:

**Fake resource files.** Some apps deliberately ship corrupted-looking files (extension `.png`, content isn't actually a PNG) as anti-decompilation chaff. `aapt2` refuses to recompile the resource table when it hits these — build just dies with `failed to read PNG signature`. Fix: find every offending file and overwrite it with a real minimal PNG before rebuilding.

```python
import glob
png_magic = b'\x89PNG\r\n\x1a\n'
stub = bytes.fromhex('89504e470d0a1a0a...')  # any valid 1x1 PNG works

for path in glob.glob('decode/res/**/*.png', recursive=True):
    with open(path, 'rb') as f:
        head = f.read(8)
    if head != png_magic:
        with open(path, 'wb') as f:
            f.write(stub)
```

Found 148 of these on one app. Not a typo.

**Custom LayoutParams attributes breaking silently.** This one was worse because the *build succeeded* — it only broke at runtime, on one specific screen, with a caught (not fatal) exception:

```
InflateException: Binary XML file line #5 in ...:layout/gf: no LayoutParams in layout_left|layout_right|layout_centerX|layout_width
```

Custom `ViewGroup`s with their own custom layout attributes can get their resource-ID mapping scrambled across a full decompile→recompile cycle. There isn't a clean universal fix for this beyond knowing it can happen — if a specific screen renders blank after repackaging and nothing crashes, check logcat for `InflateException` on that exact screen before assuming your patch broke something else.

**Takeaway:** don't touch resources unless you have to. If you only need Frida (not a network config patch), there's a `--skip-resources` flag on `objection patchapk` that avoids the whole resource-recompile step entirely — smali gets patched, resources stay 100% original. Way safer if it fits your use case.

---

## 4. drozer — IPC attack surface enumeration

Drozer's had a rough few years (project changed hands, old mwr/FSecureLabs builds needed Python 2), but there's an actively maintained fork now under WithSecureLabs/ReversecLabs that supports Python 3:

```bash
pip install drozer
```

Gotcha: the pip package (at least the version I got) is missing the agent APK template needed for `drozer agent build` — it errors with a cryptic `expected str, bytes or os.PathLike object, not NoneType`. Don't waste time trying to build it locally. Just grab the prebuilt agent from the drozer-agent repo's releases:

```
https://github.com/ReversecLabs/drozer-agent/releases
```

Install it, open the app, flip the **Embedded Server** toggle to ON (it resets to OFF every time the app process restarts — check this first if `drozer console connect` refuses to connect), forward the port, connect:

```bash
adb forward tcp:31415 tcp:31415
drozer console connect --command "run app.package.attacksurface <package>"
```

One more thing worth flagging: I had a case where drozer reported `0 activities exported` on an app that very clearly had an exported launcher activity (confirmed by manually reading the manifest's `android:exported` flag). Don't take drozer's attack-surface output as gospel — cross-check anything that looks off against the actual manifest, `aapt dump xmltree AndroidManifest.xml` is fast enough to sanity check.

---

## 5. Frida + objection — dynamic instrumentation

This is where I lost the most time tonight, so buckle up.

### No root? You need the gadget, not frida-server

`frida-server` needs root. If you're not rooting the device (I wasn't — more on that decision below), your only path to Frida is embedding `frida-gadget.so` directly into the APK and having the app load it itself. `objection patchapk` automates this:

```bash
objection patchapk -s target.apk -a arm64-v8a
```

### Gotcha #1 — the app just freezes after install, forever

Launched the patched app, it sat on the splash screen indefinitely. Zero CPU usage — not slow, not crashing, just completely idle. Turns out this is **expected default behavior**, not a bug: frida-gadget's default config is `"on_load": "wait"` — the app deliberately pauses at the `loadLibrary()` call until an actual Frida client attaches a session. Running `frida-ps` (which only *lists* processes) doesn't count as an attach and won't release the pause. You need a real attach:

```bash
frida -H 127.0.0.1:27042 Gadget
```

The moment that connects, the app resumes like nothing happened. Wasted a good chunk of time convincing myself this was some sophisticated anti-instrumentation defense before realizing it was just... the documented default.

### Gotcha #2 — `frida` CLI is interactive, don't background it

If you run `frida -H ... Gadget -l script.js` inside a background/non-interactive shell, stdin hits EOF immediately, the REPL interprets that as "user quit," and the session detaches right after loading — which un-hooks everything and can re-trigger the wait-for-attach freeze. If you need a persistent session (for anything running unattended), use the Python bindings instead of the CLI:

```python
import frida, time

device = frida.get_device_manager().add_remote_device('127.0.0.1:27042')
session = device.attach('Gadget')
script = session.create_script(open('script.js').read())
script.load()

while True:
    time.sleep(5)  # keep the process alive so the session stays attached
```

### Gotcha #3 — version mismatch between client and gadget

`objection patchapk` grabs the *latest* gadget release by default. If your local `pip install frida-tools` is even one minor version behind, you can get bizarre failures like the Java bridge just not existing:

```
ReferenceError: 'Java' is not defined
```

Confirmed `libart.so` was loaded, process was fully alive, hundreds of threads — Java bridge still refused to initialize. Cost me way too long before I checked versions:

```bash
frida --version                              # client
python -c "import frida; print(frida.__version__)"
```

Match them (`pip install --upgrade frida frida-tools`, or pin the gadget version with `objection patchapk -V <version>`) before you assume something deeper is wrong.

---

## 6. Windows Defender will actively sabotage you

Didn't expect to need a whole section on antivirus, but here we are. Windows Defender kept silently killing my `apktool`/`java` build processes mid-rebuild — no error dialog, no explanation, background task just reports `killed`. Checked Defender's detection history:

```powershell
Get-MpThreatDetection | Select-Object -First 10 | Format-List
```

Confirmed: it was quarantining drozer's own Python modules (flagged as generic exploit-pattern heuristics) and almost certainly doing the same to the freshly-built APK the moment `frida-gadget.so` — a legitimately common malware-hooking-framework signature — got written into it.

Fix, if you're comfortable with the tradeoff (this genuinely does reduce your AV coverage, be deliberate about scope):

```powershell
# needs an elevated (Admin) PowerShell
Add-MpPreference -ExclusionPath "C:\path\to\your\project\folder"
```

Scope it to your specific working directory. Skip excluding entire system folders like `%TEMP%` or whole processes like `java.exe`/`python.exe` system-wide — that's a much bigger attack surface reduction than the actual problem needs, and I'd already recommended that overly-broad version to myself once before catching it.

---

## 7. Ghidra — when the interesting stuff is in native code, not Java

Some apps push the sensitive logic (anti-tampering, custom crypto, anti-debug) into native `.so` libraries specifically because it's slower to reverse than smali/Java. When you hit a library full of `ptrace`, `fork`, `readlink`, `popen` imports and zero interesting strings, that's your anti-tampering module — worth pulling into Ghidra even for a quick look.

Headless mode is what you want for anything scriptable (no GUI available, or you want to batch-process without clicking through the UI):

```
support/analyzeHeadless.bat <project-dir> <project-name> -import target.so -postScript MyScript.java -deleteProject
```

Two gotchas that cost me time:

- **JDK version.** Ghidra 12 needs JDK 21+. I had JDK 17 already set as `JAVA_HOME` from other tooling — Ghidra just refuses to start with a vague version warning. Point `JAVA_HOME` at a 21+ install specifically for this.
- **Python scripting changed.** Older Ghidra used a bundled Jython interpreter for `.py` scripts. Ghidra 12 requires the separate **PyGhidra** setup for that — trying to run a plain `.py` postScript headlessly just errors with `Ghidra was not started with PyGhidra`. Easiest workaround: write the script in Java instead (`GhidraScript` subclass, compiled on the fly by the headless analyzer) — no extra setup needed, works immediately.

---

## The root question I keep coming back to

I deliberately didn't root the test device for this round, mainly because Knox trips permanently on Samsung the moment you unlock the bootloader — full data wipe, and features like Samsung Pay stay disabled forever even if you re-lock it after. That's a real cost, not a "just root it" decision.

Non-root gets you surprisingly far — Frida gadget injection, drozer, full static analysis, proxying and cert trust via APK patching. Where it stops working cleanly is anything requiring `frida-server`'s full capabilities or genuine root-level filesystem access. If a target's native-layer anti-tampering is resolving syscalls dynamically via its own `dlsym` wrapper specifically to dodge static analysis (saw exactly this tonight — zero static cross-references to `ptrace` despite it being a linked import), non-root dynamic tracing hits a wall pretty fast. That's a rooted-device-with-Magisk problem, not a "better Frida script" problem.

Filing that away as a real decision point for a future post, not solving it here.

---

## What's next

Environment's finally stable. Part 2 is recon — actually mapping attack surface with all this tooling before touching a single exploit.
