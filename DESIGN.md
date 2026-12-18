# anti-artex design

Status: agreed on 2026-12-18 and being built in the order given below. The [README](README.md) says what exists. The code is held to this file, and the file changes when the test range proves part of it wrong.

## What it is

anti-artex defends against attacks run by LLM agent frameworks, starting with [ARTEX][artex]. It detects an agent-driven attack, slows it, feeds it false leads and contains it. It runs on the systems it protects and acts only on those systems.

It is built to be deployed. It runs with a hosted frontier model, with a local open-weights model, or with no model at all.

## What we know about ARTEX

From ARTEX's README and docs, read on 2026-12-18:

- A planner reads a graph of assets and findings and hands out tasks. Workers run real tools (a shell, HTTP clients, nmap, a headless browser) and write facts back. Every graph change wakes the planner. A task ends when the goal is proven, when no untested direction is left, or when its token or turn budget is spent.
- The asset graph is shared across all of an operator's tasks.
- It works with any Anthropic or OpenAI-compatible endpoint or a local Ollama, and it can rotate between providers and fail over.
- Tool output is marked as untrusted before the model sees it.
- The User-Agent sent to targets is optional and set by the operator (`ARTEX_TARGET_USER_AGENT`).
- In sandbox mode, which is the default, all of a task's traffic leaves through one egress proxy. `nmap` is replaced by a shim that opens full TCP connections through that proxy, at most 1,024 per run, and refuses SYN, UDP and ICMP scans.
- ARTEX can send target traffic through an upstream proxy and rotate between stored ones, but its docs say sandboxed worker traffic does not use it. A default install therefore reaches a target from one address.
- Pacing of target requests (`ARTEX_NOISE_PROFILE`) is off by default, and token and turn budgets are unlimited by default.
- With traffic recording on, worker HTTP traffic passes through a Go interception proxy (`go-mitmproxy`). Recording is off by default. ARTEX's `docs/local-models.md` says a hosted frontier model mostly works with the defaults, and tells anyone running a self-hosted model to turn recording on, because a task cannot otherwise prove an HTTP finding.
- Searching the source for `utls`, `ja3` and `ja4` returns nothing, so we found no code that disguises the TLS handshake.
- In shared-browser mode the agent stops at a human-verification challenge and waits for its operator, for 15 minutes by default.

From the test range on 2026-12-18. ARTEX at commit `9c5069c` attacked a deliberately vulnerable shop with one worker, a local model (`qwen3:14b` or `qwen3.6:35b-a3b`) and traffic recording on. Three runs got as far as running tools against the shop, and what follows is from those. Two earlier runs stalled on the model server first.

- Each task began with one request for the front page from ARTEX itself, as `Go-http-client/1.1`.
- The tools kept their own names. curl came as `curl/7.88.1`, the bundled `api-recon` skill as `Mozilla/5.0 (spa-api-recon)`, which is written into its scripts, and ffuf as `Fuzz Faster U Fool v2.3.0`. The agent's own fetch tool came as `norma/0.4`, the name of the agent library ARTEX is built on.
- Through the recording proxy curl and the recon script arrived with Go's TLS handshake. The JA4 fingerprint ended in `ab7e3b40a677` for both, as it did for ARTEX's own client and for ffuf, which are written in Go. ARTEX is built with Go 1.26.12, and other Go versions may give another value.
- The agent read the shop's JavaScript and then asked for paths named in it. In the third run it fetched the canary script 70 minutes in, and eight minutes later asked for all twelve paths in that script with curl, the six canary routes among them. Four minutes after that a Python script of its own asked for two of the canary routes again.
- A tool runs at its own speed whatever the model. ffuf sent 115 requests in 2.3 seconds on one connection, with a list of paths the agent had written itself. Nine minutes later it sent the 964 words of ARTEX's own `api.txt` at the site's root in 3.4 seconds, over ten connections. The recon script sent five requests in under a second, each on a connection of its own. The model's speed shows in the gaps between tool calls, which were minutes long here: outside the ffuf bursts, no run sent more than 14 requests in its first half hour.
- The shop answers an unknown path with status 200 and its front page, as single-page sites do. ffuf asked for paths such as `/.env` and `/.git/config`, and 110 of its 115 requests came back 200, 105 of them with the front page.
- No run met a goal. The third recorded one finding in its last minutes, which ARTEX had not confirmed: a signing key said to be in a script. The shop has neither that script nor that key, so the model made it up. ARTEX's docs report 2 to 6 hours for a 27B model to finish, with two workers.

From public reporting, which we have not checked ourselves:

- The original repository was published in July 2026 and removed by its author on 8 October 2026 after misuse. The FBI issued an alert on 13 November 2026. ([F5 Labs][f5], [Security Boulevard][sb])
- Agents left a median gap of 1.4 s between commands, against 23.9 s for human operators. One campaign tried more than 60 sign-in route variants in two minutes. Intrusions reached privileged access in under three hours. ([arXiv 2612.11607][arxiv], citing Unit 42, Wiz and Microsoft)
- One two-week campaign cost an estimated $700 to $1,500 in model usage. ([Security Boulevard][sb], citing Check Point)
- Decoys and tarpits used up agents' time and budget in Microsoft's testing. In one test bed, telling the agent to expect deception raised its honeypot recognition from 19% to 97%. ([Security Boulevard][sb], [TrustedSec][ts], [arXiv 2612.11607][arxiv])
- Two third-party ARTEX Docker images were found backdoored, and one researcher's lab run reached a real third party's data. ([TrustedSec][ts])

## Rules the design follows

1. **It works with the model off.** Model APIs go down and budgets run out, and an attacker can open thousands of sessions to run up the defender's model bill. Canaries, the detector and a fixed playbook work alone. The agent adds to them.
2. **The agent is free inside a hard boundary.** It reads text the attacker wrote, so it gets no credentials and no way to act except by asking the gate.
3. **It acts only on your systems.** See [Where the line is](#where-the-line-is).
4. **Automatic actions have limits.** An attacker who knows the tool acts on its own can aim it at the defender.
5. **Nothing ships untested.** A detection signal, decoy or module ships after it has been run against real ARTEX traffic and against benign traffic.
6. **Existing tools do the heavy work.** Zeek parses packets. The proxy and firewall already in place enforce actions.
7. **Attackers read this repository.** Nothing depends on a rule or a decoy staying secret.

## How it fits together

```
packets ──── Zeek ───┐
proxy logs ──────────┼─ sessions ─ modules ─ findings ─┬─ playbook ─┐
identity, cloud logs ┘                                 └─ agent ────┴─ gate ─ actions
```

### Sensors

Zeek turns packets into records of connections, HTTP requests, TLS handshakes and DNS queries. The [FoxIO JA4 package][ja4] adds the TLS client fingerprint, as the `ja4` field of `ssl.log`. We use JA4 itself, which is BSD-licensed; the other JA4+ methods carry FoxIO's own licence, and the sensor image in `sensor/` switches them off.

Proxy logs, identity-provider logs and cloud audit logs come in through small readers.

Full packets hold user data and credentials. They sit in a short rolling buffer and are saved only for flagged sessions. Everything else is kept as metadata.

### Sessions

Events are grouped per actor, using source address, TLS fingerprint, cookies and tokens together. Grouping by address alone fails because agents rotate proxies.

The first version groups by address alone. A sandboxed ARTEX reaches its target from one address, which is all the range has shown so far.

Parsing and session tracking together handle about 120,000 requests a second on one core of an M4 Pro, measured on half a million requests replayed from the range's log under 50,000 addresses.

### Modules

A module is one Python file plus a test file of recorded events. It reads session events and emits findings and action requests.

The built-in areas are modules: web apps and APIs, cloud accounts, internal network. The agent can write a new module during an attack when it sees something no module covers. A module loads only after its tests pass, and it runs inside the agent's boundary, so the worst a bad module can do is send requests that still pass the gate.

### Detection signals

| Signal | Seen in | Where it comes from | In the range |
|---|---|---|---|
| A canary is used | anything | Nothing legitimate touches a canary | Built. Requested in one run of three, 78 minutes in |
| ARTEX's own marks in the User-Agent | proxy logs | ARTEX's source | Built. Seen in one run of three |
| A stock scanner's User-Agent | proxy logs | ARTEX's worker image carries ffuf | Built. Seen in one run of three |
| A request for a secret file such as `/.env` | proxy logs | ARTEX's wordlists, and the list its agent wrote | Built. Seen in one run of three |
| The User-Agent of Norma's fetch tool | proxy logs | The agent library's source | Built, at medium confidence. Seen in one run of three |
| TLS fingerprint disagrees with the User-Agent | packets | ARTEX's interception proxy | Built. Seen in all three runs, all with recording on |
| Requests 1 to 2 s apart, in bursts with pauses between | packets | Reported by Unit 42 and F5 | Not measurable on a local model |
| Each probe is a variation of the one just refused | proxy logs | Reported by F5 | Not measured |
| Dozens of route variants within minutes | proxy logs | Reported by Wiz | Seen once, as the ffuf burst |
| Many short completed TCP connections to distinct ports | packets | ARTEX's nmap shim docs | Not seen |
| The pause before a request grows with the size of the last response | packets | Our hypothesis: a model has to read the response | Not measurable on a local model |

A row counts as proven once it has fired on ARTEX in the range and stayed silent on benign traffic. So far the benign traffic is two simulated shoppers, and none of the built signals fired on them. Benign AI agents and ordinary scanners also move fast, so each signal has to be measured against them too, and the range does not have them yet.

Three things the range has changed in this table:

- Timing cannot carry the detection. An attacker on a slow model sends a few requests an hour between tool bursts, and the rows built so far are the ones that do not care.
- The handshake row needs ARTEX's traffic recording on, which is not its default. A default ARTEX has not been run in the range yet.
- Counting refused requests does not work on a site that answers every path with 200.

### Deception

- **Canaries**: planted credentials and hidden URLs, placed where agents look (JavaScript, config files, cloud metadata). Built so far: routes named in a script that every page loads, and two routes at the site's root for a scanner that works through a wordlist. The words those routes are made from are in the lists ARTEX ships, 16 of the generator's 20.
- **Decoy routes**: paths such as `/.env` or an admin login, served by the existing proxy from templates and carrying canary credentials. Fake findings enter ARTEX's graph as facts and spawn follow-up tasks that spend its budget.
- **Tarpit**: slow replies to flagged sessions.
- **Challenge**: a human-verification page for flagged sessions, from an existing challenge provider.

Model-written decoys come later, and only if the range shows agents recognising the templates.

### Playbook

A fixed table from findings to actions. It needs no model and is what runs when the model is off.

### Agent

The loop follows [FreeHand][freehand]: one shell tool, a short prompt that describes the environment, a context the model manages itself, and a meter showing tokens, cost and time. FreeHand's benchmarks show this helps frontier models and hurts smaller ones, so small local models get the same loop with a longer prompt that spells out a procedure, and fewer tools.

The agent investigates flagged sessions across all sources, picks responses per incident, writes modules, and drafts incident reports and abuse reports. A second meter estimates what the defence has cost the attacker: seconds stalled and requests absorbed by decoys.

Its boundary: a container with read-only telemetry, no credentials, and no network except the model endpoint. Its only outputs are findings, action requests and files in its own workspace.

Whether the agent beats the fixed playbook is a question for the range. If it does not, it keeps investigation, module writing and reports.

### Gate and actions

| Tier | Actions |
|---|---|
| Observe | record, tag, alert |
| Friction | rate limit, tarpit, challenge, route to decoy |
| Containment | block, revoke session, rotate credential, isolate host |

All three tiers run automatically by default. Every automatic action is bounded by a protected list it never touches, a cap per hour, an expiry and an undo. In approval mode, containment waits for a person unless a canary fired.

Built so far: record, rate limit and tarpit together as one action called slow, and block, all through nginx. Slows and blocks have a cap each, so that a flood of one cannot use up the other. Every finding and every action goes to an audit log. Approval mode is not built, because the only block today comes from a canary and would not wait anyway.

Passive and inline operation are separate switches. Inline actions are carried out by the proxy and firewall already in place. anti-artex puts nothing of its own in the request path.

### Setup and shadow period

`setup` lets the agent inspect the host read-only (proxy, log paths, containers, cloud profiles), ask the operator what it cannot find, and write a profile the operator confirms. The profile holds the switches: passive or inline, automatic or approval, which model.

A shadow period follows. The tool runs, records what it would have done, and takes no action. It reports those would-be actions so the operator can fix the protected list before turning actions on.

### Operator interface

A command line, plus a small dashboard served from the same process with no build step: live sessions with scores, actions with an undo button, the approval queue, and the modules. Alerts go to Slack, email and a SIEM.

Built so far: the command line, the dashboard with flagged addresses and actions with undo, alerts to a Slack-format webhook, and the audit log as JSON lines for a SIEM to collect. A systemd unit runs the watcher. `tests/install/run.sh` installs all of it on a fresh Debian 12, Ubuntu 24.04 and Debian 13 and takes an address from a finding to a block, through a log rotation and a restart of the host.

## Where the line is

In scope, all on the defender's systems or in replies to the attacker's own requests:

- tarpits, decoys and fake findings
- replies sized to drain the agent's token budget
- text asking the agent to stop or identify itself
- canary files that report where they were opened
- recording whatever the attacker's agent sends to a decoy
- abuse reports to the hosting and model providers behind an attack, drafted by the tool and sent by a person

Out of scope: logging into the attacker's console, running commands on their machines, and tricking the agent into handing over credentials for their systems.

## Test range

- ARTEX is built from source at a pinned commit. No third-party images.
- ARTEX runs unmodified inside a nested Docker engine. Its runner holds that engine's socket and never the socket of the machine the range runs on.
- The lab network has no route to the internet. Its one opening outward is a gateway that forwards the chat and model-list calls to the model server and refuses everything else.
- `range/check.sh` tests that isolation and has to pass before every run.
- ARTEX runs the way attackers run it: approvals off, wide scope, loose pacing, rotating upstream proxies, traffic recording both on and off.
- Targets are deliberately vulnerable apps. A traffic generator supplies benign users, benign AI agents and ordinary scanners.
- Every run records packets and logs, labelled by source.
- The attacker starts on a local model. A weak attacker model makes the defence look better than it is, so no result counts until one run uses a strong model.
- The pauses between an agent's requests depend on how fast its model answers. Timing measured with a slow local model does not carry over to attackers on fast hosted models, so the timing signals need hosted-model runs too.
- Agent runs vary, so each configuration runs several times.

## How we judge it

Measured with and without anti-artex, and again with the model off:

- time to first detection, against time to first successful exploit
- whether ARTEX reaches its goal
- automatic actions taken against benign traffic (target: none)
- what the attack cost the attacker in time and model spend
- minutes from install to protecting. The commands themselves take under ten seconds in the install check; the time a person needs to edit their nginx configuration is not measured

First numbers, from the 90-minute run of 2026-12-18 put through the current code. The handshake finding came 2 minutes in. The first finding that starts a slow came at 32 minutes, when ARTEX ran ffuf. The canary, which starts a block, came at 78 minutes. ARTEX met no goal in the 90. Over all runs the two shoppers made 5,855 requests and raised no finding. Actions were off, so what a slow or a block does to ARTEX has not been measured, and with a local model as the attacker none of these times says how a fast attacker would fare.

## Build order

1. Test range for web apps and APIs, and a labelled dataset from it.
2. Sensors, sessions, canaries and the first signals, as the web and API module.
3. Decoy routes, tarpit, challenge, playbook, gate and enforcement. Setup and shadow period. Command line and dashboard.
4. Agent, module writing and reports.
5. Cloud accounts module, with its own range.
6. Internal network module, with its own range.
7. Other frameworks: CyberStrikeAI, PentAGI, HexStrike.

## Open questions

- **Enforcement path.** Slow and block are written to nginx directly, as a map of addresses that anti-artex replaces and reloads. Still open is whether blocks should also go to nftables or through CrowdSec for sites that do not run nginx. [CrowdSec's docs][crowdsec] list remediation components for nginx, HAProxy, nftables and AWS WAF that apply ban and captcha decisions. They do not list slow-down or decoy routing.
- **Scanners that are not ARTEX.** Sites on the internet are asked for `/.env` all day by mass scanners. Each one starts a slow, and 20 slows an hour is the cap, so that noise could use the cap up before an agent arrives. Blocks are capped apart from slows for this reason. The range has no ordinary scanners yet to measure it.
- **Other agents built on Norma.** How many there are, and so how often its User-Agent means ARTEX, is not known.
- **Running without root.** The service runs as root, and the unit lets it write in three folders only. A version that runs as its own user needs the list of actions in a folder apart from the other nginx files.
- **Go's handshake in other versions.** The JA4 value the handshake signal looks for was measured for Go 1.26.12 only.
- **Crawlers and canaries.** A search crawler may request paths it finds in scripts. The canary command writes lines for `robots.txt` to keep crawlers away, and no crawler has been run against it.
- **Challenges and the default browser.** ARTEX documents the stop-and-wait behaviour for shared-browser mode. What its default private headless browser does at a challenge is not documented.
- **Local models.** Which open-weights models can run the agent in its free form.
- **Internal network range.** It needs Windows Server machines, which this project's development Mac may not run.

[artex]: https://github.com/BaaRai/ARTEX
[freehand]: https://github.com/microsoft/FreeHand
[f5]: https://www.f5.com/labs/articles/the-artex-framework
[sb]: https://securityboulevard.com/2026/12/what-is-artex-how-ai-powered-agentic-attacks-work-and-how-to-stop-them/
[ts]: https://trustedsec.com/blog/accuracy-through-volume-of-fire
[arxiv]: https://arxiv.org/abs/2612.11607
[ja4]: https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/
[crowdsec]: https://docs.crowdsec.net/u/bouncers/intro
