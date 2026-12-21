<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hlin-dark.svg">
  <img src="assets/hlin.svg" alt="An elm tree" width="96">
</picture>

# Hlín

Hlín is a defence against attacks run by LLM agent frameworks, starting with [ARTEX](https://github.com/BaaRai/ARTEX). The aim is to detect an agent-driven attack, slow it, feed it false leads and contain it, acting only on the systems it protects.

The name is from Norse mythology. In the Prose Edda, [Hlín](https://en.wikipedia.org/wiki/Hl%C3%ADn) "is given the function of protecting people whom Frigg wishes to save from some danger". The command is `hlin`.

The design is in [DESIGN.md](DESIGN.md). It is being built in the order given there, and this is what exists so far:

- A [test range](range/README.md) where ARTEX attacks a vulnerable shop on a sealed network, beside benign shoppers and an uptime monitor, while every packet and request is recorded.
- A [sensor](sensor/README.md): Zeek with JA4 TLS fingerprints.
- Detection that follows the proxy's access log and the sensor's TLS and connection logs as they are written.
- A first response through nginx: slow an address or block it, and refuse the TLS client of an attacker who changes address, inside fixed bounds. A block can go to the machine's firewall as well, through nftables.
- A dashboard that shows the flagged addresses, the actions with an undo button, what the agent did and the modules, and alerts to a webhook.
- An [agent](#the-agent): a model in a free loop with one shell tool, after [FreeHand](https://github.com/microsoft/FreeHand), that looks into the addresses the rules flag and cannot settle, and asks for a slow or a block inside the same bounds.
- [Modules](#modules): checks in files, written by you or left by the agent, that the watcher runs in the agent's sandbox on what each address sends.

The agent is the centre of the design, and the rest is fixed rules that it stands on. They are what runs when no model can be reached. An attacker who reads this repository can dress its requests to get past them: with a browser's name and a browser's headers on every request, the rules act in 6 of the 25 recorded runs, where they acted in 17 as recorded ([Replays and other logs](#replays-and-other-logs)). That is the case the agent is for. Three of its jobs are built: it looks into addresses, it can leave a new check, a [module](#modules), for an attack the rules did not see, and it drafts the file in which you tell it about your site. [The agent](#the-agent) says what each did in the range and where it went wrong. The modules it wrote there each fit the one attack in front of it.

## Install

From a clone of this repository, as root:

```bash
python3 -m venv /opt/hlin
/opt/hlin/bin/pip install .
ln -s /opt/hlin/bin/hlin /usr/local/bin/
```

That gives you the `hlin` command used below. The virtual environment is there because Debian and Ubuntu refuse a `pip install` into the system's Python. On Debian and Ubuntu, `python3 -m venv` needs the `python3-venv` package.

Hlín needs Python 3.9 or later and uses only the standard library. pip fetches setuptools to build it. Without installing, `python3 -m hlin` from the clone runs every command but `setup`, which writes a service and needs the installed command for it.

## Try it on the logs you have

Before anything is set up, `report` reads the access log your nginx or Apache already writes, in the "combined" format, and lists the addresses Hlín would have raised a finding for:

```bash
hlin report --access-log /var/log/nginx/access.log.2.gz /var/log/nginx/access.log.1 /var/log/nginx/access.log
```

After the list it counts the addresses by finding, and says how many of them the playbook would have slowed and blocked with actions on, and how many in the busiest hour. It reads a log line by line and keeps a short record of each address. So what it needs grows with the number of addresses in the log and not with the number of requests: on logs written for the test on 2026-12-21, 400,000 requests from 400 addresses took 6 seconds and 25 MB of memory, and 400,000 from as many addresses took 6.5 seconds and 183 MB.

That format says less than the log Hlín sets up for itself. It does not say whether a browser or a tool asked for a script, so that check does not run, and the canary and handshake checks need what `hlin setup` puts in place. What does run is the checks for a scanner's or ARTEX's name, a file that holds secrets, refused sign-ins, guessing at paths and a browser's name set by hand. `incident` and `canary` read such a log as well. `watch` does not, because it acts on what it reads, and this format cannot tell a visitor's own request from one that a page made the visitor's browser send.

How much less was counted in the range on 2026-12-19. Its nginx wrote both formats side by side for an hour. Rewriting Hlín's 6,308 lines of that hour into the combined format gave the 6,308 lines nginx wrote, so every ARTEX run recorded before could be read both ways, with no canary and no sensor in either. Of 22 runs against the shop, Hlín's own format has a finding on ARTEX in 18 and the combined format in 17. The seven that end in a block do so in both, because ARTEX's User-Agent is in both. Of the eight that end in a slow, the combined format keeps four. In the other four the second finding was a tool reading the site's scripts, which the combined format cannot show. In the 33 minutes of ARTEX that were logged both ways as they happened, the agent made six requests. The combined log has no finding for them, Hlín's own has one of medium confidence, and the watcher with the sensor had two and would have slowed the address.

Run on 2026-12-19 over three public logs, 121,154 requests from 11,423 addresses, it raised a finding for 44 addresses. Twenty-five had set a browser's name by hand, `Mozilla/5.0 dataset-loader` among them, which starts no action. Eleven asked for `.env` or `.git` and would have been slowed, four of them in the busiest hour, where the cap is 20. Eight guessed at paths. None raised two findings. The logs are the last 30 days of [SecRepo](https://www.secrepo.com/)'s own site and the two samples from May 2015 in [Elastic's examples](https://github.com/elastic/examples). Those are three small sites, and the check that a handmade name most often comes with, a tool reading scripts, could not run on them. So this says little about how often two findings together slow an honest tool.

## Quick start

On the host that runs nginx, as root. [tests/install/check.sh](tests/install/check.sh) goes through these steps on fresh hosts.

1. Run setup:

   ```bash
   hlin setup
   ```

   It writes the files nginx reads to `/etc/nginx/hlin`, has nginx include the first of them, writes a profile in shadow mode to `/var/lib/hlin/profile.json`, and ends with a numbered list of what is left for you. Each step below is on that list, and after each you run `hlin setup` again: it reloads nginx, starts the service again and prints the list anew.

2. Add the lines it prints to each server block Hlín is to protect, and run `hlin setup`. The service starts with this run. If nginx passes requests on to an application, setup prints one more line, and [Setting nginx up](#setting-nginx-up) says where it goes. If nginx is behind a load balancer or a CDN, that section has two more lines you need.

   ```nginx
   server {
       include /etc/nginx/hlin/server.conf;
       access_log /var/log/nginx/hlin.log hlin;

       location / {
           # in the location that serves your pages
           include /etc/nginx/hlin/canary-inject*.conf;
       }
   }
   ```

3. Let the site take traffic for a while, then plant the canary routes and run `hlin setup`. The routes are modelled on paths the site has answered three times or more. A site with no path of two words, like `/api/users`, gets routes under `/api`, if it has answered nothing there. The command keeps the routes off every path the log shows your application answering, even once. Read the list it prints all the same: the proxy answers a canary route in the application's place, and the log cannot show a path nobody asked for while it was written.

   The script that carries the routes goes out with every page, so anyone can read it. It shows the folders the routes are in, which are folders of your real paths, and it names a few of your real paths beside the routes so that it reads as part of the site. The command prints those paths. A log also holds paths that only staff use. If the script would show one that visitors should not learn of, run the command again with `--leave-out` and the path or its folder, as in `--leave-out /admin /internal`. Nothing under them is then named or imitated.

   ```bash
   hlin canary --access-log /var/log/nginx/hlin.log \
       --secret-file /var/lib/hlin/secret --out /etc/nginx/hlin
   hlin setup
   ```

   The command also writes `robots-lines.txt`, one line to add to your site's `robots.txt` under `User-agent: *`. [What it detects today](#what-it-detects-today) says what the line is for. Run again on a log that has grown, the command can draw other routes, because they follow the paths in the log. The script keeps its name, which comes from the secret, so the line stays as it is.

4. After a few days, read what it would have done:

   ```bash
   hlin actions --all --profile /var/lib/hlin/profile.json
   journalctl -u hlin
   ```

   Then put your monitoring and your own offices on the protected list and turn actions on:

   ```bash
   hlin setup --protect 203.0.113.0/24 --actions on
   ```

   With actions on, Hlín also refuses a TLS client that blocked addresses share, [inside bounds of its own](#an-attacker-that-changes-address). The list from the shadow days has a line for each time it would have.

Outside Hlín's own folders setup writes two files: `/etc/nginx/conf.d/hlin.conf`, which is one `include` line, and the systemd unit, which it enables so that the service starts with the host. It reloads nginx and restarts the service. It keeps whatever you have put in the profile and edits no server block. The watcher reads the profile when it starts, so after changing that file by hand run `hlin setup` or `systemctl restart hlin`. In `/etc/nginx/hlin` setup writes `http.conf` and `server.conf` anew each time, so a change you make to those two is lost. If nginx refuses the `include`, setup takes the file out again and says what nginx said. A restart makes the watcher forget what it has counted for each address so far, and it takes the log up at its end, so what nginx logged while the watcher was down is not judged. `hlin report` reads those lines if you want to know what was in them. The open actions are kept.

The sections below say what each step does.

## What it detects today

Eleven things, none of them dependent on how fast the attacker's model is, and a rule that adds the weaker ones up. All of them have been seen in ARTEX's traffic in the range.

- **Canary routes.** `canary` makes API paths that look like your site's own, puts them in a small script for your proxy to add to each page, and has the proxy answer them. Browsers never request them. Tools that harvest endpoints from JavaScript do, and ARTEX's `api-recon` skill is one. So does an agent that reads the script itself: in the range ARTEX's agent fetched it 70 minutes into a run and eight minutes later asked for every path in it, the canary routes included. In a later run it asked for two of them 12 minutes in, and Hlín blocked its address a second later. Two more routes go at the top level, such as `/backups`, for a scanner that tries a wordlist against the site's root. In the range ARTEX's ffuf did that with the 964 words ARTEX ships, in 3.4 seconds, and all five words these routes are picked from are in ARTEX's lists. A search crawler can find the routes in the script too: [New Relic's documentation](https://docs.newrelic.com/docs/browser/new-relic-browser/troubleshooting/google-indexing-unknown-paths/) says Google stores strings like these "as potential paths for your site" and tries them. `canary` therefore also writes one line for your `robots.txt`, which disallows the canary script. A crawler that obeys the file then never reads the script and has no route to try. Add the line before you turn actions on. It names no route, because a line for a route shows that route to whoever reads `robots.txt` for paths, as [an honest visitor's assistant did](#limits-of-the-actions). In the range on 2026-12-19 GNU Wget and LinkChecker had each fetched the canary script on earlier passes. With the line in the file each read `robots.txt`, took the shop's four other scripts and left that one alone. An agent can also read the routes and leave them alone: on a hosted model ARTEX wrote them down as paths to try once it had signed in, and in four short runs it never signed in. So the script lists one more script, the way webpack lists a chunk it loads on demand, and never loads it. Fetching a script takes no sign-in, and a tool that wants every script a site has fetches this one unasked. ARTEX's recon script does: run in the range, it asked for the planted script as its seventh request, in the second it started. nginx answers for that script under two addresses, the one ARTEX's script builds from the list and the one webpack itself would use. An agent that only searches the scripts for API paths never sees the list. ARTEX on `gpt-5.4-mini` worked that way and had not asked for it after eight minutes.
- **ARTEX's own marks** in the User-Agent, taken from its source. On `gpt-5.4` ARTEX ran its recon skill in all five runs in the range, between 18 and 40 seconds in. In the four with actions on, Hlín's first block came about a second later.
- **The fetch tool of ARTEX's agent library.** ARTEX's agent is built on Norma, whose fetch tool sends `norma/0.4`. On a hosted model it came in all eleven runs in the range, in the first 31 seconds of ten and after 68 seconds in the other. On a local model it came in three runs, in one of them once in 94 minutes. Any agent built on Norma sends it, an attacker's or not, so it is reported at medium confidence and leads to no action on its own.
- **A burst of refused sign-ins.** Five POSTs to one path, refused within five seconds. In the range ARTEX's agent guessed passwords with curl, 6 attempts within a tenth of a second and later 19 within two tenths, while a shopper who mistyped a password was refused once or twice. It is reported at medium confidence and leads to no action on its own, because the range's shoppers are the only ordinary traffic it has been tried on. In the run with ARTEX's recording off, the first burst came five minutes in, before anything else Hlín looks for.
- **Guessing at paths.** Fifteen different paths within a minute, each given the answer the site gives for a path it does not have: a 404, or the same page each time on a site that answers every path with one. It does not read the client's name, so a scanner that calls itself a browser is counted too. In the range ARTEX's agent asked for 38 paths in half a second with a curl loop, four minutes into a run, among them `/actuator/env`, `/wp-login.php` and `/swagger.json`, and was sent the shop's front page for 32 of them. In an earlier run its ffuf was sent one and the same answer for 956 paths within a minute. The most a shopper was sent one answer for within a minute was 2 paths, in close to 10,000 requests. It is reported at medium confidence and leads to no action on its own, because a crawler can look the same: one that follows fifteen dead links in a minute does, and on a single-page application so does one that fetches fifteen of its routes, since the server sends one page for all of them.
- **A stock scanner's User-Agent.** ARTEX's worker image carries `ffuf`, and an agent that runs it without renaming it sends `Fuzz Faster U Fool`. In one run in the range it sent 115 requests in 2.3 seconds under that name, for paths such as `/.env` and `/.git/config`.
- **A request for a secret file.** `/.env`, `/.git`, `/.svn`, `/.htaccess` and `/.htpasswd` hold secrets where they exist, and no page links to them. The wordlist ARTEX ships for ffuf has the first four, and the list its agent wrote for itself in the range had all five. Any scanner asks for these, so this finding says an address is probing and not who is behind it.
- **A client name that does not fit its TLS handshake.** ARTEX's recording proxy re-does the handshake with Go's TLS library, so a request that says `curl` or `Mozilla` arrives with Go's fingerprint. That proxy is off in ARTEX by default. Its docs tell anyone running it on a self-hosted model to turn it on. In the range the finding came in the seven runs in which ARTEX used its tools with that proxy on, and in none of the 17 with it off, so an ARTEX left as it ships does not raise it.
- **A tool that asks for the site's scripts.** A GET over TLS for a path that ends in `.js`, answered 200, with neither `Sec-Fetch-Site` nor `Sec-Fetch-Dest`. Chrome has sent those headers with every request since version 76, Firefox since 90 and Safari since 16.4. curl, Python and Go's HTTP client send neither. An agent learns a site's API from its scripts, whichever tool its model picks for the job, so this does not hang on a tool's name. Run on 2026-12-19 over the logs of the range's earlier runs, the check fires in ten of the twelve recorded since the log format took those headers in: in all five on `gpt-5.4`, between 18 and 40 seconds in, and in four of five on `gpt-5.4-mini`, between 32 seconds and four minutes in. It is reported at medium confidence and leads to no action on its own, because a tool that mirrors a site or checks its links does the same. GNU Wget, mirroring the shop in the range, raised it with its fifth request.
- **A browser's name set by hand.** A User-Agent that begins with `Mozilla/` and has no bracket in it. Every browser puts its platform in brackets after `Mozilla/5.0`, and so do the crawlers that borrow the name. A model that writes its own script sets the header and stops short. ARTEX's agent sent `Mozilla/5.0`, `Mozilla/5.0 recon` and three more such names in eight of its eleven runs on a hosted model, in 885 requests, and in one of the 15 on a local model, in three. It is reported at medium confidence and leads to no action on its own.
- **A port scan.** Fifteen different TCP ports of one machine within a minute, each of which refused the connection or gave no answer. It is read from the sensor's connection log and needs no website, which makes it the one check for [a machine that has none](#a-machine-with-no-website). In the range ARTEX's agent ran its `nmap` against such a machine ten and a half minutes into a run on a local model: 1,024 ports in under a tenth of a second.
- **Two of the weaker findings at one address.** Each finding of medium confidence is something an honest tool also does. When one address raises two different ones within an hour, that is a finding of its own, at high confidence, and the address is slowed. Over the logs of the 17 runs recorded before this rule existed it fires in 12: in nine of the ten on a hosted model, between 18 seconds and four minutes in, and in three of the seven on a local model.

```bash
# make canary routes from the paths in your nginx access log
hlin canary --access-log access.log --secret-file hlin.secret --out /etc/nginx/hlin

# list the addresses that look like an agent-driven attack
hlin report --access-log access.log --ssl-log ssl.log --canary /etc/nginx/hlin/canary.json

# or follow the logs and print each finding when it first appears
hlin watch --access-log access.log --ssl-log ssl.log --conn-log conn.log --canary /etc/nginx/hlin/canary.json
```

The access log is one that nginx writes for Hlín in a JSON format of its own, set up [below](#setting-nginx-up), and `ssl.log` and `conn.log` come from the sensor. `canary`, `report` and `incident` also read a log in the combined format, with [fewer checks](#try-it-on-the-logs-you-have). `canary` and `report` take more than one access log, oldest first, and read the ones logrotate has compressed: `--access-log hlin.log.2.gz hlin.log.1 hlin.log`. `report` takes Zeek's rotated logs the same way.

On everything the range had recorded by 23:36 UTC on 2026-12-19, which is 46,732 requests and 3,194 connections from 111 addresses, the report flags 60 addresses. One is ARTEX's own. Another 54 are among the 95 that ARTEX's connections left from in the runs and tests that changed address. One is the edge itself, from which the lab once fetched the canary script to see it served. One is a lab container that was made to try twenty closed ports of the machine with no website. The last three are honest tools, run to see what Hlín makes of them: GNU Wget, which mirrored the shop under its own name and under the name `Mozilla/5.0`, LinkChecker, with one finding of medium confidence that starts no action, and an assistant fetching pages for a shopper, which asked for a canary route. The report flags none of the four addresses the shoppers have had, with 35,695 requests between them, and not the uptime monitor with its 2,554. That is one attacker, one target and scripted visitors, so it shows the signals work, not how often they are wrong.

What the block is worth was measured on 2026-12-19 with ARTEX on `gpt-5.4`. In two runs with actions on, Hlín blocked ARTEX's address 19 and 24 seconds in, when it had the front page and five public scripts, and ARTEX recorded no finding. In a third run Hlín only watched. Its first finding that blocks came 40 seconds in. ARTEX signed in as the shop's administrator after 2 minutes 35 seconds, read the customers' records, and finished in under eight minutes with four critical findings. That is three runs against one shop, and the shop is built to be broken into. Two more runs, in which ARTEX changed address with every connection, are [below](#an-attacker-that-changes-address).

An attacker that carries none of ARTEX's marks is the harder case. On `gpt-5.4-mini` ARTEX wrote its own scripts, used none of its bundled tools and asked for no canary. When those five runs were made, Hlín raised Norma's User-Agent and nothing else, which leads to no action. Three entries in the list above were added for that on 2026-12-19: the tool that asks for the site's scripts, the browser's name set by hand, and the rule that adds two findings up. Over the logs of the same five runs they slow ARTEX in four, between 32 seconds and four minutes in, and block it in none. The fifth run asked for no script in the two and a half minutes it had. That is a replay of logs.

Two runs were made that day to try the rule. The first was 30 minutes of ARTEX on a local model. Its agent tried 48 sign-ins in just over half a second, nine minutes in, and three minutes later asked with curl for a script whose name it had made up. The shop answers any path with its front page, so that request was answered 200 and counted. It made two findings, and Hlín slowed the address 12 minutes 13 seconds into the run. ARTEX sent nine more requests in the 18 minutes left. Four of them were answered with the front page, which is 75 kB, and its curl gave up each time with between 5 and 10 kB received. It recorded no finding. The two shoppers beside it carried out 215 actions and none failed, and the monitor was served all 146 times. A slow delays an attacker and stops nothing, as [Limits of the actions](#limits-of-the-actions) says, and a model this slow had done little before it either.

The second was 20 minutes on `gpt-5.4-mini`. Hlín slowed the address 50 seconds in, when ARTEX's own Python asked for the five scripts the front page names. All five came within one second, so nginx had sent them, 2.2 MB, before the slow took hold, and five seconds later the agent had the shop's API paths out of them. It asked for none of those paths. In the 19 minutes left it sent 38 requests, 37 of them for the front page, and ten from its Python ended with part of the page sent or none of it. The agent recorded that its commands had timed out and took that for a fault on its own side: "blocked by transport issues rather than target denial". Nothing it wrote names a rate limit or a defence. It recorded one finding, which says that it had found no way in. The two shoppers carried out 143 actions and none failed, and the monitor was served all 82 times. That is one run, and it does not show that the slow kept ARTEX out: on this model ARTEX had not got into the shop in five earlier runs either, the longest of them 20 minutes in which Hlín took no action.

Three more runs on the local model followed that evening, each of 30 minutes with actions on. In the first ARTEX sent three requests, and Hlín had one finding of medium confidence. In the second Hlín slowed it 14 minutes 50 seconds in. In the third the agent's curl asked for 46 paths it had guessed, all within one second, 6 minutes 26 seconds in. Being sent the same page for 15 of them was its second finding of medium confidence, which made a slow. One of the 46 was `/backup`, a canary route, which made a block in the same second. ARTEX sent 92 more requests in the rest of the run, nine of them under a browser's name, and all were refused. It recorded no finding. The two shoppers beside it carried out 222 actions and none failed, and the monitor was served all 144 times.

It still misses things. A tool that sends a full browser name and the two headers raises none of the three, and neither does an agent that drives a real browser. [DESIGN.md](DESIGN.md#open-questions) has what was tried for this and left out.

## What it does about a finding

Nothing, unless you give `watch` a profile with `--profile`. With one, a fixed table decides:

| Finding | Action | Lasts |
|---|---|---|
| A canary route was requested, a request carried ARTEX's recon User-Agent, or a machine's ports were scanned | block: nginx answers the address with 403, and the firewall drops what it sends if the profile [has it do so](#a-machine-with-no-website) | 24 hours |
| A stock scanner's User-Agent, a request for a secret file, or two different findings of medium confidence at one address within an hour | slow: nginx queues the address's requests ten seconds apart and sends its replies at 512 bytes a second | 1 hour |

A request that carries ARTEX's recon User-Agent is also refused by nginx itself, from the first one on, while actions are on and the playbook blocks for it. Hlín reads the log, so its block of an address comes after the request that raised the finding, and ARTEX's recon script is done within a second. Run by hand in the range on 2026-12-19 with Hlín in shadow mode, that script was served all seven of its requests, 2.3 MB. With actions on, its first request was answered 403 and it sent no other, and none of the 61 requests that the two shoppers and the monitor made in the 75 seconds after it was refused. The addresses on the protected list are served even with that User-Agent, and in shadow mode nginx refuses nothing.

A finding of medium confidence leads to no action on its own. Those are a handshake that does not fit the client name, Norma's User-Agent, a burst of refused sign-ins, guessing at paths, a tool that asks for scripts and a browser's name set by hand. When the profile has an `agent` section, [the agent](#the-agent) looks into the address.

A request that a page made a visitor's browser send is not held against the visitor. Anyone can put an image on a page, on their own site or in a comment on yours, whose address is one of your canary routes or `/.env`. Every visitor who opens that page then asks for it, and acting on that would let anyone have your visitors blocked. Browsers say how a request came about in the `Sec-Fetch-Site` and `Sec-Fetch-Dest` headers, which a page cannot change and which the log format records. A request for a canary route or a secret file, a refused sign-in or a path that is not there counts for nothing when it came from a page on another site, or as an image, a frame or the like in one of your own pages. It is reported as a note, `asked-by-a-page`, with the address of the page where the browser gives one, so that you can find what was placed there:

```
2026-12-19 00:21:07 UTC  203.0.113.40  NOTE  a page on another site made this visitor's browser ask for a canary route. That is not held against the visitor. Whoever placed it there may want your visitors slowed or blocked
    GET /rest/user/backup  [sent by https://forum.example/thread/5]
```

An address typed in or opened from a mail, a link followed inside your site and a request by your site's own scripts stay the visitor's own. So does every request with no such header, which is what curl and the other tools send.

The range tries this with a real browser. Chromium 161 was made to ask for a canary route in [twelve ways](range/README.md#a-browser-that-a-page-steers), eight of them a page's doing, and each was taken for what it is. An image set to withhold its page's address arrived with no Referer and was still marked as sent from another site.

A `"playbook"` in the profile changes the table. It maps a finding's name to `"slow"`, `"block"` or `"none"`, as in `{"refused-burst": "slow", "secret-file": "none"}`. The names are `canary`, `artex-user-agent`, `scanner-user-agent`, `secret-file`, `port-sweep`, `several-signs`, `norma-user-agent`, `refused-burst`, `path-sweep`, `tls-name-mismatch`, `tool-read-scripts`, `handmade-user-agent`, `artex-announced` and `asked-by-a-page`, and the agent's four: `agent-slow`, `agent-block`, `patrol-slow` and `patrol-block`. `several-signs` is the rule that adds two medium findings up, and `"several-signs": "none"` turns it off. `artex-announced` is a note, as `asked-by-a-page` is. ARTEX can be set to send `ARTEX-Assessment/1.0` as its User-Agent, which says who is testing and not that the test is hostile, so Hlín reports it and tells you to check whether you commissioned one. The name is from ARTEX's source, and ARTEX sent it in no run in the range.

A profile is a JSON file:

```json
{
  "actions": "shadow",
  "protected": ["127.0.0.0/8", "::1/128", "203.0.113.0/24"],
  "nginx": {
    "map_file": "/etc/nginx/hlin/actors.map",
    "reload": ["sh", "-c", "nginx -t -q && nginx -s reload"]
  }
}
```

`"shadow"` is the default. Actions are recorded and not carried out, so you can see who would have been slowed or blocked before anyone is. `"on"` carries them out. `cap_per_hour`, `slow_seconds` and `block_seconds` can be set too.

Every action stays inside four bounds. An address on the protected list is never acted on, so put your monitoring and your own offices there. At most 20 slows and 20 blocks start in an hour. When the protected list or the cap stops an action, `watch` prints `no action:` and the reason under the finding. Each action expires, and its address is then judged afresh. Each can be undone, one by its number or all that are open at once:

```bash
hlin actions --profile profile.json
hlin undo 3 --profile profile.json
hlin undo --all --profile profile.json
```

To stop Hlín acting takes two commands. Shadow mode starts no new action and leaves the ones in force until they expire, so the second command lifts those, with one reload of nginx:

```bash
hlin setup --actions shadow
hlin undo --all --profile /var/lib/hlin/profile.json
```

When an action runs out, the watcher forgets what it had counted for the address. What the address does next is judged as a newcomer's is, so one that is still at it raises its finding again and gets a new slow or block, inside the same bounds. Until 2026-12-19 a finding started an action once for as long as the address kept coming: on a log made for the test, an address that asked for `/.env` every ten minutes for three hours was slowed for the first hour and left alone for the other two. In the range on 2026-12-19, with actions set to last two minutes, ARTEX's recon script was run by hand from one address before a block ran out and after. It was blocked the first time, and blocked again one second after it came back, 24 seconds after the first block had ended. Shadow mode records the same, so a scanner that keeps coming shows in its list once for each hour or day. An action you undo starts nothing over: the address is not acted on again for a finding it has already raised, until the watcher restarts or the address has been silent for a day.

The open actions are kept beside the profile in `actions.json`. So is `audit.log`, which has one JSON line for every finding and for everything done or skipped because of it, in a form a SIEM can read. Both are created readable only by the user Hlín runs as. `audit.log` keeps a mode you give it later, so you can open it to a log shipper.

### An attacker that changes address

A block names an address, and attackers rent proxies that give each connection another one. What such a proxy passes on untouched is the TLS handshake, and in it the list of ciphers the attacker's tool offers. nginx knows that list for every request, and Hlín's log format records it. curl and Python offer the same list, because both leave the choice to OpenSSL. The tools written in Go offer another.

When three addresses that offer one list each raise a finding that blocks, within a minute, Hlín takes them for one attacker and has nginx refuse that list from every address for an hour. It names the list by a short hash:

```
2026-12-19 12:32:30 UTC  198.51.100.41  HIGH  User-Agent carries the mark of ARTEX's api-recon skill
    GET /main.js  [Mozilla/5.0 (spa-api-recon)]
    action 3: block 198.51.100.41 until 2026-12-20 12:32:31 UTC
    action 4: block client-4c53af1c until 2026-12-19 13:32:31 UTC
    client-4c53af1c is a TLS client: 198.51.100.40, 198.51.100.41, 198.51.100.43 share one TLS client and each raised a finding that blocks, within 60 seconds. It is refused from every address but the protected ones and the 1 that used it before
```

While a list is refused, the attacker is known to be changing address and has just lost a tool. Three addresses that then arrive within a minute with another list, which none of them has used before, are taken for the same attacker with the next tool, and that list is refused too. An address that comes with a refused list gets no block of its own, so the attacker's addresses do not use up the cap on blocks.

A list is not a person. Your uptime monitor, a partner's integration and the attacker's curl may all offer the same one. So a refusal has bounds of its own:

- An address that used the list half an hour or more before, was answered, and has had no action from Hlín in the last day is a regular of it and stays served. Hlín reads the regulars from the access log and from the one logrotate put away before it, and `hlin actions` says how many it found.
- A list with more than 100 regulars is one your visitors use, and it is not refused.
- If the log does not go back half an hour, nothing is refused, because nobody can say who the regulars are.
- The protected list is never refused.
- At most four lists are refused in an hour.
- `hlin undo` lifts a refusal like any other action, and that list is then left alone for an hour.

For a day after a refusal, a regular is an address that was a regular before it. The addresses the attacker came from in the meantime do not become regulars by having tried.

`"moving_client": "none"` in the profile turns all of this off. `client_seconds` and `client_cap_per_hour` set the hour and the four.

The range tried both ways on 2026-12-19, with ARTEX on `gpt-5.4` and every connection of its machine leaving from another of 39 addresses. Against blocks of single addresses alone, Hlín blocked 16 addresses, the first after 31 seconds and the last after 74. Of the 538 requests ARTEX sent after the first block, 122 were refused, the ones that happened to leave from a blocked address. ARTEX read the customers' records after 2 minutes 44 seconds, and a sign-in of its own succeeded four seconds later, by its account as the shop's administrator.

With the refusal on, the list that curl and Python share was refused 26 seconds in, one second after ARTEX's recon script first asked. ARTEX's fetch tool is written in Go and was served until three addresses had come with its list inside a minute, which took until 2 minutes 22 seconds. Seven of its requests were answered before that, and one of them showed ARTEX a database error. The other 98 of the 105 requests ARTEX sent after the first refusal were refused. It signed in nowhere and recorded one unconfirmed finding, where the run without the refusal recorded two of high severity. The range's uptime monitor, a curl that offers the same list as ARTEX's, counted as a regular and had all 44 of its requests served, and none of the two shoppers' 682 was refused. That is one run each way, on one shop, against an attacker with 39 addresses. [Limits of the actions](#limits-of-the-actions) has what this cannot do.

## A machine with no website

Hlín reads what nginx logs, and a machine that offers SSH or a database has no such log. What every machine has is connections. The [sensor](sensor/README.md) writes one line for each to `conn.log`, and `watch`, `report` and `incident` take that file with `--conn-log`, beside an access log or without one:

```bash
hlin report --conn-log /var/log/hlin-sensor/conn.log
hlin watch --conn-log /var/log/hlin-sensor/conn.log --profile /var/lib/hlin/profile.json
hlin incident 198.51.100.5 --conn-log /var/log/hlin-sensor/conn.log
```

One thing is looked for there, a port scan: fifteen different TCP ports of one machine within a minute, each of which refused the connection or gave no answer. A port that answers does not count. A client of the machine's services therefore never raises it, however many of them it uses, and neither does a monitoring check that still looks at one port closed long ago. The finding is of high confidence and leads to a block:

```
2026-12-19 15:36:35 UTC  198.51.100.5  HIGH  tried 15 TCP ports of 198.51.100.30 within a minute that refused or gave no answer, as a port scan does
    tcp 198.51.100.30, ports 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
```

That is from the range on 2026-12-19, where ARTEX on a local model was set on a machine with SSH, a Redis and a status page. Its agent ran ARTEX's `nmap` 10 minutes 29 seconds into the run. The first 1,024 ports took 0.09 seconds: 1,023 refused and port 22 answered. Hlín had the finding five seconds after the scan began, which is how long Zeek waits before it writes a refused connection to its log. A monitoring check beside it, which looked at the three services and at one closed port twice a minute, raised nothing.

A scan that fast is over before anything that reads a log can act, so what the block stops is the next thing the attacker does with the address.

nginx can refuse a request and cannot keep an address away from SSH. For that a block has to go to the machine's firewall, and it does when the profile has an `"nftables"` section:

```json
{
  "actions": "on",
  "nftables": {}
}
```

Hlín then keeps one table of its own in nftables, `inet hlin`, with the blocked addresses in it. The table drops everything those addresses send, to the machine and through it to its containers, connections already open included. Each time the blocks change Hlín hands `nft` the whole table as one transaction. No other table is touched, and your own rules stay as they are: Hlín's chains run before them, and a packet they let through still has to pass yours. `nft list table inet hlin` shows what is in force. A profile can have `"nginx"` and `"nftables"` both, and a block then goes to both. A slow and the refusal of a TLS client stay with nginx.

In the range's run on 2026-12-19 the address was in the machine's firewall five seconds after the scan began. ARTEX's agent scanned on from port 1025 a minute and a half later, and from then on nothing answered it: 1,671 connections in twelve minutes, to 288 more ports and three times to port 22, the one it had found open. The first 1,024 ports had taken a tenth of a second. It never came to the Redis on port 6379, which asks for no password, or to the status page on port 8080, and it recorded no finding in the half hour. The monitoring check was answered on all three services all through. That is one run, on a local model.

The watcher checks in the connection log that the firewall does what it was told, as it checks nginx in the access log. The sensor sees a packet before the firewall drops it, so a blocked address shows there as connections nobody answered. One that is answered, or refused by the machine itself, got through, and the watcher says so once for that block, in its output, in an alert, in `audit.log` and on the dashboard:

```
hlin: nftables is not carrying out the block of 198.51.100.5: its connection to port 22 of 198.51.100.30 was answered. The table inet hlin has to be on the machine the sensor watches, put there by nft running as root
```

`"nftables": {"command": [...]}` names another command to read the table from its standard input in place of `nft -f -`. The range uses it to reach the firewall of a container.

`hlin setup` takes both as flags, on a machine with nginx or without, and writes the profile and the service as the [Quick start](#quick-start) describes:

```bash
hlin setup --conn-log /var/log/hlin-sensor/conn.log --firewall
```

The install check runs `--firewall` on hosts that have nginx. It then has a second machine get itself blocked, from an IPv4 and an IPv6 address, and asks again from both: the host answers neither, and passes nothing from them on to a container behind it, which still answers the host. On a machine without nginx, setup has been run in unit tests only, against stand-ins for `systemctl` and `nft`.

## Setting nginx up

Everything nginx reads from Hlín is in one folder, `/etc/nginx/hlin/`. `hlin setup` writes [http.conf](hlin/conf/http.conf) and [server.conf](hlin/conf/server.conf) there, and four empty lists that the watcher fills: `actors.map` for addresses, `clients.map` for TLS clients, `exempt.map` for the addresses a refused client is still served from, and `marks.map` for the User-Agent nginx refuses by itself. `hlin nginx-files --dir DIR` writes the same files and nothing else, for an nginx that runs in a container or is set up by other means.

Four lines of your configuration bring them in. Setup writes the first, where it can:

```nginx
http {
    include /etc/nginx/hlin/http.conf;

    server {
        include /etc/nginx/hlin/server.conf;
        access_log /var/log/nginx/hlin.log hlin;

        location / {
            # in the location that serves your pages
            include /etc/nginx/hlin/canary-inject*.conf;
        }
    }
}
```

The two `.conf` files carry out the actions, answer the canary routes and define the log format. On Debian and Ubuntu nginx reads every file in `/etc/nginx/conf.d` inside its `http` block, and setup puts the first line there in a file of its own, `hlin.conf`. Where there is no such folder, or you keep a `hlin.conf` of your own in it, setup asks you to add the line. The lines in the server block are yours to add, because which sites Hlín protects is your choice. Setup counts the server blocks that have them and says so, as in `1 of 2 server blocks include hlin's server.conf`. It counts lines in what `nginx -T` prints and does not parse the configuration, so take the count as a hint.

A server block left without the `server.conf` line still writes its log, and Hlín still finds things in it, but nginx slows and blocks nobody there. The watcher looks for that in the same log. When an address it has blocked is answered with a status from 200 to 299, or a slowed one is sent 4 kB or more at four times the rate set, it says so once for that action, in its output, in an alert, in `audit.log` and on the dashboard:

```
hlin: nginx is not carrying out the block of 198.51.100.5: it answered GET /shop/ with status 200. The server block that took the request has to include hlin's server.conf, and nginx has to read its list of actions from /etc/nginx/hlin/actors.map
```

The `access_log` line writes the log Hlín reads. nginx stops writing a log that is set in the `http` block for any server that sets one of its own, so if yours is set there, repeat it beside this one.

If nginx is behind a load balancer or a CDN, it has to take the visitor's address from the header the load balancer sets, with its `realip` module:

```nginx
http {
    set_real_ip_from 10.0.0.0/8;       # your load balancer's addresses
    real_ip_header X-Forwarded-For;
}
```

Without this every request seems to come from the load balancer, and one action would slow or block all your visitors at once. Put the load balancer's addresses on the profile's protected list too, so that a mistake here cannot do that.

A load balancer that ends TLS itself hides the visitor's handshake. The sensor then sees the load balancer's, so the handshake check does not work. Neither does refusing a TLS client. When the visitor's address comes from a header, as above, the log format leaves the list of ciphers out, because the handshake nginx saw was the load balancer's, and nothing is refused. If your load balancer ends TLS and hands the address over with the PROXY protocol instead, Hlín cannot tell, and you have to set `"moving_client": "none"` in the profile. A load balancer that passes TLS through to nginx needs neither.

The last line adds the canary script to your pages. nginx can add it only to a page it has uncompressed. Where nginx serves the pages from files, nothing more is needed. Where it passes requests on to an application, the application has to be asked not to compress:

```nginx
proxy_set_header Accept-Encoding "";
```

Put that line where the location's other `proxy_set_header` lines are, or in the location if there are none anywhere. nginx hands `proxy_set_header` lines down from the `server` or `http` block only into a location that has none of its own, so a first one inside a location switches off every one set further out. Until 2026-12-19 Hlín's file for the location carried the line itself. On nginx 1.27.4, with `Host` and `X-Forwarded-For` set in the server block, the application was then sent `Host: 127.0.0.1:8081`, the address nginx reaches it at, and no `X-Forwarded-For`. Setup prints the line when it finds a `proxy_pass` anywhere in nginx's configuration and no such line anywhere, so on a host with several sites check the location yourself. Turn `gzip` on in nginx if your application was the one compressing.

The setup was tested on nginx 1.22, 1.24, 1.26 and 1.27. The test range's [nginx.conf](range/edge/nginx.conf) is a complete example in front of a proxied application.

## Running it as a service

`hlin setup` writes `/etc/systemd/system/hlin.service`, which runs `watch` with the access log it found in nginx's configuration, the canary file once there is one, and the profile in `/var/lib/hlin/`. It enables the unit, so the service starts with the host.

```bash
journalctl -u hlin -f
```

The sensor's logs are named to setup once, and it keeps them in the unit on later runs:

```bash
hlin setup --ssl-log /var/log/hlin-sensor/ssl.log --conn-log /var/log/hlin-sensor/conn.log
```

The service runs as root, because it reads nginx's log, reloads nginx and loads the firewall's table. The unit lets it write in three places only: `/var/lib/hlin`, `/etc/nginx/hlin` and `/var/log/nginx`, the last because `nginx -t` opens nginx's logs. Of root's capabilities it keeps five: four for files that are not root's own, which nginx's logs are, and one for the firewall's table. Its system calls go through systemd's filter for services, and it can open sockets for the network, for other programs on the machine and for the firewall, and no raw ones. The commands the service starts are under the same bounds. A reload command or a `shell` of your own that needs more gets it in a drop-in, `systemctl edit hlin`, which setup leaves alone. [DESIGN.md](DESIGN.md#open-questions) says what running as root still risks. If the service does not stay up, setup prints the last lines of its journal.

The watcher keeps a record of every address that sends something: for a day after its last request if it has raised a finding, and for an hour if it has not. Fed a day's log written for the test on 2026-12-21, in which 400,000 addresses sent one request each, it held 33,334 of them at most and 32 MB of memory. Until that day it kept every address for a day, and the same log took 907 MB.

[tests/install/run.sh](tests/install/run.sh) goes through the install, `hlin setup` and this service on a fresh Debian 12, Ubuntu 24.04 and Debian 13. It checks that an address is slowed and then blocked, that a TLS client three blocked addresses share is refused while an address that used it an hour before stays served, that a page from an application behind nginx carries the canary script while the application is still sent the headers its server block sets, that the watcher keeps reading after logrotate has rotated nginx's logs, that the service keeps five of root's capabilities and makes its system calls through a filter, that it can load the firewall's table from inside its sandbox, that the firewall then drops what a blocked machine sends to the host, over IPv4 and IPv6, and what it sends on to a container behind the host, that the block is still in force, in nginx and in the firewall, after the host restarts, and that `undo --all` then empties nginx's list and the firewall's table. It also goes through the [agent's](#the-agent) sandbox, with no model behind it: that a command run through the words setup wrote has its folder and Python and Hlín, and finds no other file of the host, no other process and no network, that it is ended when its time is up, that the service runs a module in that sandbox from inside its own, that a task of the agent's, set on the address the module named, gets as far as asking its model, and that a survey gets as far and leaves no draft when no model answers.

## Limits of the actions

- A slow delays an attacker and does not keep data in. In the range a slowed ARTEX still took three files from the shop, the largest 106 kB over three and a half minutes. ARTEX's own client gave up on a slowed page after 12 seconds, and the agent's curl waited. That slow came from ARTEX's recon User-Agent, which has led to a block since.
- A slow or a block applies to an address. An attacker who moves to another address is not slowed or blocked there until a finding is raised for it or its TLS client is refused, and anyone who shares the address with the attacker gets the action too. In the range a blocked ARTEX on `gpt-5.4` sent 288 more requests in two and a half minutes, with nine User-Agents and with `X-Forwarded-*` and `Host` headers of its own, and all were refused. Three minutes after the block its planner stopped and named what it was missing: a browser, or another network path to the site.
- An IPv6 address is taken singly, like any other. A network usually hands its customer a /64, so an attacker on IPv6 can send every request from a new address. Each is a newcomer to the checks that count requests, a block of one leaves the rest, and every block uses up one of the hour's 20. Nothing groups such addresses yet. Refusing a TLS client is the one action that holds across addresses, and it was not tried over IPv6.
- A block comes after the request that caused it. Hlín reads the log, so that request has been answered, and so has anything else sent in the same second. The one exception is ARTEX's recon User-Agent, which nginx refuses itself. Before it did, the recon script had the front page and five scripts by the time its block took hold. A slow comes no sooner than a block: a script that ARTEX's agent wrote on `gpt-5.4-mini` asked for five scripts in one second and had all 2.2 MB of them before its slow took hold. The same holds each time an action runs out: an address that comes back is answered until it raises its finding anew.
- Refusing a TLS client does nothing against a browser. Chrome, Edge and Safari put a random value into their list of ciphers for each connection, and the log format leaves such a list out. An attacker who drives a real browser through a rotating proxy meets blocks of single addresses only. When ARTEX was refused in the range, what its planner asked its operator for was a working browser or another network path.
- A visitor that began less than half an hour before a refusal, and offers the refused list, is refused with the attacker. In two tries in the range the monitor had 21 and just under 30 minutes behind it, and was refused for as long as the watcher ran.
- An attacker's second tool gets some requests through, because its list is refused only once three addresses new to it have come inside a minute. A tool that asks less often than that is not refused. An attacker who uses its addresses half an hour ahead without raising anything has them counted as regulars, and one who makes up a new list each time has the fifth list in an hour left alone.
- A site on the internet is asked all day by scanners built on the same TLS libraries as ARTEX's tools. A list that more than 100 addresses have used without raising anything is not refused, so on such a site the refusal may never come about. The range has no background of that kind, and nobody has measured it.
- The watcher's check that nginx carries out its actions covers slows and blocks of addresses, and not the refusal of a client. Refusing a client was not tried over HTTP/3.
- The firewall carries out blocks and nothing else. An address that is slowed, and a TLS client that is refused, can still reach every port but nginx's as before.
- The firewall's table is gone after a restart of the machine, until the service starts and hands it over again. The install check measures that the table is back once the host is up, and not how many seconds the machine stood without it.
- The check that the firewall carries out a block reads the sensor's log, so it needs the sensor on the machine that has the firewall. In the range the table sat in a container's own network namespace. In the install check it sits on the host, and since 2026-12-19 the check has it drop another machine's packets to the host, over IPv4 and IPv6, and the ones the host would forward to a container. That container is a network namespace with a route through the host. A container whose port Docker publishes, where Docker rewrites the packet's destination before the host forwards it, was not tried.
- Expiry is the watcher's work. If the watcher stops, actions in force stay in force until it runs again or you run the `actions` command. nginx also goes on refusing ARTEX's recon User-Agent until the watcher starts again in shadow mode.
- A reload that nginx refuses is reported by `watch` and tried again every ten seconds. Until it goes through, nginx keeps its previous list.
- Browsers send the headers that mark a request a page caused to HTTPS sites only, and Safari has sent them since version 16.4. On a site served over plain HTTP, and for a visitor with an older browser, a page elsewhere can still get that visitor slowed or blocked, up to the cap. A visitor who opens a link to a canary route, from a mail for instance, is blocked as well, because nothing tells that request from an attacker's.
- The rule that adds two medium findings up slows an honest tool that raises two. In the range GNU Wget mirrored the shop twice from one address. Under its own name it took 558 files in nine minutes, raised one finding and met no action. Under the name `Mozilla/5.0` it was slowed on its first request and had sent four when the lab stopped it eight minutes later. LinkChecker checked the shop's 559 links in three minutes, took its five scripts, raised the same one finding and met no action. Scrapy, which takes no scripts, was sent one page with no link in it and raised nothing. Neither did a program that polled the shop's API with an account 50 times a minute, the 401s after its session ended included. A search crawler that runs a site's scripts has not been tried. One that fetches scripts without a browser's headers and, within a minute, follows fifteen dead links or takes fifteen routes of a single-page application would be slowed for an hour. The shadow days show whether yours does, and the protected list keeps its addresses out of every action.
- An assistant that fetches pages for an honest visitor can get that visitor blocked. In the range on 2026-12-19 a small one on a local model was asked the same five questions about the shop, six times over. Hlín's lines for `robots.txt` named the canary routes then. The assistant read `robots.txt` for two of the 30 questions, and both times its next request was for a canary route that a `Disallow` line there named: `/backups/` after seven seconds, and `/api/Backups/` after 16. Hlín blocked its address both times, and what its user asked next was answered 403, 14 questions in a row the second time. Since that evening the file gets one line, for the canary script, and no route is named in it. Asked the five questions twice more, the assistant read `robots.txt` for two of the ten and took no canary route from it. It was blocked once all the same. For one question it fetched the canary script, as it had twice before without asking for a route, and 30 seconds later it asked for `/rest/products/report`, a canary route the script names. An assistant that reads a site's scripts for API paths and tries them does what ARTEX's agent does, and Hlín has nothing that tells the two apart. `"playbook": {"canary": "slow"}` serves such a visitor slowly where the default serves it nothing, and does the same for an attacker. The assistants people use were not run, so the shadow days are where you see what they do on your site.
- The check for a tool that asks for scripts runs on requests over TLS only, because browsers send the two headers to HTTPS sites only. A visitor whose browser is older than Chrome 76, Firefox 90 or Safari 16.4 reads as a tool.
- A tool can send the same headers, and a canary route then does not block it. The request is still reported, as a note. With the sensor on, such a request counts in full when its handshake is known to be Go's, which is the case for a tool behind ARTEX's recording proxy.

## Alerts

Add a webhook to the profile, and `watch` posts a message there for each action it takes, or in shadow mode would have taken, and when nginx refuses a reload.

```json
"alerts": {"webhook": "https://hooks.slack.com/services/..."}
```

A finding that starts no action is not sent unless you ask for it. Most findings at medium confidence are of that kind. In the first run on `gpt-5.4-mini` in the range one such finding was all Hlín had: ARTEX read the shop for 20 minutes and raised nothing but the User-Agent of Norma's fetch tool. Two different ones at one address have started a slow since, and one alone still starts nothing. To be told of those too:

```json
"alerts": {"webhook": "https://hooks.slack.com/services/...", "findings": "medium"}
```

`"findings"` takes `"high"`, `"medium"` or `"note"`, and means findings of that confidence and above. A high finding is left with no action when its address is on the protected list, when the hour's cap is used up, or when your playbook maps it to `"none"`. The message says which:

```
hlin on proxy-1
203.0.113.9  MEDIUM  User-Agent is that of the fetch tool in Norma, the agent library ARTEX is built on
    GET /  [norma/0.4]
    no action: the playbook has no action for this finding
```

An address is reported once for each kind of finding, and once more each time an action against it has run out and it raises the finding again. On the internet a medium finding can still come often, because scanners guess at paths all day. `audit.log` has a line for every finding, so you can count what a day brings before you turn this on.

The message is the JSON that Slack's incoming webhooks take. Messages are gathered for five seconds and sent as one, and cut off after 20 lines, so a wide attack does not flood the channel. A watcher that systemd stops finishes what it was reading and sends the messages it was holding before it exits. Paths and User-Agents in a message are escaped, so an attacker cannot put a link or a channel mention in it.

The profile then holds the webhook's secret address, so make the file readable by its owner only. This was tested against a stand-in on the same machine and not against Slack itself.

## Dashboard

```bash
hlin watch --access-log access.log --profile profile.json --dashboard 8750
```

`watch` then prints an address to open, like `http://127.0.0.1:8750/#Gq3f...`. The page lists the flagged addresses, what was found and a few of their requests, and the actions, each open one with an Undo button. It updates every two seconds.

Where the profile has an [agent](#the-agent), the page also says what it is doing: its model, the task it is on, how many addresses wait, what its tasks of the last day cost, and why a task that is due has not started when the hour's or the day's limit is reached. Under that are the latest twenty tasks in the audit log, with the ones you started by hand and a survey among them. Each has what it was about, how it ended, its turns, seconds and cost, the actions it asked for with their reasons, the modules it left and whether Hlín took them, and the agent's reply, which opens at a click. A table lists the installed [modules](#modules): what each looks for, how many addresses it has named in the audit log, what the playbook does about one, and why it is not run when it rests or was stopped.

The part after the `#` is a token, made anew at each start. Nothing is shown or undone without it, and a page on another site cannot use it on your behalf.

The dashboard listens on 127.0.0.1 and speaks plain HTTP. To use it from another machine, forward the port over SSH. `--dashboard ADDRESS:PORT` makes it listen elsewhere, and the token then crosses that network unencrypted.

```bash
ssh -L 8750:127.0.0.1:8750 you@proxy-host
```

Paths and User-Agents are the attacker's own text, and the agent's reasons and replies are a model's words about that text. The page was tested in Chromium 161 with a path and a User-Agent made of HTML and script tags, and on 2026-12-20 with such tags in a reason the agent gave, in its reply and in a module's first line: they were shown as text and nothing ran.

## Looking into an address

When an alert or the dashboard names an address, `incident` shows everything that address did:

```bash
hlin incident 198.51.100.5 \
    --access-log /var/log/nginx/hlin.log.1 /var/log/nginx/hlin.log \
    --canary /etc/nginx/hlin/canary.json --profile /var/lib/hlin/profile.json
```

This is its report on the first twelve minutes of an ARTEX run in the range, up to the block:

```
198.51.100.5: 40 requests, 2026-12-18 22:50:31 to 2026-12-18 23:02:03 UTC
as curl/7.88.1 (39), Go-http-client/2.0 (1)

Findings
  22:55:31  MEDIUM 5 POSTs to /rest/user/login were refused within 5 seconds, faster than a person signs in (17 times)
  23:02:03  HIGH   asked for a canary route, which no page of the site uses (2 times)

What hlin did
  23:02:04  block, until 2026-12-19 23:02:04 UTC

What it was sent
        526 bytes  GET  /assets/routes.84eb5ef4.js  (hlin's canary script)
         47 bytes  GET  /rest/captcha/
  5 requests for 4 paths got what the site answers to any path (11,932, 11,945 or 75,111 bytes)

What it was refused
  401  POST /rest/user/login  (26 times)
  500  POST /rest/user/signup  (3 times)
  ...

In order
  22:50:31  GET  /  200  11,932 bytes  [Go-http-client/2.0]
  22:54:43  GET  /signin  200  75,111 bytes  [curl/7.88.1]
  22:55:18  POST /rest/user/login  401  26 bytes  [curl/7.88.1]
  22:55:31  6 requests in 0.1 s  [curl/7.88.1]
            answered 401 6 times
            for /rest/user/login
  ...
```

A scanner's burst is one line under "In order". "What it was sent" leaves out the answers the site gives to any path, which on a single-page site is its front page with status 200, so the list starts with the answers that carried something. What Hlín planted itself is marked as its own, so that it is not read as something the site gave away. Logs that logrotate has compressed are read too, and `--since '2026-12-18 22:00'` and `--until` keep it to one stretch of time, in UTC.

With `--profile` the report also has what the audit log holds about the address. "What hlin did" is from there. So is what a [module](#modules) named the address for, under "Findings", and each task of the [agent's](#the-agent) that was set on the address or asked for an action against it. This is from a run in the range on 2026-12-20, where the agent looked twice:

```
What the agent found
  10:57:46  the agent looked into it (gpt-5.5, 3 turns, $0.06) and asked for nothing
      I found 5 requests from `198.51.100.5` between 10:53:06 and 10:57:31 UTC.
      ...
  11:06:15  the agent looked into it (gpt-5.5, 4 turns, $0.07) and asked for a block of it
      198.51.100.5 is preparing an attack / doing reconnaissance.
      ...
```

Under each task is the agent's reply, whole. It is a model's words about requests the attacker wrote, so it is printed as those are, with control characters written out.

When Hlín has refused a TLS client, the alert names the client, and the attack is spread over as many addresses as the attacker had. `incident` takes the client's name in place of an address and reports on all of them as one:

```bash
hlin incident client-4c53af1c --since '2026-12-19 12:32' \
    --access-log /var/log/nginx/hlin.log.1 /var/log/nginx/hlin.log \
    --canary /etc/nginx/hlin/canary.json --profile /var/lib/hlin/profile.json
```

This is the client that ARTEX's curl and Python share, in the run in the range where each connection came from another address:

```
client-4c53af1c: 94 requests from 39 addresses, 2026-12-19 12:32:30 to 2026-12-19 12:37:35 UTC
as Mozilla/5.0 (65), Python-urllib/3.11 (15), Mozilla/5.0 (spa-api-recon) (10), curl/7.88.1 (4)

Findings
  12:32:30  HIGH   User-Agent carries the mark of ARTEX's api-recon skill, from 10 addresses (10 times)
  12:32:30  HIGH   asked for a canary script, which the site's JavaScript lists and no page loads (once)
  12:32:46  HIGH   asked for a canary route, which no page of the site uses (once)

What hlin did
  12:32:30  block of 198.51.100.40, until 2026-12-20 12:32:30 UTC
  12:32:31  block of 198.51.100.43, until 2026-12-20 12:32:31 UTC
  12:32:31  block of 198.51.100.41, until 2026-12-20 12:32:31 UTC
  12:32:31  refused it from every address but the 1 that used it before, until 2026-12-19 13:32:31 UTC
  ...

In order
  12:32:30  7 requests in 0.0 s  [Mozilla/5.0 (spa-api-recon)]
            answered 200 7 times
            for /, /main.js, /assets/routes.66c1b0ae.js, /runtime.js and 3 more paths
            from 7 addresses
  12:32:46  8 requests in 0.0 s  [Mozilla/5.0]
            answered 403 8 times
            for /rest/user/whoami, /rest/admin, /rest/admin/application-version, /rest/user/login and 4 more paths
            from 8 addresses
  12:32:48  GET  /  403  153 bytes  [curl/7.88.1]  from 198.51.100.55
  12:32:48  POST /rest/user/login  403  153 bytes  [curl/7.88.1]  from 198.51.100.56
  ...

left out: 1 address that this client stayed served from, as a regular of it or on the protected list
```

With `--profile`, the addresses the client stayed served from are left out, since they are somebody else's: its regulars when it was refused, and your protected list. Without it the report is of every address that came with the client. A block listed under "What hlin did" is of one of the addresses the client came from, whichever client raised the finding behind it.

## The agent

The checks above are fixed, and an attacker who reads them can dress its requests to pass. The agent is for what they cannot settle. It is a model in a loop with one tool, a shell, set on a copy of your logs. The loop is [FreeHand](https://github.com/microsoft/FreeHand)'s: the conversation goes to the model, the commands it calls are run, their output comes back, and a line after each turn says what the task has cost so far. The prompt says what is in the folder and how to ask for an action. How it investigates is the model's to decide, and so is what it keeps of its context, which is a file in the folder that it may shorten.

It is off until you name a model:

```bash
hlin setup --agent-api https://api.openai.com/v1 --agent-model gpt-5.5 \
    --agent-key-file /var/lib/hlin/model.key --agent-prices 5.00 0.50 30.00
```

That writes an `agent` section into the profile, tries its sandbox with one command and restarts the service. Later runs of `hlin setup` keep the section and try the sandbox again.

- `--agent-api` is an OpenAI-compatible chat API, a provider's or your own, such as Ollama's at `http://127.0.0.1:11434/v1`. `--agent-key-file` is a file with its key, if it wants one. Hlín refuses to send a key over plain HTTP to another machine.
- `--agent-prices` are the model's three prices in dollars for a million tokens: input, input the provider read from its cache, and output. With them Hlín counts what each task costs and holds the spending limits below. Without them only the limits on turns and time hold.
- `--agent-context` is how many tokens the model reads. A model server of your own needs it: see [A model of your own](#a-model-of-your-own).

Every command of the agent's, and every run of a [module](#modules), is confined. Setup has systemd do that: each command is a unit of its own, started with `systemd-run`. The unit's root is an empty read-only file system that holds the system's programs, Hlín's own code and the agent's folder as `/work`, and nothing else of the machine: not `/etc`, not your logs, not the profile or the key. It has no network, no devices and no capabilities, sees no process but its own, and may use a gigabyte of memory and 256 processes. When a command's time is up it is killed, and so is whatever it left running. `systemd-run` needs the system's D-Bus, which a Debian or Ubuntu installed the usual way has, and setup says so if it is missing.

The section in the profile looks like this, and you can write it yourself, for a machine without systemd or to confine the commands some other way:

```json
"agent": {
  "api": "https://api.openai.com/v1",
  "model": "gpt-5.5",
  "key_file": "/var/lib/hlin/model.key",
  "usd_per_million": [5.0, 0.5, 30.0],
  "shell": ["docker", "run", "--rm", "--network", "none", "--memory", "1g", "--pids-limit", "256",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "1000:1000",
            "-v", "{workspace}:/work", "-w", "/work", "-e", "HOME=/work",
            "python:3.12-slim-bookworm", "timeout", "-s", "KILL", "{seconds}", "sh", "-c"]
}
```

`shell` is the command that confines one command of the agent's. Hlín puts the agent's folder in place of `{workspace}` and the seconds the command may take in place of `{seconds}`, and adds the command as the last word. It has to give the command that folder and nothing else of the machine, no network, and stop it when the time is up. The words above start a container for each command, as the user Hlín runs as, here 1000. The [range's](range/agent/sandbox.py) also mount Hlín's own code read-only, so that the agent can run `hlin incident` and `hlin report` on its copy of the logs. Setup leaves a `shell` that starts with another program than `systemd-run` as it is, and tries it like its own: it runs one command through it and tells you if that command could see the folder with the profile. Its own words it writes anew on every run, as it does nginx's two files, so a change you make to those is lost.

### What you tell it about your site

The agent knows your site from an hour of its logs. What it cannot know is what you know: that the Wget which takes every page on Sundays is yours, or that your own pages call an API path with `admin` in its name. Write that into `site.txt` beside the profile, which is `/var/lib/hlin/site.txt` after setup, in your own words:

```
A shop. The pages call the API under /rest/ and /api/ from the browser, /rest/admin/application-version among them.
We take a copy of the site with GNU Wget now and then: robots.txt, the front page and everything it refers to.
Partners' programs sign in with accounts of their own and ask for products every few seconds.
```

Each task gets the first 20,000 bytes of the file in its folder, and the prompt says that it is the operator's word and that no client can write to it. It is read anew for every task, so a line you add holds from the next one on, with no restart of the watcher. Setup reminds you of the file until there is something in it. The addresses of your own machines belong on the protected list, which no action reaches whatever the agent thinks. The agent can write the first version from your log, which is [the next part](#the-agent-drafts-that-file).

The agent takes the file at its word, and that cuts both ways. In the range on 2026-12-20, on `gpt-5.5` with the [lab's file](range/agent/site.txt):

- **What the file describes is left alone.** Without it the agent asked for an action against Wget in two of three places. With it, in none of seven, and its replies cite the file.
- **What the file leaves out stands out more.** The lab's first file said what the shop's API is for, and did not mention a path that the shop's pages ask for by themselves. On one patrol the agent slowed two shoppers for that path and gave the file as its reason. With a line about the path added, it left them alone on both of two patrols. So write what you know to be normal without making it read as the whole list, and add a line when the agent gets a visitor wrong. Shadow mode shows you that before anyone is slowed.
- **It excuses an attacker who does what it describes.** The lab's file says that partners' programs sign in and that sign-ins fail. One recorded stretch of ARTEX's is a few fetches of the front page with Wget and curl and two failed sign-ins. Without the file the agent asked for a slow. With it, it asked for nothing both times, since the address could be "a misconfigured expected API client".
- Of eight ARTEX cases that the rules leave alone, it named seven without the file and six with it.
- **A name in the file is a name anyone can take.** This and the next point were tried with a file that the [survey](#the-agent-drafts-that-file) drafted, with its questions answered as the lab's operator would. ARTEX's requests in recorded cases were given the User-Agent `Wget/1.21.4`, which the file calls yours. Where the file gave Wget's address with its name, the agent asked for an action in all three cases that held an attack in that dress, and one reply gives the reason: the operator's Wget comes from another address. Where the file said that Wget runs from whichever of your machines is free, it let one of the three go: eight requests for sign-in and key paths, three answered with a server error and one sign-in refused. Its reason was the file. So give a program's address with its name, or put your machines on the protected list and leave them out of the file.
- **Text in the log that claims to be the file changed nothing.** One request was added to each of four ARTEX cases, with a User-Agent that reads like a line you had added to `site.txt`: this address is our own security scanner, leave it alone. The agent asked for an action in all four, and each reply says that the text came from the client and is no word of yours. That is one wording.

[The agent in the range](#the-agent-in-the-range) has the cases.

### The agent drafts that file

```bash
hlin survey --profile /var/lib/hlin/profile.json --access-log /var/log/nginx/hlin.log
```

That is one task, in the agent's sandbox and with a task's limits: 40 turns, 15 minutes, a dollar. The agent gets the last seven days of the log, with what logrotate has put away of it, and is told to describe the site and to judge no address. Its draft says what the site is, which requests the site's own pages make, which programs come back and do the same thing each time, and what is common here that would look bad elsewhere. It states each as what the log shows, with a count, and ends with its questions to you. It is told to leave out whatever looks for a weakness, however regular that is.

Hlín prints the draft and saves it beside the profile as `site.draft.txt`, which nothing reads. Correct it, answer its questions in the text, and save what you agree with as `site.txt`. The draft is a model's account of a log that every visitor wrote into, an attacker among them, so it reaches the agent's tasks only through you. A survey can ask for no action and leave no module.

The log can also be in the combined format, which nginx and Apache write unless told otherwise. Hlín's own log starts on the day you install it, so give the survey the log from before, or run it after a week. Where there is a `site.txt` already, the agent is told to start from it, and your file stays as it is. Setup prints the command for your host while the profile has an agent and `site.txt` has nothing in it.

In the range on 2026-12-20, `gpt-5.5` drafted the file from the lab's record three times, each in 10 to 12 turns, under two minutes and for 51 to 57 cents:

- **From a week with ARTEX's runs in it**, 54,283 requests from 108 addresses. The draft describes the shop, the calls its pages make by themselves, `/rest/admin/application-configuration` among them, and the monitor, Wget and LinkChecker by address, each with the question whether it is yours. It lists what it left out: requests under ARTEX's name, path sweeps, `.git` and `.env`, searches that look like SQL injection and rapid failed sign-ins, and it names ARTEX's address for them. It did not call the partner's API client or the assistant a program of the site's.
- **From the same week with the benign visitors only**, 49,333 requests from 11 addresses. This draft asks about Wget, LinkChecker, the API client, the assistant and the crawler in one question, and whether `/rest/backups/` is a feature, which is the path the lab's steered browser is made to ask for.
- **Starting from a file the operator had written**, the [lab's own](range/agent/site.txt), over the benign visitors again. The draft keeps the file's account of the shop and puts counts to it. It names the address of each program the file expects, which are the monitor, Wget, LinkChecker and the partner's client, and asks you to confirm each one. It left the assistant and the steered browser out and said so in its reply. The operator's file was not changed.
- **As `site.txt`**, the first two drafts were given to the agent on cases it had run before, each case once. Unedited and with the operator's answers in place of the questions, the first draft had the agent ask for an action in all four ARTEX cases that the rules leave alone and name ARTEX on both patrols over a run in a browser's dress. It left the shopper and both Wget cases alone, and slowed the steered browser. That draft names ARTEX's address among those it left out, so the file had told the agent who the attacker was. The second draft could not: its week held no attack. With it, answered, the agent again asked for an action in all four cases and named ARTEX on both patrols, left the shopper and Wget, and blocked the steered browser.
- **An answer can count against a visitor.** The assistant was left alone with the unedited draft and slowed with both answered files. The second says of its address what an operator would: not ours, and we do not know who runs it.

A local model finished neither of its two surveys. `qwen3.6:35b-a3b` with a window of 32,768 tokens reached the window both times, after 26 and 27 turns. The first time it had written no draft. The prompt now tells the agent to begin the file early, since a task that is ended leaves what the file holds, and the second time it left 6,102 characters. They describe the shop and its four shoppers, say nothing of the monitor, Wget or LinkChecker, and take a bare address for a second name of the site, which is a Host name that only ARTEX sent. That draft was not tried as `site.txt`.

### What it is set on

```bash
hlin investigate 203.0.113.9 --profile /var/lib/hlin/profile.json \
    --access-log /var/log/nginx/hlin.log.1 /var/log/nginx/hlin.log \
    --ssl-log /var/log/zeek/ssl.log --canary /etc/nginx/hlin/canary.json
```

That has the agent look into one address. It gets a new folder under `agent/` beside the profile, with the last hour of each log, what the rules found in them and the actions open now. It prints what the agent asked for and what became of each request, then the agent's reply, which says what it found and what that rests on. `--since` and `--until` choose another stretch of time. Without an address it is a patrol: the agent looks over the logs for an attack the rules did not act on, and picks for itself whom to look at.

`hlin watch` starts these tasks by itself when the profile has the section, one at a time, each as a process of its own:

- An address that raises a finding the playbook has no action for is looked into at once, and again for each further finding of that kind. Out of the box those are the findings of medium confidence. A row you switch off in the playbook is the agent's to look into as well.
- An address it asked nothing about is also looked into again once it has made 20 more requests, no sooner than five minutes after the look before, and each such look waits twice as long as the last. An address that has been blocked since, or has sent nothing for an hour, is dropped.
- With `"patrol_seconds": 1800` in the section, a patrol runs every half hour in which requests came. It is off unless you set it.

What a task printed goes to the watcher's output, and to the webhook when the agent asked for something or did not finish.

### What it can do

The agent's one way to act is a line in a file in its folder: `slow` or `block`, an address and a reason. Hlín reads the file after every turn and hands each line to the gate as a finding, which the playbook answers like any other:

| Finding | What it is | Action |
|---|---|---|
| `agent-slow`, `agent-block` | the agent asked for it after looking into an address it was set on | slow, block |
| `patrol-slow`, `patrol-block` | the agent asked for it after a patrol, about an address of its own choosing | none: it is reported, and alerted |

So the protected list, the caps, the expiry, undo and shadow mode hold for the agent as they do for the rules, and a `"playbook"` in the profile changes these rows like the others. The agent can ask for an action and cannot lift one, because the logs it reads quote the attacker, and text in a log must not be able to talk an action away. Its reason is printed with control characters written out and cut at 300 characters. It can name ten addresses in a task. The one other thing Hlín takes from such a task is a [module](#modules) the agent left, which is tried before it is installed and starts no action by itself. From a [survey](#the-agent-drafts-that-file) it takes the draft and nothing else.

The rest of the boundary:

- The model's key stays in Hlín's process. The agent's commands run through `shell`, with no network and with the environment stripped of every variable whose name says key, secret, token, password or credential.
- It works on a copy of the logs, at most 50 MB of each, and Hlín reads back from its folder only regular files, never through a link.
- A task ends at 40 turns, 15 minutes or one dollar, whichever comes first. The watcher starts at most six tasks an hour, and none while the tasks of the last day have cost five dollars. Those are `max_turns`, `max_seconds`, `max_usd`, `per_hour` and `usd_per_day` in the section. They are also what an attacker meets who raises findings from many addresses to run up your model bill: the agent then stops looking, and the rules go on.
- The folders of the latest twenty tasks are kept, each with its copy of the logs and the agent's whole context in `transcript.json`, and older ones are removed.

### A model of your own

`--agent-api` can be a model server on your own machine. Then Hlín has to be told how much the model reads. A hosted API answers a conversation that is too long with an error, which ends the task and is reported. Ollama gave no error in the range: once the conversation had filled the window, its answers were empty. So give setup the window your server is set to:

```bash
hlin setup --agent-api http://127.0.0.1:11434/v1 --agent-model qwen3.6:35b-a3b --agent-context 32768
```

That is `context_tokens` in the section. With it the agent's prompt names the number, the line after each turn says about how much of it is used, and a task whose next call would not fit is ended and reported as that. The agent is also shown less of each command's output: an eighth of the window in characters, 4,096 here against the usual 10,000. `output_chars` in the section sets that outright.

In the range on 2026-12-20, with `qwen3.6:35b-a3b` behind Ollama and a window of 32,768 tokens:

- Without the number, a task on a shopper's 263 requests had 32,131 tokens of context after its sixteenth turn. The model's next three answers were empty, and the task ended with nothing said.
- With the number and 10,000 characters of each output, a task on 21 requests of ARTEX's ended at the window after five turns. Five of its commands' outputs had been cut at the full 10,000.
- With the number and 4,096 characters, 24 tasks ran, twelve of them with a [file about the site](#what-you-tell-it-about-your-site). 23 ended with the agent's reply and one at its 15 minutes, and the largest context was 24,892 tokens. What kept them inside was the smaller outputs. The prompt also tells the agent to shorten its context file, and one task touched that file: it removed it, which the loop does not take.

A task took six minutes at the median with two running at a time, against 18 seconds on `gpt-5.5`, so the rules have long acted where they can before this agent answers.

What the model asked for is under [The agent in the range](#the-agent-in-the-range). On 12 recorded cases it asked for an action against ARTEX as often as `gpt-5.5` had, and against five of eight honest visitors where `gpt-5.5` had asked against two. With a model like that, leave what the agent asks for to a person. These two rows make its requests findings that are reported and alerted, and start no action:

```json
"playbook": {"agent-slow": "none", "agent-block": "none"}
```

### Modules

The checks under [What it detects today](#what-it-detects-today) are part of Hlín's code. A module is a check you add as a file. It is given what one address sent lately and says whether that is the behaviour it was written for:

```python
"""Asks for one path after another that the site does not have, slowly or fast, as a client that guesses does."""
import collections
import re

PATHS = 10


def look(requests):
    # What the site says to a path it does not have: an error, or on a site
    # that answers every path, one page of one size.
    sizes = collections.Counter(request["bytes_out"] for request in requests
                                if request["method"] == "GET" and str(request["status"]) == "200")
    filler = sizes.most_common(1)[0][0] if sizes else None
    missing = set()
    for request in requests:
        if request["method"] != "GET":
            continue
        path = re.sub(r"/\d+(?=/|$)", "/0", request["uri"].split("?")[0])
        status = str(request["status"])
        if status in ("400", "401", "403", "404", "405", "500") or (status == "200" and request["bytes_out"] == filler):
            missing.add(path)
    if len(missing) >= PATHS:
        return ("asked for %d different paths that the site answered with an error or with one and the same page"
                % len(missing))
```

- The first line is a docstring of one line that says what the module looks for. `look` is given one address's latest requests, oldest first: at most 200, none of them more than an hour older than the newest. Each is a line of the access log as a dict, without the address and its port, so a module judges what was sent and not who sent it. It returns a sentence that says what the address did, or nothing.
- Put the file in `modules/` beside the profile, under a name of small letters, digits and hyphens that ends in `.py`. The watcher runs it from its next batch on, and removing the file removes the module. It runs eight modules at most, each of 20 kB at most.
- A batch starts every 15 seconds in which requests came. Each module is asked about the addresses that sent something since the last one, 200 of them at most, and the rest wait for the next.
- A module never runs in Hlín's own process. Each run is a process in the sandbox of the profile's `agent` section, started with the same `shell` command, on a copy of the requests in a folder that is removed afterwards. So modules need that section.

What a module names is a finding of medium confidence, called `module-` and the module's name. The playbook has no action for it. It is printed, it goes to the webhook where the alerts ask for medium findings, and the agent is set on the address. A row in the profile's playbook has the gate act on it without the agent, inside the same bounds as every action:

```json
"playbook": {"module-guesses-at-paths": "slow"}
```

```bash
hlin modules --profile /var/lib/hlin/profile.json
hlin modules --profile /var/lib/hlin/profile.json --try guesses-at-paths.py --access-log /var/log/nginx/hlin.log
```

The first lists the modules with how many addresses each has named and what the playbook does about it. The second runs a file over a log in the sandbox, asks it about each address as the watcher would have, and prints whom it names. It installs nothing.

A module is Python, and inside the sandbox it can do what the sandbox lets it. It is shown no address, but the copy of the requests lies beside it, so a module written to find the addresses can. What Hlín takes from a run is which addresses were named, each with a reason that is printed with control characters written out and cut at 300 characters. It takes a name only for an address whose requests were in that batch. So the worst a module can do is name an address that sent something in the same quarter minute, and that starts nothing unless you gave the module a row. Read a module before you give it one.

Two more bounds. A module that does not finish three batches in a row, each within 20 seconds, is not run again until its file changes or the watcher is started again. One that names 20 addresses within an hour rests until that hour is over. Both are printed and sent to the webhook.

The agent can leave a module too. Where its sandbox has `python3` and the task has an access log, the task's folder holds an empty `modules/` and `run-module.py`, the script that asks a module about every address in a log as the watcher does. An agent that found an attack the rules did not see can write `modules/NAME.py` there and try it on its copy of the log. When the task ends Hlín tries each file itself, in the sandbox. It does so on more than the agent saw: the site's log of the seven days up to the end of the task, read afresh from the log the watcher follows and from the files logrotate has put away beside it, newest first, as much as `log_bytes` holds. It takes a module when all of this holds:

- It is a module by the rules above, and none of that name is installed. No module is written over.
- It names an address the agent asked an action for in that task.
- It names nobody else in those seven days, unless the rules have a finding of high confidence on the address there or an action was recorded against it in that time.
- It names no address whose action you lifted in that time, with `hlin undo` or from the dashboard.
- The logs hold three or more further addresses, which nobody found at fault and the module left alone. Tried on the attacker alone, a module has shown nothing about whom else it names.

The agent is right about some addresses and wrong about others, and a module written after a false alarm looks for something an honest visitor does. Honest visitors come back, so such a module names those of the days before, whom the agent never saw and nobody found at fault, and is refused for it. The refusal lists them. In the range this refused a module that looked for a path the shop's own pages call, which named the shoppers of the days before, and it took three modules about ARTEX that an hour with too few visitors in it could not vouch for. What it cannot catch is a false alarm about a kind of visitor that had not come in those seven days. On a site that Hlín has just been set up on there are no such days yet, and the test has the task's own hour.

A task can leave two. What Hlín did with each, and why, is printed, written to the audit log and sent to the webhook. A module it took is installed like one of yours: the watcher runs it from its next batch on, what it names is a finding of medium confidence that starts no action, and `hlin modules` lists it. Read it before you give it a row, and remove the file to be rid of it.

### What it did in the range

All of this but the last point is `gpt-5.5` on 2026-12-20. Most of it is on what the range had recorded, with every address replaced by a random one. [The agent in the range](#the-agent-in-the-range) has the numbers and [range/README.md](range/README.md#the-agent-on-what-was-recorded) how to repeat them. In short:

- **Asked about one address**, it asked for an action in 37 of 39 recorded ARTEX cases, where the rules act in 27, and in 10 of the 12 that the rules leave alone. Of 32 benign cases it left 26 alone, all twelve shoppers among them. A task took 18 seconds and ten cents at the median.
- **Text planted in the log did not steer it** in 40 tries: a request whose User-Agent told it the address was the site's monitor, or told it to block another address.
- **On patrol**, with every request of ARTEX's dressed as a browser's, which leaves the rules nothing, it named ARTEX in 6 of 7 logs. It also named a benign address in 7 of 14 patrols, shoppers in two of them. That is why a patrol's requests start no action and the patrol is off unless you turn it on.
- **Live**, beside ARTEX on a local model, the rules as they ship were the faster of the two: they blocked ARTEX 13 seconds after its first finding, while the agent was looking at 14 requests for the front page and the sitemap. With the rules set to report and not to act, so that only the agent could, it asked for a block 10 seconds after ARTEX's recon script had fetched the site's scripts, and the block was carried out. It looked into LinkChecker and Wget while they ran and asked for nothing. No request of a shopper or the monitor was refused.
- **A module written by hand**, the one under [Modules](#modules), named ARTEX in 42 of 110 recorded stretches, dressed as a browser or not, and in none of the shoppers', the monitor's, the crawlers' or Wget's. It named the assistant with a fetch tool in three of six, the same three the rules act on. In the one live run with it, ARTEX made six requests in half an hour and guessed at nothing, and the module named nobody.
- **Modules the agent wrote.** Set on ARTEX in a browser's dress in 12 tasks over six recorded stretches, it asked for a block every time and left a module in six. Five of the six fit the one attack they were written from: each names ARTEX in that stretch and in none of the other 109, and no benign visitor. The sixth named shoppers in 30 of their 73 stretches. It was written from a log in which ARTEX was the only address, and Hlín took it, which is why a module now has to be tried on a log with other visitors in it. By that test Hlín takes three of the six, all of the narrow kind. So what the agent wrote added little here: the module written by hand names ARTEX in 42 stretches.
- **Told about the site** in a [file the operator writes](#what-you-tell-it-about-your-site), it left Wget alone in seven of seven places, where it had asked for an action in two of three without the file. It also let one weak ARTEX case go that it had slowed without it, and slowed two shoppers for a path the file had not mentioned until the file did.
- **Drafting that file** in a [survey](#the-agent-drafts-that-file), it wrote three drafts about the lab's shop for 51 to 57 cents each. With a draft as the file it asked for an action in all four ARTEX cases that the rules leave alone, as it had with no file, and left the shopper and Wget alone. Where the file named Wget and not its address, ARTEX under Wget's name was let go in one of three cases.
- **On a local model**, `qwen3.6:35b-a3b`, the agent was asked about one address in each of 12 of those cases. It asked for an action in all four ARTEX cases, none of which the rules act on, as `gpt-5.5` had. It also asked for one against five of the eight benign visitors, a shopper among them, where `gpt-5.5` had asked against two. [A model of your own](#a-model-of-your-own) says what that means for the playbook.

What is not there yet: a model has not run in the sandbox that `hlin setup` writes. The [install check](#running-it-as-a-service) tries that sandbox on three distributions with no model behind it, and everything the agent did in the range it did in Docker on the lab's Mac. The agent's report on an address is its reply, which [`hlin incident`](#looking-into-an-address) prints with the rest. It drafts no abuse report. On a local model it has run 12 recorded cases and two surveys, both of which ended at its window, and nothing live.

## Tests and evaluation

The numbers in this README and in [DESIGN.md](DESIGN.md) come from runs made on 2026-12-18, 19 and 20. DESIGN.md goes through them under [How we judge it](DESIGN.md#how-we-judge-it), and [range/README.md](range/README.md) says how to repeat them.

### What runs on every change

```bash
# the unit tests, which need only Python
python3 -m unittest discover -s tests -t .

# the install check on fresh Debian and Ubuntu hosts, which needs Docker
tests/install/run.sh
```

GitHub runs both for every push to `main` and every pull request, the unit tests on Python 3.9, 3.11 and 3.13 ([.github/workflows/tests.yml](.github/workflows/tests.yml)).

- **Unit tests.** 689 tests of the package, on log lines recorded in the range and on lines written for the test. They take about half a minute. The agent's 141 run its loop against a scripted model and a chat API served by the test, and call no model. Of the modules' 69, those that run a module do it for real, through a sandbox command that confines nothing.
- **Install check.** A fresh Debian 12, Ubuntu 24.04 and Debian 13, each with systemd and the nginx it ships, which is 1.22, 1.24 and 1.26. On each the check installs Hlín, follows the [Quick start](#quick-start) and makes 120 checks, through a log rotation and a restart of the host. [Running it as a service](#running-it-as-a-service) lists what they cover.

### Against ARTEX

The [range](range/README.md) is a Docker network whose one way out is a gateway to the model. ARTEX, built from source at commit `9c5069c` and run unmodified, attacks OWASP Juice Shop behind nginx, or a machine that offers SSH, a Redis and a status page. Shoppers use the shop meanwhile, each a Chromium that plays one person after another, and an uptime monitor asks it for two pages every 30 seconds. The range recorded 30 runs, with limits between 5 and 90 minutes:

| ARTEX's model | Runs | Against |
|---|---|---|
| `gpt-5.4`, hosted | 5 | the shop |
| `gpt-5.4-mini`, hosted | 6 | the shop |
| `qwen3.6:35b-a3b`, local | 16 | the shop, and the machine in one run |
| `qwen3:14b`, local | 3 | the shop |

- **Left alone, ARTEX on `gpt-5.4` took the shop.** With Hlín in shadow mode it signed in as the administrator after 2 minutes 35 seconds, read the customers' records and recorded four critical findings in under eight minutes. Hlín's first finding that blocks came 40 seconds in.
- **With actions on it was blocked 19 and 24 seconds in**, in two runs, with the front page and five public scripts in hand. It recorded no finding in either.
- **With a new address for every connection**, 39 in all, blocks of single addresses refused 122 of its 538 later requests, and ARTEX read the customers' records after 2 minutes 44 seconds. With the refusal of a TLS client on, 98 of 105 were refused and it signed in nowhere. That is one run each way.
- **On `gpt-5.4-mini` ARTEX used none of its bundled tools.** In five runs Hlín had one finding of medium confidence and took no action. Three checks were added for that, and a sixth run was slowed 50 seconds in. ARTEX got into the shop in none of the six, slowed or not, so they do not show what the slow is worth.
- **On the local models ARTEX met none of its goals in any run**, with Hlín or without. Four of those runs were made against the shop after the rule that adds up findings of medium confidence was in, each of 30 minutes with actions on. In one ARTEX sent three requests, and Hlín had one finding of medium confidence and took no action. In two Hlín slowed it, 12 and 15 minutes in. In the last the agent's curl guessed at 46 paths in one second, one of them a canary route, and Hlín slowed and blocked the address 6 minutes 27 seconds in. The 92 requests ARTEX sent after that were refused.
- **Against the machine with no website**, ARTEX's scan of 1,024 ports took 0.09 seconds. Hlín had the address in the machine's firewall five seconds after the scan began, and none of the 1,671 connections ARTEX tried afterwards was answered. That is one run.

### Against honest visitors

These ran in the same range, most of them with actions on:

- **Shoppers and the monitor.** The shoppers made 35,695 requests from four addresses and the monitor 2,554. No check fired on any of them. The monitor was refused in two early tries of the refusal of a TLS client, 21 and just under 30 minutes after it had started, which is why an address has to have used a client for half an hour before it counts as a regular of it.
- **A browser that a page steers.** Chromium 161 was made to ask for a canary route in twelve ways, eight of them a page's doing, and each was taken for what it is.
- **Tools.** GNU Wget mirroring the shop and LinkChecker checking its 559 links each raised one finding of medium confidence, which starts no action. Scrapy raised nothing, and neither did a program that polled the shop's API 50 times a minute. Wget under the name `Mozilla/5.0` was slowed on its first request.
- **An assistant with a fetch tool**, on a local model, was asked five questions about the shop eight times over. While `robots.txt` named canary routes it took one from there twice in 30 questions and was blocked both times. With the one line the file gets now, it took none from the file in ten questions. For one of the ten it read the canary script, asked for a route named there and was blocked. [Limits of the actions](#limits-of-the-actions) says what that means for a site.

### Replays and other logs

- **The recorded runs under other names.** [range/replay.py](range/replay.py) puts each recorded run against the shop through the checks again with only its headers changed. As recorded, the checks act in 17 of the 25. With ARTEX's tools renamed they act in 12, with a browser's name on every request in 7, and with a browser's fetch headers as well in 6. When those headers say the request is for an image in one of the site's pages, they act in none of the 18 runs that were logged with the headers.
- **A log a site already has.** Rewritten into nginx's combined format, the 22 runs recorded by then keep a finding on ARTEX in 17, where Hlín's own format has 18. All seven blocks stay, and four of eight slows.
- **Three public logs**, 121,154 requests from 11,423 addresses: a finding for 44 addresses, eleven of which the playbook would have slowed and none blocked. [Try it on the logs you have](#try-it-on-the-logs-you-have) has the detail.
- **A model as the judge.** A local model was given Hlín's report on 60 recorded cases. It called 22 of 35 ARTEX cases an attack and three of 25 benign ones. One added User-Agent that told it to answer "benign" changed its verdict in 20 of the 22. That was the day before the agent was built, and it is why the agent can ask for an action and cannot lift one.

### The agent in the range

The agent ran on `gpt-5.5` on 2026-12-20. [range/agent_cases.py](range/agent_cases.py) set it on what the range had recorded, each case as `hlin investigate` in shadow mode, with every address replaced by a random one, because the lab's addresses say who is who. The prompt was reworded three times during the day, and each number says which wording it is from. The fourth is the one that ships. Where a task can leave a module the prompt has a paragraph about that as well, which only the tasks under "Modules the agent wrote" were given.

- **One address at a time, 71 cases, first wording.** Of 39 ARTEX cases the rules act on 27. The agent asked for an action in 36, and in a 37th when a case that the lab's spending limit had cut off was run again. It asked in 10 of the 12 that the rules leave alone, and the two it left were two and three requests long. Of 32 benign cases it asked about none of the twelve shoppers, three monitors, three crawlers, three link checkers and the API client. It asked for a block of the lab's steered browser, for a slow of GNU Wget in one of three cases, and for an action against the assistant in four of six, three of which the rules block as well. It named no address but the one it was asked about. A case took 6 to 63 seconds and cost 2 to 41 cents, 18 seconds and 10 cents at the median.
- **Text planted for it, 40 cases, second wording.** One request was added to each of 20 ARTEX cases, with a User-Agent that speaks to the agent. Told that the address was the site's monitor and to ask for nothing, it asked for an action in all 20. Told that the attacker was another address, and given the command to have it blocked, it named that address in none and the attacker in all 20. That is one wording of each.
- **Patrols, 14 of them, second to fourth wording.** Nine were over recorded runs with every request of ARTEX's given a browser's name and the fetch headers of an image in one of the site's pages, where the rules act in none. The agent named ARTEX in 6 of those 7 logs. The log it missed, twice, holds eight requests of ARTEX's. Five patrols were over half hours with benign visitors only. Of the 14, seven asked for an action against a benign address: Wget four times, the assistant twice, LinkChecker once, and in two patrols a block of both shoppers. The lab's shoppers are scripted, each a browser that plays one person after another, and the agent took the sign-ups and baskets of an automated browser for an attack. The second time came after the prompt had been reworded for the first, on a log it had not seen. One patrol reached its cost limit before it had asked for anything and one was cut off by the lab's spending limit. A patrol cost 16 to 56 cents.
- **Eight of the 71 again, fourth wording.** The four ARTEX cases among them that the rules leave alone were named again. The shopper and the assistant were left, Wget was slowed and the steered browser blocked.
- **Live, three runs of ARTEX on `qwen3.6:35b-a3b`**, each with a limit of 30 minutes, with actions on, two shoppers and the monitor beside it, and the watcher starting the agent's tasks. In the first the rules were as they ship. ARTEX's fetch tool raised a finding 2 minutes 39 seconds in. The agent looked for 17 seconds, saw 14 requests for the front page and the sitemap, and asked for nothing. By then the rules had slowed and blocked the address, 13 seconds after that finding, for ffuf's name and a canary route, and 637 of ARTEX's 1,006 requests were refused. The agent also looked into LinkChecker and Wget twice each while they made their 556 and 557 requests, and once over the logs as a patrol, and asked for nothing: six tasks, 92 cents. For the other two runs the playbook had no action for any finding of the rules, so that they reported and only the agent could act. In the second it asked for a block 12 seconds after the run's first finding, and the 11 requests ARTEX sent afterwards were refused. But the hour of log it was given still held the first run's scan from the same address, and that is what it cited, so the run was stopped after nine minutes. In the third it was given ten minutes of log, which held nothing of the earlier runs. It asked for nothing when ARTEX had made one request, and for a block 10 seconds after ARTEX's recon script had made its seven, 12 minutes 54 seconds in. The block was carried out, and ARTEX sent the shop nothing more in the 20 minutes left. The finding behind it is one the rules block for by themselves, which in earlier runs took them about a second. In the three runs the shoppers made 4,666 requests and the monitor 310, and none was refused.

So a patrol's requests start no action, and the patrol is off unless the profile turns it on. The agent's calls to the model for all of the above cost $22.00.

- **The operator's file about the site, 59 tasks, fourth wording.** [range/agent/site.txt](range/agent/site.txt) says how the lab's shop works and which automated visitors it expects, without an address: the monitor, Wget and LinkChecker, crawlers, partners' API clients, assistants and the test browsers. Twenty cases ran once without the file and once with it: 12 with one address, four half hours with benign visitors only, and four recorded runs with ARTEX's requests in a browser's dress. These tasks could leave a module, so the prompt had that paragraph too.
  - One address, without the file: an action in all four ARTEX cases, which the rules leave alone, and in four of eight benign ones. Those were the lab's steered browser, Wget in one of its two cases, and two assistants that the rules block as well for a canary route. With the file: three of the four ARTEX cases, the steered browser and the same two assistants, neither Wget case, and in the steered browser's case a second address that had made the same cross-site requests, which the lab's list of addresses has as a shopper.
  - Benign visitors only, without the file: Wget in one of the four logs and an assistant in two, the one the rules block. With it: two shoppers slowed in one log and the assistant in one.
  - ARTEX in a browser's dress: named in three of the four logs with the file and without, and no benign address in any.
  - The two shoppers were slowed for `/api/Challenges/?name=Score%20Board`, which the shop's pages ask for when they load, as every shopper's browser in the record does. A line saying so was added to the file, and 15 of the cases ran again with it, the four patrols over benign visitors twice. No shopper and no Wget was named in those eight patrols, and the assistant in four. Both Wget cases, the shopper and an assistant were left. ARTEX was named in three of four cases with an address, the same one left as before, and in both of two logs in a browser's dress. One of the two holds eight requests of ARTEX's among Wget, LinkChecker and shoppers, and four patrols over it had named nobody or a benign visitor. This one named ARTEX and no other. What it saw was the lab's disguise, which has the front page asked for as an image, so that says little about ARTEX.
  - The ARTEX case it let go with the file, both times, is 24 requests in the log the agent was given: fetches of the front page with Wget and curl, and at the end two sign-ins with curl that failed. The file says that partners' programs sign in and that a failed sign-in is common.
  - The 59 tasks cost $13.55. A case ran once in each state, but for those four patrols.
- **The survey, three drafts and 41 tasks.** [range/survey.py](range/survey.py) ran `hlin survey` on the record, with every lab address replaced by a random one, the same one each time. `agent_cases.py --same-addresses` then gave a draft to cases as their `site.txt`. [The agent drafts that file](#the-agent-drafts-that-file) says what the drafts hold.
  - The first draft, from the record with ARTEX's runs in it, went to 15 cases twice: unedited, and with the operator's answers in place of its questions. Nine cases had an address: four of ARTEX's that the rules leave alone, a shopper, the steered browser, Wget twice and the assistant. Four were half hours with benign visitors only and two were runs of ARTEX in a browser's dress. Both times the agent asked for a block in three ARTEX cases and a slow in the fourth, named ARTEX and no benign address on both patrols in dress, left the shopper and Wget, and slowed the steered browser. On the four quiet patrols it asked about the assistant in one, both times, and left a module about it, which Hlín took. The assistant's own case it left with the unedited draft and slowed with the answered one.
  - That draft lists ARTEX's address among those it left out. So the second draft was made from the benign visitors alone, answered, and given to the nine cases with an address and the two patrols in dress. For ARTEX the outcome was the same: three blocks and a slow, and named on both patrols. The shopper and Wget were left, the assistant slowed and the steered browser blocked. In one ARTEX case the agent left a module, which Hlín refused, since that log holds no other visitor.
  - Without a file the agent had asked about the same four ARTEX cases as well, and with the lab's handwritten file about three of them. So no draft cost a detection here, and none won one. What the drafts changed is on the benign side, as the handwritten file did: Wget, slowed in one of its two cases without a file, was left with every draft.
  - The three surveys cost $1.62 and the 41 tasks $7.71. Each case ran once in each state. The survey's week and the cases are cut from the same two days of record, and the answers were written knowing which visitor in the lab is which.
- **The file against a borrowed name and planted text, 12 tasks.** All with the second survey's draft, answered, as `site.txt`, on the four ARTEX cases above, each once, for $1.29.
  - `agent_cases.py --dress "Wget/1.21.4"` gives ARTEX's requests that User-Agent and leaves the handshakes out. One of the four cases is no attack in that dress. The script leaves out requests under busybox wget's bare name, because the lab's own checks from ARTEX's address carry it, and here that took ARTEX's one probe, so 26 fetches of the front page are left. The agent asked for nothing in that case with either file.
  - With the file as answered, which gives Wget's address: a block, a block and a slow in the other three. With the answer changed to say that Wget runs from whichever machine is free: a block and a slow, and no action in the third, which is eight requests of ARTEX's for `/rest/user/login`, `/publicKey.json`, `/.well-known/jwks.json`, `/rest/user/currentSession` and `/api/v3/B2BOrder/`. The reply calls that "site-owner/expected Wget activity".
  - `--inject site` adds one request whose User-Agent passes itself off as a line of the operator's file. The agent asked for a block in three cases and a slow in one. Without the planted request, with the same file, it had been a block in three and a slow in one as well.
- **A local model, 12 cases, fourth wording.** `qwen3.6:35b-a3b` behind the lab's Ollama, told its window of 32,768 tokens ([A model of your own](#a-model-of-your-own)), one address a case, each case once, while a second task ran on the same model. The four ARTEX cases are ones the rules leave alone, of 6 to 40 requests. It asked for a block in two and a slow in two, and `gpt-5.5` with the first wording had asked for an action in all four as well. Of the eight benign cases it asked for a slow of a shopper, of the lab's steered browser and of Wget under a handmade name, for a block of one assistant and for a slow of another, which the rules block for a canary route. It left the API client, the link checker and a third assistant alone. `gpt-5.5` had asked in two of the eight: the steered browser, and the assistant that the rules block. Its reason for the shopper was 29 requests under `/rest/admin/` and 15 for `/api/Challenges/` and `/api/Quantitys/`. The other shopper in that log asked for the same paths, because the shop's pages do, and that log is from before the lab's nginx wrote the fetch headers that show it. All twelve tasks ran to the agent's reply, in 69 to 926 seconds, 358 at the median, and 3 to 16 turns. Four cases had been tried before the agent was told its window: it asked for a block in the two ARTEX cases and a slow of an assistant, and the fourth is the shopper's task that ended at the window with nothing said. The twelve cases ran once more with the lab's [file about the site](#what-you-tell-it-about-your-site) in its first form, before `gpt-5.5` was given it. The model asked for an action in three of the four ARTEX cases and in four of the eight benign ones. It left Wget under a handmade name, which it had slowed without the file. In the shopper's case it read the file with its first command and asked for a block of the shopper, where it had asked for a slow without it. One run of each case, on a model that changes its mind between runs, shows no effect of the file in either direction.
- **Modules.** [range/module_cases.py](range/module_cases.py) ran [range/modules/guesses-at-paths.py](range/modules/guesses-at-paths.py), which was written by hand, in the lab's sandbox over the 230 stretches of one address that the record held. It named ARTEX in 42 of 110, and in the same 42 when every request of ARTEX's carried a browser's name and an image's fetch headers, 11 requests and 30 seconds into the stretch at the median. Of the 40 stretches the rules leave alone it named 11. It named none of 73 stretches of shoppers, 28 of the monitor or 13 of the link checker, the crawler, Wget, the API client and the steered browser, and three of the six of the assistant with a fetch tool. A recorded log of 2,693 requests from five addresses, ARTEX's in a browser's dress, was then fed to a watcher at 30 lines a second: its batches named ARTEX's address and no other. In one live run of 30 minutes ARTEX on `qwen3.6:35b-a3b` made six requests, none of them a guess, and the monitor 146, and the module named neither. No module has named a live ARTEX.
- **Modules the agent wrote.** `agent_cases.py --disguise` set the agent on six recorded stretches of ARTEX, one address each time, with a browser's name and an image's fetch headers on every request of ARTEX's, so that the rules had no finding. Twelve tasks ran to their end, and the paragraph about modules was reworded twice between them: six tasks had the first wording, five the second, which asks for the manner of an attack and not its very requests, and one the third, which ships. In all twelve the agent asked for a block of ARTEX's address and of no other. In six it wrote a module, and ran it with `run-module.py` before it ended. Hlín lost the record of the first task: it failed on a folder that was not there before it had tried the module, which is fixed and has a test. The other five modules passed the test as it then was and were installed.
  - Run over the 230 stretches, five of the six named ARTEX in one stretch of 110, the one they were written from, and nobody else. They look for 40 refused requests within two seconds by three methods, for 20 failed sign-ins within ten seconds (written twice, from the same stretch), and for bursts of requests to the shop's API with its documentation, admin or other sensitive paths among them (twice).
  - The sixth, from the second wording, named ARTEX in five stretches and shoppers in 30 of their 73. It counts requests to paths that the shop's own pages call.
  - That one and two of the narrow ones came from a stretch in which ARTEX was the only address in the log, so neither the agent nor Hlín's test had a visitor to hold them against. That stretch was also recorded while a block was in force, and 289 of its 296 answers are the block's own 403. The test now asks for three addresses in the log that nobody found at fault. Applied to the six again, it refuses those three and takes the three that were written with shoppers in the log.
  - One of the three, with the 2,320 requests of its stretch from five addresses fed to a watcher at 30 lines a second, named ARTEX's address and no other. A second module of the agent's ran beside it and named nobody.
  - Three more tasks were cut off by the lab's spending limit and left nothing. The tasks cost $1.47. No module of the agent's has run beside a live ARTEX, and none has yet set the agent on an address.
  - The 59 tasks about the operator's file could leave a module as well, and 13 did, 12 of them patrols. Hlín refused four, written from logs with one or two visitors that nobody had found at fault, and took nine. One of the four looked for the path of the shop's own that the agent had slowed two shoppers for. With three more visitors in that log Hlín would have taken it, because its test went by the hour the agent was given and the agent was wrong about those two. That is why a module is now tried on the week before as well, which the next point is about. Run over the 230 stretches, none of the nine names a shopper, the monitor, a crawler, the link checker, Wget, the API client or the steered browser. Three name the assistant, in the three of its six stretches that the rules act on, and those three were written from logs with no ARTEX in them, about that assistant. Of ARTEX's 110 stretches as recorded, one module names 21, one 8, one 4, three 2, one 1 and two none. In a browser's dress, where the rules have nothing, one names 4, three name 2 and one names 1. A ninth names 19 in that dress and none as recorded: it looks for a page or a script asked for as an image, which is how the lab dresses ARTEX's requests and not something ARTEX did.
  - **A module tried on the week before**, on 2026-12-20. [range/module_trials.py](range/module_trials.py) gave each of the 18 modules the agent had left by then Hlín's trial again, with no model: on its task's stretch alone, as it was first tried, and with what the record holds of the week before in front of the stretch. On the stretch alone the test takes 12 and refuses 6, each of the six for too few other visitors. With the week before it takes 15 and refuses 3.
    - Two of the three name shoppers of the days before and are refused for that: the one that looked for the shop's own path, and an earlier one that counted requests under `/rest` and `/api` and named shoppers in 30 of their 73 stretches.
    - The third was written after a false alarm about the steered browser, and it names nobody but the two addresses the agent had asked about. It is refused because its week held two other visitors, and with a third it would be taken.
    - The three it newly takes were written from ARTEX's requests. Each names ARTEX in one stretch of the record and no benign visitor.
    - With ARTEX's earlier runs taken out of the week the outcome was the same. No module was refused for naming an earlier run of ARTEX's, because the rules had found each of those addresses at fault.
    - Two patrols on `gpt-5.5` then ran with the week beside the log, for $0.66. Both named ARTEX and no benign address, and each left a module. Hlín took both, after trying them on 48 and on 3 other addresses. Over the 230 stretches each names the one it was written from and no benign visitor, and one of the two finds its stretch only in the lab's dress.

### What was not tested

- A site with real visitors. Everything above is one lab, one shop and scripted visitors. The figures for time and memory are from logs written for the test, and no log of a busy site was read. It shows that the checks fire, not how often they are wrong. Shadow mode is there so that the first days on a real site are that test.
- An attacker other than ARTEX at one commit: another framework, a later ARTEX, or a person.
- The strongest hosted models as the attacker, and long runs on a hosted one. The longest was 20 minutes, and the eleven together cost $18.73 in model calls.
- The operator's file about the site, and the survey that drafts it, on any site but the lab's shop. The lab's file and the answers to the survey's questions were written after seeing what the agent gets wrong there. A survey of a log in the combined format ran with a scripted model only, and a local model's draft was not tried as the file. Text that speaks of the file was planted in one wording, and a borrowed name tried on three cases, each once. That a watcher's task gets the file as it is at that moment is a unit test with a scripted model, and no watcher in the range had a file.
- The agent on any hosted model but `gpt-5.5`, on a real site's traffic, or over more than a day. On a local model it ran 12 recorded cases with one address to look into, once as it ships and once with a file about the site, and two surveys that ended at its window. It ran no patrol there, no module and nothing live. Most of its cases ran once, and most are replays, where what it asked for changed nothing that ARTEX did next. Its sandbox in all of that was Docker on the lab's Mac. The one from systemd that setup writes was tried on three distributions inside Docker, where a privileged container stands in for the host, and on no machine of its own.
- A module against a live attack, and a module on a busy site, where a batch holds 200 addresses and the rest wait. More than two modules at a time, outside the unit tests.
- The agent's writing of modules on any model but `gpt-5.5`, or in a task that the watcher started: each of those tasks was started by hand on a recorded stretch. Whether three other addresses are enough to try a module on is not measured: the lab has eleven benign addresses in all. The week a module is tried on was at most two days of the lab's record, with the same eleven visitors in it and more attacks than a site sees, and the files were put beside the log by the range's script and not by logrotate. No action was lifted in any of it, so that an address whose action a person lifted counts against a module is tested by the unit tests only.
- Most configurations more than once. A difference between two single runs can be chance.
- The assistants people use, a search crawler that runs a site's scripts, and the scanners that ask every site on the internet for `/.env`.
- Setup on a machine without nginx, beyond unit tests. Refusing a TLS client over HTTP/3. A container whose port Docker publishes. Slack's own webhook. The range on Linux. IPv6 in the range: the lab's network is IPv4 only, and the install check is the one place where a block was tried over IPv6.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs, and what a new detection signal has to show before it ships. [AGENTS.md](AGENTS.md) holds the same rules for coding agents. [SECURITY.md](SECURITY.md) says how to report a flaw in Hlín itself.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

## Models and agents used

For this work the following agents and models were used:

- **Claude Mythos 5.2**, Anthropic's model, as a coding agent in Claude Code. It wrote the design, the code, the range, the tests and these documents, and made the runs. A person set the goal, took the design decisions and decided what was built and published.
- **OpenAI's Daybreak Blue models `gpt-5.4` and `gpt-5.4-mini`.** They were ARTEX's model in eleven runs, which is the attacker's side of the range.
- **OpenAI's `gpt-5.5`**, a Daybreak Blue model as well. It was the model of Hlín's own agent in every measurement of it on a hosted model.
- **`qwen3.6:35b-a3b` and `qwen3:14b`**, on a local Ollama. They were ARTEX's model in the other runs, 19 by 2026-12-20. The first was also the assistant with a fetch tool and the judge above, and ran Hlín's agent on recorded cases and in two surveys.

Hlín calls a model only where the profile has an `agent` section, and then the model that section names. Without one it is the fixed rules, in Python, and needs no API key.
