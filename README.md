# anti-artex

anti-artex is a defence against attacks run by LLM agent frameworks, starting with [ARTEX](https://github.com/BaaRai/ARTEX). The aim is to detect an agent-driven attack, slow it, feed it false leads and contain it, acting only on the systems it protects.

The design is in [DESIGN.md](DESIGN.md). It is being built in the order given there, and this is what exists so far:

- A [test range](range/README.md) where ARTEX attacks a vulnerable shop on a sealed network, beside benign shoppers, while every packet and request is recorded.
- A [sensor](sensor/README.md): Zeek with JA4 TLS fingerprints.
- The first detection, which works on log files after the fact. It does not yet watch live traffic, and nothing responds to what it finds.

## What it detects today

Three things, none of them dependent on how fast the attacker's model is. The second and third have been seen in ARTEX's traffic in the range. The canary has been tested against ARTEX's own extraction code and on a proxy, and not yet in a live attack.

- **Canary routes.** `canary` makes API paths that look like your site's own, puts them in a small script for your proxy to add to each page, and has the proxy answer them. Browsers never request them. Tools that harvest endpoints from JavaScript do, and ARTEX's `api-recon` skill is one.
- **ARTEX's own marks** in the User-Agent, taken from its source.
- **A client name that does not fit its TLS handshake.** ARTEX's recording proxy re-does the handshake with Go's TLS library, so a request that says `curl` or `Mozilla` arrives with Go's fingerprint.

```bash
# make canary routes from the paths in your nginx access log
python3 -m anti_artex canary --access-log access.log --secret-file anti-artex.secret --out canary/

# list the addresses that look like an agent-driven attack
python3 -m anti_artex report --access-log access.log --ssl-log ssl.log --canary canary/canary.json
```

The access log has to be in the JSON format defined in [range/edge/nginx.conf](range/edge/nginx.conf), and `ssl.log` comes from the sensor. Python 3.9 or later, no other dependencies.

On everything the range has recorded so far the report flags the attacker's address and neither of the two shoppers. That is one attacker, one target and a few hundred requests, so it shows the signals work, not how often they are wrong.

```bash
python3 -m unittest discover -s tests -t .
```

Licensed under Apache-2.0. See [LICENSE](LICENSE).
