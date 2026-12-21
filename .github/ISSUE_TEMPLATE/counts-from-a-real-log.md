---
name: Counts from a real log
about: What `hlin report --counts` printed on a site's own access log
title: "Counts from "
---

Hlín has been tested in one lab and on four public logs. Nobody who knows those sites has said what the flagged addresses were, and the output of one command is enough to add a site where someone can. Leave out anything that names a visitor: no address, no path, no User-Agent.

**The site, in a few words.** A shop, a forum, an API, a blog, and roughly how many requests a day.

**The log.** nginx or Apache, the combined format or Hlín's own, and how many days it covers.

**The commit of Hlín you ran.** `git rev-parse --short HEAD` in the checkout.

**What the command printed.**

```
hlin report --counts --access-log ...
```

**What the flagged addresses turned out to be, as far as you looked.** How many were scanners or attacks, and how many were visitors, monitors, crawlers or tools you know. A finding on an honest client is the most useful part: say which finding it was and what kind of client, in words and without the address.
