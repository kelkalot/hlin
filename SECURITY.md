# Security

Hlín runs as root beside your proxy and acts on what strangers send to your site. A flaw in it can be turned against the site it protects, so some reports should reach the maintainer before anyone else reads them.

## Report in private

Use **Report a vulnerability** under the repository's Security tab, and open no public issue, for anything that turns Hlín against the site it runs on:

- a way for someone outside to get other visitors slowed, blocked or refused, beyond what the README lists under [Limits of the actions](README.md#limits-of-the-actions)
- text from a request that is carried out, or shown as markup: in a webhook message, on the dashboard, in a terminal, or in a file nginx reads
- reading the dashboard or pressing its undo button without the token
- making the service write or run something it was not set up to. It runs as root, writes in three folders and runs the one reload command in the profile

## Report in the open

A way to attack a site without Hlín noticing is a gap in detection, and an attacker finds it by trying. Open an ordinary issue for it, and say what you ran, so that it can be repeated in the [range](range/README.md).

## What to send

The commit you ran, your profile with the webhook's address taken out, and the request or log line that sets the problem off. Put anything an attacker wrote in a code block or an attachment.
