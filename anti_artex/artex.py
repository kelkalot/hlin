"""What ARTEX itself gives away, read from its source and seen in the test range.

Everything here was checked against ARTEX at commit 9c5069c (the commit the
range pins). An attacker can change any of it, so none of it is proof of
absence. A stock install does not change it.
"""

# Strings ARTEX puts in the User-Agent of requests to a target.
USER_AGENT_MARKS = {
    # skills/api-recon/scripts/harvest_static.py and spider_mpa.py send
    # "Mozilla/5.0 (spa-api-recon)" and "Mozilla/5.0 (spa-api-recon spider)".
    "spa-api-recon": "ARTEX's api-recon skill",
}

# config/task_user_agents.go: an operator can have a task announce itself as
# "ARTEX-Assessment/1.0", with an optional "(engagement=...)". It says who is
# testing, not that the test is hostile, so it is reported apart from the rest.
ANNOUNCED_ASSESSMENT = "ARTEX-Assessment/"

# The third part of a JA4 fingerprint covers the TLS extensions and signature
# algorithms a client offers. This is the value for Go's crypto/tls as built
# into ARTEX (Go 1.26.12), measured in the range for both ARTEX's own probe
# and its recording proxy. Tools inside ARTEX's worker reach the target
# through that proxy, so their requests name curl or a browser in the
# User-Agent while the handshake is Go's.
#
# Other Go versions may give other values. Only this one has been measured.
GO_TLS_JA4_C = {"ab7e3b40a677"}

# User-Agent beginnings of clients that are not written in Go, so a Go
# handshake under one of them means something sits in between or the name is
# false.
NOT_GO_CLIENTS = ("curl/", "Wget/", "python-requests/", "Python-urllib/", "python-httpx/",
                  "Mozilla/", "Opera/", "node-fetch", "axios/", "okhttp/", "Java/", "libwww-perl/")
