"""The sandbox the lab gives hlin's agent: a container for each command.

    words(package, wrapper)   the "shell" words for the "agent" section of a profile

The container has the agent's folder as its working directory and nothing
else of this machine but hlin's code, read-only, so that the agent has
`hlin incident` and `hlin report` for the copy of the logs in that folder.
It has no network. Each command gets a new container, and only the folder
is kept from one to the next.

The lab runs on a Mac with Docker, where this is the confinement at hand.
On a server the same words can name any program that confines a command.
"""
import os

IMAGE = "python:3.12-slim-bookworm"


def words(package, wrapper):
    """`package` is the folder of hlin's code, and `wrapper` the script that runs it under the name hlin."""
    return ["docker", "run", "--rm", "--network", "none", "--memory", "1g", "--pids-limit", "256",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "%d:%d" % (os.getuid(), os.getgid()),
            "-v", "{workspace}:/work", "-w", "/work", "-e", "HOME=/work",
            "-v", "%s:/opt/hlin/hlin:ro" % package, "-e", "PYTHONPATH=/opt/hlin",
            "-v", "%s:/usr/local/bin/hlin:ro" % wrapper,
            IMAGE, "timeout", "-s", "KILL", "{seconds}", "sh", "-c"]
