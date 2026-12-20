"""Modules: checks kept as files beside the profile, which the watcher runs on what each address sends.

A module is one Python file with one function, look(requests). It is given
what one address sent lately and returns a sentence if that is the
behaviour it looks for (run_module.py has the details). The agent writes a
module when it has found something that the next address would do too, and
an operator can write one as well.

A module is code that a model wrote after reading text an attacker chose,
so it never runs in this process. It runs in the agent's sandbox, through
the same command from the profile, on a copy of the requests in a folder
that is thrown away afterwards. The one thing taken from a run is which
addresses the module names, and only an address whose requests it was
given can be named. What it names goes to the gate as a finding called
"module-" and the module's name. The playbook has no action for such a
finding unless the profile gives it one, so by itself it is reported and,
where the watcher has the agent, looked into.
"""
import collections
import glob
import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
from dataclasses import dataclass, field

from . import agent, events, run_module

PREFIX = "module-"
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
NAME_LENGTH = (3, 40)
SUMMARY = re.compile(r'"""(\S.*?)"""\s*')
SUMMARY_SHOWN = 200
MODULE_BYTES = 20000
MODULES_KEPT = 8                    # modules run; a file beyond these is left out and said to be
TRY_SECONDS = 300                   # one module over a whole log
RUN_SECONDS = 20                    # one module over one batch
# The watcher hands the modules a batch this often while requests come: the
# addresses that sent something since the last one, each with its latest
# requests. The sandbox is started once for each module and batch, which in
# the range took about a second with Docker.
BATCH_SECONDS = 15
BATCH_ADDRESSES = 200               # in one batch; the rest wait for the next
LINES_KEPT = 100000                 # of the access log, for all addresses together; the longest silent go first
STRIKES = 3                         # runs in a row that did not finish, after which a module is not run
FLAGS_AN_HOUR = 20                  # addresses a module may name in an hour; past that it rests
NAMED_SECONDS = 24 * 3600           # how long a module is not asked again about an address it named
FLAGS_READ = 1000                   # of one run
MODULES_A_TASK = 2                  # modules one task of the agent's can leave
OTHERS_NEEDED = 3                   # addresses nobody found at fault that a module of the agent's is tried on
TRIED_SECONDS = 7 * 24 * 3600       # how far back the logs go that it is tried on, where the site has kept them


def named(text):
    """Whether `text` can be a module's name."""
    return (isinstance(text, str) and NAME.fullmatch(text) is not None
            and NAME_LENGTH[0] <= len(text) <= NAME_LENGTH[1])


def signal(name):
    """What a finding of the module `name` is called, in the audit log and in a playbook."""
    return PREFIX + name


def is_signal(text):
    return isinstance(text, str) and text.startswith(PREFIX) and named(text[len(PREFIX):])


def summary(text):
    """What a module says it looks for: its first line, which has to be a docstring of one line.

    Read as text and not by parsing the file as Python, which this process
    does with no module.
    """
    first = SUMMARY.fullmatch(text.split("\n", 1)[0])
    if first is None:
        raise ValueError('its first line has to be a docstring of one line that says what it looks for, '
                         'such as """Asks for one basket after another by number."""')
    return events.printable(first.group(1).strip())[:SUMMARY_SHOWN]


@dataclass(frozen=True)
class Module:
    name: str
    summary: str
    text: str


def check(name, text):
    """A Module from a name and a file's text. Raises ValueError for one that cannot be used."""
    if not named(name):
        raise ValueError("a module's name is %d to %d small letters and digits, with hyphens between them"
                         % NAME_LENGTH)
    if len(text.encode("utf-8", "replace")) > MODULE_BYTES:
        raise ValueError("it is larger than %d bytes" % MODULE_BYTES)
    return Module(name, summary(text), text)


def installed(folder):
    """The modules in `folder`, by name: ([Module], [(file, why it is left out)])."""
    try:
        files = sorted(name for name in os.listdir(folder) if name.endswith(".py"))
    except OSError:
        return [], []
    found, left_out = [], []
    for file in files:
        path = os.path.join(folder, file)
        try:
            if len(found) >= MODULES_KEPT:
                raise ValueError("%d modules are in the folder already, which is the most that are run" % MODULES_KEPT)
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise ValueError("it is no regular file")
            if os.path.getsize(path) > MODULE_BYTES:
                raise ValueError("it is larger than %d bytes" % MODULE_BYTES)
            with open(path, encoding="utf-8", errors="replace") as handle:
                found.append(check(file[:-3], handle.read()))
        except (OSError, ValueError) as error:
            left_out.append((file, str(error)))
    return found, left_out


@dataclass
class Outcome:
    flagged: list = field(default_factory=list)     # [(address, why, the time of its last request shown)]
    addresses: int = 0                              # that the module was asked about
    calls: int = 0
    errors: list = field(default_factory=list)      # what look() raised, for the first few
    problem: str = ""                               # why the run did not finish, if it did not


def run(words, folder, text, lines, addresses=None, latest=False, seconds=TRY_SECONDS):
    """Run a module's text over access-log lines, in the sandbox that `words` start. Returns an Outcome.

    `addresses` are those the lines are from, where the caller knows them.
    A flag for any other address is dropped: a module is shown no address,
    and one that prints a flag of its own making can only name somebody
    whose requests were in front of it.
    """
    os.makedirs(folder, mode=0o700, exist_ok=True)
    work = tempfile.mkdtemp(prefix="run-", dir=folder)
    try:
        known = set(addresses) if addresses is not None else set()
        with open(os.path.join(work, "requests.log"), "w", encoding="utf-8", errors="replace") as handle:
            for line in lines:
                if addresses is None:
                    try:
                        known.add(json.loads(line)["src"])
                    except (ValueError, KeyError, TypeError):
                        continue
                handle.write(line if line.endswith("\n") else line + "\n")
        with open(os.path.join(work, "module.py"), "w", encoding="utf-8", errors="replace") as handle:
            handle.write(text)
        shutil.copyfile(run_module.__file__, os.path.join(work, "run-module.py"))
        ended, output = agent.Shell(words, work).run(
            "python3 -I run-module.py module.py requests.log" + (" --latest" if latest else ""), seconds)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    outcome = Outcome()
    finished = False
    seen = set()
    for line in output.splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        src = entry.get("flag")
        if isinstance(src, str) and src in known and src not in seen and len(seen) < FLAGS_READ:
            seen.add(src)
            at = entry.get("at")
            outcome.flagged.append((src, events.printable(str(entry.get("why") or ""))[:run_module.WHY_KEPT],
                                    float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) else 0.0))
        elif "error" in entry and len(outcome.errors) < run_module.ERRORS_SHOWN:
            outcome.errors.append(events.printable(str(entry["error"]))[:run_module.WHY_KEPT])
        elif entry.get("done") is True:
            finished = True
            outcome.addresses, outcome.calls = (
                entry[name] if isinstance(entry.get(name), int) else 0 for name in ("addresses", "calls"))
    if ended == "timeout":
        outcome.problem = "it was still running after %d seconds" % seconds
    elif ended == "not started":
        outcome.problem = output
    elif not finished:
        outcome.problem = outcome.errors[0] if outcome.errors else (
            "it ended before it had gone through the requests: %s"
            % (events.printable(output.strip()[-200:]) or "exit status %s" % ended))
    return outcome


def logs_tried(access_logs, since, room):
    """The access logs a module of the agent's is tried on, oldest first: those given, and before them what
    logrotate has put away of them since `since`.

    logrotate names such a file after the log, with a number or a date behind
    a dot or a hyphen, and may compress it. The newest are taken first, until
    the files taken hold `room` bytes.
    """
    given = [str(path) for path in access_logs or ()]
    known = {os.path.realpath(path) for path in given}
    older = []
    held = 0
    for path in given:
        try:
            held += os.path.getsize(path)
        except OSError:
            pass
        for name in glob.glob(glob.escape(path) + ".*") + glob.glob(glob.escape(path) + "-*"):
            try:
                if os.path.realpath(name) not in known and os.path.isfile(name) and os.path.getmtime(name) >= since:
                    known.add(os.path.realpath(name))
                    older.append((os.path.getmtime(name), os.path.getsize(name), name))
            except OSError:
                continue
    taken = []
    for _, size, name in sorted(older, reverse=True):
        if held >= room:
            break
        taken.append(name)
        held += size
    return taken[::-1] + given


def refusal(outcome, asked, at_fault, others, lifted=()):
    """Why a module the agent wrote is not taken, going by its run over the site's logs, or None.

    `asked` are the addresses the agent asked an action for in the task, and
    `at_fault` those the rules have a finding of high confidence on, or an
    action was recorded against, in the logs the module was tried on. The
    module has to name one of the first and nobody outside the two. The
    agent said who attacked in the hour it was given, and a check that
    misses them all is not the check it meant to write.

    The logs go back up to TRIED_SECONDS, which is further than the agent
    saw. So whom else the module names is not the agent's word: a check
    for something honest visitors do names those of the days before, and
    is refused for it. `lifted` are the addresses whose action a person
    lifted in that time. Naming one of them is naming somebody a person
    has cleared.

    `others` is how many addresses outside `asked` and `at_fault` sent
    requests in those logs. Naming none of them says something only if
    there are some, so a module tried on fewer than OTHERS_NEEDED is not
    taken.
    """
    if outcome.problem:
        return outcome.problem
    if outcome.errors:
        return "it failed on an address's requests: %s" % outcome.errors[0]
    names = {src for src, _, _ in outcome.flagged}
    cleared = sorted(names & set(lifted))
    if cleared:
        return ("it names %d address(es) whose action a person lifted in that time: %s"
                % (len(cleared), ", ".join(cleared[:5])))
    if not names & set(asked):
        return "it names none of the addresses the agent asked an action for"
    wrongly = sorted(names - set(asked) - set(at_fault))
    if wrongly:
        return ("it also names %d address(es) that neither the agent nor the rules found at fault: %s"
                % (len(wrongly), ", ".join(wrongly[:5])))
    if others < OTHERS_NEEDED:
        return ("they hold %d address(es) that nobody found at fault, and a module is taken once it was tried on "
                "%d or more and named none" % (others, OTHERS_NEEDED))
    return None


def install(folder, module):
    """Put a module where the watcher runs them from. Raises ValueError if it has no place there."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if len(installed(folder)[0]) >= MODULES_KEPT:
        raise ValueError("%d modules are installed, which is the most that are run" % MODULES_KEPT)
    try:
        fd = os.open(os.path.join(folder, module.name + ".py"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # An operator may have read that one and given it a row in the playbook.
        raise ValueError("a module of that name is installed, and no module is written over")
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as handle:
        handle.write(module.text)


class Modules:
    """Runs the installed modules on the addresses that send requests, a batch at a time, beside the watcher's loop.

    `skip(address)` says whom not to ask about, which is the protected
    list: no action reaches those. `run` is the function above.
    """

    def __init__(self, folder, words, work, skip=lambda src: False, clock=time.time, run=run):
        self.folder = folder
        self._words = words
        self._work = work
        self._skip = skip
        self._clock = clock
        self._run = run
        self._recent = collections.OrderedDict()    # address -> [its latest lines, when it last sent one]
        self._lines = 0
        self._waiting = collections.OrderedDict()   # the addresses that sent something since they were last asked about
        self._batch = None                          # the thread that runs the batch under way
        self._results = []
        self._began = 0.0
        self._named = {}                            # (module, address) -> when the module named it
        self._flags = {}                            # module -> when it named each address of the last hour
        self._strikes = collections.Counter()       # module -> runs in a row that did not finish
        self._stopped = {}                          # module -> the text it had when it was stopped
        self._told = set()
        # What a watcher that was stopped in the middle of a batch left behind.
        try:
            for name in os.listdir(work):
                path = os.path.join(work, name)
                if name.startswith("run-") and os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path, ignore_errors=True)
        except OSError:
            pass

    def saw(self, requests, lines):
        """Told of the requests of each round, with the line of the access log each one is from."""
        now = self._clock()
        for request, line in zip(requests, lines):
            src = request.src
            if self._skip(src):
                continue
            entry = self._recent.get(src)
            if entry is None:
                entry = self._recent[src] = [collections.deque(maxlen=run_module.REQUESTS_SHOWN), now]
            else:
                self._recent.move_to_end(src)
            self._lines += len(entry[0]) < entry[0].maxlen
            entry[0].append(line)
            entry[1] = now
            self._waiting[src] = True
        while self._recent and (self._lines > LINES_KEPT
                                or now - next(iter(self._recent.values()))[1] > run_module.WINDOW_SECONDS):
            src, (dropped, _) = self._recent.popitem(last=False)
            self._lines -= len(dropped)
            self._waiting.pop(src, None)

    def start_over(self, src):
        """Let the modules name `src` again: an action against it has run out."""
        for key in [key for key in self._named if key[1] == src]:
            del self._named[key]

    def busy(self):
        return self._batch is not None and self._batch.is_alive()

    def step(self):
        """Take in a batch that has ended and start the next one if it is due.

        Returns what the modules found, [(module, address, why, when)], and
        what there is to tell the operator, as lines of text.
        """
        now = self._clock()
        found, said = [], []
        if self._batch is not None and not self._batch.is_alive():
            self._batch = None
            for module, outcome in self._results:
                if outcome.problem:
                    self._strikes[module.name] += 1
                    if self._strikes[module.name] >= STRIKES:
                        del self._strikes[module.name]
                        self._stopped[module.name] = module.text
                        said.append("the module %s did not finish %d times in a row and is not run again until its "
                                    "file is changed or the watcher is started again: %s"
                                    % (module.name, STRIKES, outcome.problem))
                    continue
                self._strikes.pop(module.name, None)
                for src, why, at in outcome.flagged:
                    if (module.name, src) not in self._named:
                        self._named[module.name, src] = now
                        self._flags.setdefault(module.name, collections.deque()).append(now)
                        found.append((module, src, why, at))
            for key in [key for key, when in self._named.items() if now - when > NAMED_SECONDS]:
                del self._named[key]
        if self._batch is not None or not self._waiting or now - self._began < BATCH_SECONDS:
            return found, said

        modules, left_out = installed(self.folder)
        for file, why in left_out:
            if (file, why) not in self._told:
                self._told.add((file, why))
                said.append("%s in %s is not run as a module: %s" % (file, self.folder, why))
        jobs = []
        for module in modules:
            if self._stopped.get(module.name) == module.text:
                continue
            flags = self._flags.get(module.name, ())
            while flags and now - flags[0] >= 3600:
                flags.popleft()
            resting = (module.name, "rests")
            if len(flags) >= FLAGS_AN_HOUR:
                if resting not in self._told:
                    self._told.add(resting)
                    said.append("the module %s has named %d addresses within an hour and is not run until that "
                                "hour is over. That is a wide attack, or a module that names too many: read it"
                                % (module.name, len(flags)))
                continue
            self._told.discard(resting)
            jobs.append(module)
        self._began = now
        if not jobs:
            self._waiting.clear()
            return found, said
        asked = [src for src, _ in zip(self._waiting, range(BATCH_ADDRESSES))]
        for src in asked:
            del self._waiting[src]
        lines = [line for src in asked for line in self._recent[src][0]]
        self._results = []
        self._batch = threading.Thread(target=self._go, args=(jobs, lines, set(asked)), daemon=True)
        self._batch.start()
        return found, said

    def _go(self, jobs, lines, addresses):
        for module in jobs:
            # An address it has named is not put before it again.
            mine = addresses - {src for name, src in list(self._named) if name == module.name}
            try:
                outcome = self._run(self._words, self._work, module.text, lines, addresses=mine, latest=True,
                                    seconds=RUN_SECONDS)
            except OSError as error:
                outcome = Outcome(problem="its run could not be set up: %s" % error)
            self._results.append((module, outcome))
