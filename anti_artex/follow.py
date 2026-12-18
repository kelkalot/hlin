"""Read a log file as it grows, and keep reading when it is rotated."""
import os
import time

# logrotate renames a log and only then tells the program writing it to open
# the new one. Until that program does, its lines still go to the old file.
OLD_FILE_SECONDS = 5.0


def _new_lines(handle, partial):
    """The complete lines added to an open file, and the unfinished one after them."""
    lines = (partial + handle.read()).split("\n")
    partial = lines.pop()
    return lines, partial


class Follower:
    """New complete lines of a file, each time `lines` is called.

    The file may not exist yet, may be replaced by a new one of the same name
    (rotation by rename), or may be cut back to nothing (rotation by
    truncation). A replaced file is read for a few seconds more. A last line
    with no newline yet is held back until the rest of it arrives.
    """

    def __init__(self, path, from_start=False, clock=time.monotonic):
        self.path = path
        self._from_start = from_start
        self._clock = clock
        self._file = None
        self._inode = None
        self._partial = ""
        self._old = None    # a replaced file: (handle, its unfinished line, when to let go of it)

    def _open(self, at_end):
        try:
            handle = open(self.path, errors="replace")
        except OSError:
            return False
        if at_end:
            handle.seek(0, os.SEEK_END)
        self._file = handle
        self._inode = os.fstat(handle.fileno()).st_ino
        self._partial = ""
        return True

    def close(self):
        if self._file is not None:
            self._file.close()
            self._file = None
        if self._old is not None:
            self._old[0].close()
            self._old = None

    def _read(self):
        lines, self._partial = _new_lines(self._file, self._partial)
        return lines

    def _read_old(self):
        handle, partial, until = self._old
        lines, partial = _new_lines(handle, partial)
        if self._clock() >= until:
            handle.close()
            self._old = None
        else:
            self._old = (handle, partial, until)
        return lines

    def lines(self):
        lines = self._read_old() if self._old is not None else []

        if self._file is None:
            # Only the first file is joined at its end. One that appears later
            # is new, and all of it is wanted.
            opened = self._open(at_end=not self._from_start)
            self._from_start = True
            if not opened:
                return lines

        lines += self._read()
        try:
            now = os.stat(self.path)
        except OSError:
            return lines
        if now.st_ino != self._inode:
            # Replaced. What the old file held has just been read, and it is
            # kept open for what is still to be written to it.
            if self._old is not None:
                self._old[0].close()
            self._old = (self._file, self._partial, self._clock() + OLD_FILE_SECONDS)
            self._file = None
            if self._open(at_end=False):
                lines += self._read()
        elif now.st_size < self._file.tell():
            # Cut back to nothing and started again.
            self._file.seek(0)
            self._partial = ""
            lines += self._read()
        return lines
