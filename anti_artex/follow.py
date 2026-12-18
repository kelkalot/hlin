"""Read a log file as it grows, and keep reading when it is rotated."""
import os


class Follower:
    """New complete lines of a file, each time `lines` is called.

    The file may not exist yet, may be replaced by a new one of the same name
    (rotation by rename), or may be cut back to nothing (rotation by
    truncation). A last line with no newline yet is held back until the rest
    of it arrives.
    """

    def __init__(self, path, from_start=False):
        self.path = path
        self._from_start = from_start
        self._file = None
        self._inode = None
        self._partial = ""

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

    def _read(self):
        text = self._partial + self._file.read()
        lines = text.split("\n")
        self._partial = lines.pop()
        return lines

    def lines(self):
        if self._file is None:
            # Only the first file is joined at its end. One that appears later
            # is new, and all of it is wanted.
            if not self._open(at_end=not self._from_start):
                self._from_start = True
                return []
            self._from_start = True

        lines = self._read()
        try:
            now = os.stat(self.path)
        except OSError:
            return lines
        if now.st_ino != self._inode:
            # Replaced. What was left of the old file has just been read.
            self._file.close()
            if self._open(at_end=False):
                lines += self._read()
            else:
                self._file = None
        elif now.st_size < self._file.tell():
            # Cut back to nothing and started again.
            self._file.seek(0)
            self._partial = ""
            lines += self._read()
        return lines
