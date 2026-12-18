"""Following a log file through the things that happen to log files."""
import os
import tempfile
import unittest

from anti_artex.follow import Follower


class Following(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "access.log")

    def tearDown(self):
        self.folder.cleanup()

    def follow(self, **options):
        self.now = 0.0
        follower = Follower(self.path, clock=lambda: self.now, **options)
        self.addCleanup(follower.close)
        return follower

    def write(self, text, mode="a"):
        with open(self.path, mode) as handle:
            handle.write(text)

    def test_joins_an_existing_file_at_its_end(self):
        self.write("old\n")
        follower = self.follow()
        self.assertEqual(follower.lines(), [])
        self.write("new\n")
        self.assertEqual(follower.lines(), ["new"])

    def test_from_start_reads_what_is_already_there(self):
        self.write("one\ntwo\n")
        self.assertEqual(self.follow(from_start=True).lines(), ["one", "two"])

    def test_holds_back_a_line_until_it_is_whole(self):
        follower = self.follow(from_start=True)
        self.write('{"ts":1,')
        self.assertEqual(follower.lines(), [])
        self.write('"src":"x"}\n')
        self.assertEqual(follower.lines(), ['{"ts":1,"src":"x"}'])

    def test_a_file_that_appears_later_is_read_from_its_start(self):
        follower = self.follow()
        self.assertEqual(follower.lines(), [])
        self.write("first\n")
        self.assertEqual(follower.lines(), ["first"])

    def test_rotation_by_rename_loses_nothing(self):
        self.write("a\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a"])
        self.write("b\n")
        os.rename(self.path, self.path + ".1")
        self.write("c\n", mode="w")
        self.assertEqual(follower.lines(), ["b", "c"])
        self.write("d\n")
        self.assertEqual(follower.lines(), ["d"])

    def test_lines_written_to_the_old_file_after_a_rotation_are_still_read(self):
        # logrotate renames the log, and nginx goes on writing to it until it is told to reopen.
        self.write("a\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a"])
        with open(self.path, "a") as nginx:
            os.rename(self.path, self.path + ".1")
            self.write("", mode="w")
            self.assertEqual(follower.lines(), [])
            nginx.write("late\n")
            nginx.flush()
            self.write("new\n")
            self.assertEqual(follower.lines(), ["late", "new"])

    def test_the_old_file_is_let_go_after_a_few_seconds(self):
        self.write("a\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a"])
        with open(self.path, "a") as nginx:
            os.rename(self.path, self.path + ".1")
            self.write("", mode="w")
            self.assertEqual(follower.lines(), [])
            self.now += 60
            nginx.write("the last one read\n")
            nginx.flush()
            self.assertEqual(follower.lines(), ["the last one read"])
            nginx.write("too late\n")
            nginx.flush()
            self.assertEqual(follower.lines(), [])

    def test_a_second_rotation_while_the_first_old_file_is_still_open(self):
        self.write("a\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a"])
        os.rename(self.path, self.path + ".1")
        self.write("b\n", mode="w")
        self.assertEqual(follower.lines(), ["b"])
        os.rename(self.path, self.path + ".2")
        self.write("c\n", mode="w")
        self.assertEqual(follower.lines(), ["c"])
        self.write("d\n")
        self.assertEqual(follower.lines(), ["d"])

    def test_rotation_by_truncation_starts_again(self):
        self.write("a\nb\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a", "b"])
        self.write("c\n", mode="w")
        self.assertEqual(follower.lines(), ["c"])

    def test_a_file_that_goes_away_and_comes_back(self):
        self.write("a\n")
        follower = self.follow(from_start=True)
        self.assertEqual(follower.lines(), ["a"])
        os.remove(self.path)
        self.assertEqual(follower.lines(), [])
        self.write("b\n")
        self.assertEqual(follower.lines(), ["b"])


if __name__ == "__main__":
    unittest.main()
