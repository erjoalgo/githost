"""Tests for guessing the service with githost auto."""

import io
import subprocess
import unittest
from unittest import mock

from githost import githost


def fake_git(remotes):
    """Returns a stand-in for githost.git in a repo with these {name: url} remotes."""
    def git(*args):
        if args == ("remote",):
            return "\n".join(remotes)
        if args[:2] == ("remote", "get-url") and args[2] in remotes:
            return remotes[args[2]]
        raise subprocess.CalledProcessError(2, ["git", *args])
    return git


class GuessHostTypeTest(unittest.TestCase):
    """Check the service is guessed from the remote's name, then its url."""

    def test_remote_named_after_a_service(self):
        url = "https://git.example.com/a/b"
        self.assertEqual(githost.guess_host_type("forgejo", url), "forgejo")
        self.assertEqual(githost.guess_host_type("gl", url), "gitlab")

    def test_hosts_of_the_default_bases(self):
        cases = {"git@github.com:a/b.git": "github",
                 "ssh://git@github.com/a/b": "github",
                 "https://gitlab.com/a/b.git": "gitlab",
                 "git@bitbucket.org:a/b.git": "bitbucket",
                 "http://localhost:3123/a/b.git": "forgejo"}
        for url, service in cases.items():
            self.assertEqual(githost.guess_host_type("origin", url), service, url)

    def test_service_name_inside_the_remote_name_or_url(self):
        cases = [("forgejo-poweredge", "ssh://git@poweredge.lan/a/b.git"),
                 ("origin", "https://forgejo.example.com/a/b"),
                 ("origin", "https://git.example.com/forgejo/b")]
        for remote, url in cases:
            self.assertEqual(githost.guess_host_type(remote, url), "forgejo", url)

    def test_default_host_wins_over_a_name_inside(self):
        self.assertEqual(githost.guess_host_type("forgejo-mirror",
                                                 "git@github.com:a/b.git"), "github")
        self.assertEqual(githost.guess_host_type("origin",
                                                 "git@github.com:a/gitlab-tools.git"),
                         "github")

    def test_aliases_count_only_as_the_whole_name(self):
        for remote, url in [("global", "https://git.example.com/a"),
                            ("origin", "https://bbox.example.com/a")]:
            self.assertIsNone(githost.guess_host_type(remote, url), url)

    def test_unknown_host(self):
        for url in ["https://git.example.com/a/b", "git@example.org:a/b.git"]:
            self.assertIsNone(githost.guess_host_type("origin", url), url)


class GuessRemoteTest(unittest.TestCase):
    """Check which remote auto guesses from."""

    def remote(self, remotes, given=None):
        """Returns guess_remote's pick among these remote names."""
        git = fake_git(dict.fromkeys(remotes, ""))
        with mock.patch.object(githost, "git", side_effect=git):
            return githost.guess_remote(given)

    def test_given_remote(self):
        self.assertEqual(self.remote(["forgejo", "origin"], "origin"), "origin")

    def test_remote_named_after_a_service_first(self):
        self.assertEqual(self.remote(["forgejo", "http-origin", "origin"]), "forgejo")

    def test_then_origin(self):
        self.assertEqual(self.remote(["mirror", "origin"]), "origin")

    def test_then_the_only_remote(self):
        self.assertEqual(self.remote(["mirror"]), "mirror")


class MainAutoTest(unittest.TestCase):
    """Check githost auto fills in the service and leaves the rest alone."""

    def run_main(self, remotes, argv):
        """Runs githost with git remotes stubbed; returns Forgejo.pr_list's mock."""
        with mock.patch.object(githost, "git", side_effect=fake_git(remotes)), \
             mock.patch.object(githost.Forgejo, "pr_list", autospec=True) as pr_list:
            githost.main(argv)
        return pr_list

    def test_guesses_and_uses_that_remote(self):
        pr_list = self.run_main({"forgejo": "http://localhost:3123/a/b.git",
                                 "origin": "git@github.com:a/b.git"},
                                ["-u", "alice", "auto", "ls-pr"])
        svc = pr_list.call_args.args[0]
        self.assertEqual((svc.name, svc.base), ("forgejo", githost.Forgejo.base))
        self.assertEqual(pr_list.call_args.kwargs["remote"], "forgejo")

    def test_base_url_still_overrides(self):
        pr_list = self.run_main({"forgejo": "https://git.example.com/a/b.git"},
                                ["-u", "alice", "-b", "https://git.example.com/api/v1",
                                 "auto", "ls-pr"])
        self.assertEqual(pr_list.call_args.args[0].base,
                         "https://git.example.com/api/v1")

    def test_unguessable_remote_exits(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
             self.assertRaises(SystemExit):
            self.run_main({"origin": "https://git.example.com/a/b.git"},
                          ["-u", "alice", "auto", "ls-pr"])
        self.assertIn("can't tell the service of remote origin", err.getvalue())

    def test_outside_a_repo_exits(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
             self.assertRaises(SystemExit):
            self.run_main({}, ["-u", "alice", "auto", "ls-pr"])
        self.assertIn("no git remote", err.getvalue())


if __name__ == "__main__":
    unittest.main()
