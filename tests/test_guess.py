"""Tests for guessing the service with githost auto."""

import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from githost import githost


def fake_git(remotes, branch_remote=None):
    """Returns a stand-in for githost.git in a repo with these {name: url} remotes.

    With branch_remote, the current branch (main) is configured with that remote.
    With remotes None, every command fails, as git does outside a repo."""
    def git(*args, probe=False):
        del probe
        if remotes is None:
            raise subprocess.CalledProcessError(128, ["git", *args])
        if args == ("rev-parse", "--git-dir"):
            return ".git"
        if args == ("remote",):
            return "\n".join(remotes)
        if args[:2] == ("remote", "get-url") and args[2] in remotes:
            return remotes[args[2]]
        if branch_remote is not None:
            if args == ("symbolic-ref", "--short", "-q", "HEAD"):
                return "main"
            if args == ("config", "--get", "branch.main.remote"):
                return branch_remote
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


class AuthinfoAppTest(unittest.TestCase):
    """Check a remote's service is read from its authinfo line's app tag."""

    def guess(self, remote, url, contents):
        """Returns guess_host_type's guess with an authinfo holding contents."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write(contents)
        return githost.guess_host_type(remote, url, authinfo)

    LINE = "machine poweredge.lan login u password t port 3000 app forgejo\n"

    def test_tag_on_the_remotes_host_and_port(self):
        self.assertEqual(self.guess("origin", "http://poweredge.lan:3000/a/b.git",
                                    self.LINE), "forgejo")

    def test_other_port_does_not_match(self):
        for url in ["http://poweredge.lan:4000/a/b.git", "git@poweredge.lan:a/b.git"]:
            self.assertIsNone(self.guess("origin", url, self.LINE), url)

    def test_line_without_a_port_fits_any(self):
        line = "machine poweredge.lan login u password t app gitlab\n"
        self.assertEqual(self.guess("origin", "git@poweredge.lan:a/b.git", line),
                         "gitlab")

    def test_untagged_or_unknown_app_is_ignored(self):
        for line in ["machine poweredge.lan login u password t\n",
                     "machine poweredge.lan login u password t app gitea\n"]:
            self.assertIsNone(self.guess("origin", "git@poweredge.lan:a/b.git", line))

    def test_remote_name_wins_over_the_tag(self):
        line = "machine poweredge.lan login u password t app gitlab\n"
        self.assertEqual(self.guess("forgejo", "git@poweredge.lan:a/b.git", line),
                         "forgejo")


class BaseForTest(unittest.TestCase):
    """Check each service's API base at a web root."""

    def test_bases(self):
        cases = [(githost.Github, "https://github.com", githost.Github.base),
                 (githost.Github, "https://gh.corp", "https://gh.corp/api/v3"),
                 (githost.Gitlab, "https://gitlab.com", githost.Gitlab.base),
                 (githost.Gitlab, "http://git.corp:8080",
                  "http://git.corp:8080/api/v4"),
                 (githost.Forgejo, "https://localhost", githost.Forgejo.base),
                 (githost.Forgejo, "http://localhost:3123", githost.Forgejo.base),
                 (githost.Forgejo, "http://localhost:3000",
                  "http://localhost:3000/api/v1"),
                 (githost.Forgejo, "http://poweredge.lan:3000",
                  "http://poweredge.lan:3000/api/v1"),
                 (githost.Bitbucket, "https://bitbucket.org", githost.Bitbucket.base),
                 (githost.Bitbucket, "https://bb.corp", githost.Bitbucket.base)]
        for service, web_root, base in cases:
            self.assertEqual(service.base_for(web_root), base, (service.name, web_root))


class RemoteWebRootTest(unittest.TestCase):
    """Check the web server derived from a git remote url."""

    def test_web_roots(self):
        cases = {"http://poweredge.lan:3000/a/b.git": "http://poweredge.lan:3000",
                 "https://u@git.corp/a/b.git": "https://git.corp",
                 "ssh://git@git.corp:2222/a/b.git": "https://git.corp",
                 "git@git.corp:a/b.git": "https://git.corp"}
        for url, web_root in cases.items():
            self.assertEqual(githost.remote_web_root(url), web_root, url)


class GuessRemoteTest(unittest.TestCase):
    """Check which remote auto guesses from."""

    def remote(self, remotes, given=None, branch_remote=None):
        """Returns guess_remote's pick among these remote names."""
        git = fake_git(dict.fromkeys(remotes, ""), branch_remote)
        with mock.patch.object(githost, "git", side_effect=git):
            return githost.guess_remote(given)

    def test_given_remote(self):
        self.assertEqual(self.remote(["forgejo", "origin"], "origin"), "origin")

    def test_remote_named_after_a_service_first(self):
        self.assertEqual(self.remote(["forgejo", "http-origin", "origin"]), "forgejo")

    def test_then_the_branchs_remote(self):
        self.assertEqual(self.remote(["mirror", "origin"], branch_remote="mirror"),
                         "mirror")

    def test_service_name_wins_over_the_branchs_remote(self):
        self.assertEqual(self.remote(["forgejo", "origin"], branch_remote="origin"),
                         "forgejo")

    def test_local_or_missing_branch_remote_is_skipped(self):
        self.assertEqual(self.remote(["mirror", "origin"], branch_remote="."), "origin")
        self.assertEqual(self.remote(["mirror", "origin"], branch_remote="gone"),
                         "origin")

    def test_then_origin(self):
        self.assertEqual(self.remote(["mirror", "origin"]), "origin")

    def test_then_the_only_remote(self):
        self.assertEqual(self.remote(["mirror"]), "mirror")


class DefaultRemoteTest(unittest.TestCase):
    """Check which remote a command acts on without -R."""

    def remote(self, remotes, branch_remote=None):
        """Returns forgejo commands' default among these remote names."""
        git = fake_git(dict.fromkeys(remotes, ""), branch_remote)
        with mock.patch.object(githost, "git", side_effect=git):
            return githost.default_remote(["forgejo"])

    def test_the_services_remote_first(self):
        self.assertEqual(self.remote(["origin", "forgejo"], "origin"), "forgejo")

    def test_then_the_branchs_remote(self):
        self.assertEqual(self.remote(["origin", "gitlab"], "gitlab"), "gitlab")

    def test_then_origin_even_if_missing(self):
        self.assertEqual(self.remote(["mirror"]), "origin")


class MainAutoTest(unittest.TestCase):
    """Check githost auto fills in the service and leaves the rest alone."""

    def run_main(self, remotes, argv):
        """Runs githost with git remotes stubbed; returns Forgejo.pr_list's mock."""
        with mock.patch.object(githost, "git", side_effect=fake_git(remotes)), \
             mock.patch.object(githost.Forgejo, "pr_list", autospec=True) as pr_list:
            githost.main(["-a", os.devnull] + argv)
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

    def test_self_hosted_remote_gets_its_own_base(self):
        pr_list = self.run_main({"forgejo": "git@poweredge.lan:a/b.git"},
                                ["-u", "alice", "auto", "ls-pr"])
        self.assertEqual(pr_list.call_args.args[0].base,
                         "https://poweredge.lan/api/v1")

    def test_unguessable_remote_exits(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
             self.assertRaises(SystemExit):
            self.run_main({"origin": "https://git.example.com/a/b.git"},
                          ["-u", "alice", "auto", "ls-pr"])
        self.assertIn("can't tell the service of remote origin", err.getvalue())

    def test_outside_a_repo_exits(self):
        with mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
             self.assertRaises(SystemExit):
            self.run_main(None, ["-u", "alice", "auto", "ls-pr"])
        self.assertIn("no git remote", err.getvalue())



class NamedServiceBaseTest(unittest.TestCase):
    """Check a named service's commands take the base from its remote."""

    def base(self, remotes, argv=(), ls_pr_argv=()):
        """Returns the base gfj ls-pr uses with these {name: url} remotes."""
        with mock.patch.object(githost, "git", side_effect=fake_git(remotes)), \
             mock.patch.object(githost.Forgejo, "pr_list", autospec=True) as pr_list:
            githost.main(["-a", os.devnull, "-u", "alice", *argv, "ls-pr",
                          *ls_pr_argv], service=githost.Forgejo)
        return pr_list.call_args.args[0].base

    def test_service_remote_elsewhere_gets_its_base(self):
        self.assertEqual(self.base({"forgejo": "git@poweredge.lan:a/b.git",
                                    "origin": "git@github.com:a/b.git"}),
                         "https://poweredge.lan/api/v1")

    def test_remote_on_another_service_keeps_the_default(self):
        self.assertEqual(self.base({"origin": "git@github.com:a/b.git"}),
                         githost.Forgejo.base)

    def test_unguessable_remote_keeps_the_default(self):
        self.assertEqual(self.base({"origin": "git@git.example.com:a/b.git"}),
                         githost.Forgejo.base)

    def test_given_remote_is_used(self):
        self.assertEqual(self.base({"forgejo": "git@pe.lan:a/b.git",
                                    "fj": "http://forgejo:3123/a/b.git"},
                                   ls_pr_argv=["-R", "fj"]),
                         "http://forgejo:3123/api/v1")

    def test_remote_named_after_the_service_gets_its_base(self):
        self.assertEqual(self.base({"forgejo": "http://forgejo:3123/a/b.git"}),
                         "http://forgejo:3123/api/v1")

    def test_only_a_remote_named_after_the_service_counts(self):
        # auto would guess these from the url; a named service doesn't
        for remotes, ls_pr_argv in [
                ({"origin": "https://forgejo.example.com/a/b.git"}, []),
                ({"forgejo-pe": "git@pe.lan:a/b.git"}, ["-R", "forgejo-pe"])]:
            self.assertEqual(self.base(remotes, ls_pr_argv=ls_pr_argv),
                             githost.Forgejo.base, remotes)

    def test_ssh_host_alias_keeps_githubs_default(self):
        remotes = {"origin": "git@github-work:a/b.git"}
        with mock.patch.object(githost, "git", side_effect=fake_git(remotes)), \
             mock.patch.object(githost.Github, "list_repos",
                               autospec=True) as list_repos:
            githost.main(["-a", os.devnull, "-u", "alice", "ls-repo"],
                         service=githost.Github)
        self.assertEqual(list_repos.call_args.args[0].base, githost.Github.base)

    def test_base_url_still_overrides(self):
        self.assertEqual(self.base({"forgejo": "git@poweredge.lan:a/b.git"},
                                   ["-b", "http://poweredge.lan:3000/api/v1"]),
                         "http://poweredge.lan:3000/api/v1")

    def test_command_without_remote_option_uses_it_too(self):
        remotes = {"forgejo": "git@poweredge.lan:a/b.git"}
        with mock.patch.object(githost, "git", side_effect=fake_git(remotes)), \
             mock.patch.object(githost.Forgejo, "list_repos",
                               autospec=True) as list_repos:
            githost.main(["-a", os.devnull, "-u", "alice", "ls-repo"],
                         service=githost.Forgejo)
        self.assertEqual(list_repos.call_args.args[0].base,
                         "https://poweredge.lan/api/v1")

    def test_outside_a_repo_keeps_the_default(self):
        self.assertEqual(self.base(None), githost.Forgejo.base)

    def test_without_the_remote_keeps_the_default(self):
        self.assertEqual(self.base({"mirror": "git@pe.lan:a/b.git"}),
                         githost.Forgejo.base)


class RemoteBaseStderrTest(unittest.TestCase):
    """Check deriving the base with real git prints nothing when there's none."""

    def stderr(self, init):
        """Returns remote_base's stderr in a temporary directory, a repo if init."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        env = dict(os.environ, GIT_CEILING_DIRECTORIES=tmpdir.name)
        if init:
            subprocess.run(["git", "init", "-q"], cwd=tmpdir.name, env=env,
                           check=True)
        code = ("from githost import githost; "
                "assert githost.remote_base(githost.Forgejo, None, None) is None")
        proc = subprocess.run([sys.executable, "-c", code], cwd=tmpdir.name,
                              env=env, capture_output=True, text=True, check=True)
        return proc.stderr

    def test_outside_a_repo(self):
        self.assertEqual(self.stderr(init=False), "")

    def test_repo_without_origin(self):
        self.assertEqual(self.stderr(init=True), "")

if __name__ == "__main__":
    unittest.main()
