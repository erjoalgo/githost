"""Tests for caching credentials in the authinfo file."""

import io
import os
import tempfile
import unittest
from unittest import mock

import requests

from githost import githost


class AuthinfoTest(unittest.TestCase):
    """Check the token is written to authinfo only when the user agrees."""

    def prompt_password(self, answer, base=None):
        """Prompt for a token, answer the write prompt, return the authinfo contents."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        service = githost.Github(
            githost.Auth(user="alice", passwd=None, authinfo=authinfo))
        if base:
            service.base = base
        with mock.patch("getpass.getpass", return_value="tok"), \
             mock.patch("sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", return_value=answer), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(service.password(), "tok")
        if not os.path.exists(authinfo):
            return None
        with open(authinfo) as fh:
            return fh.read()

    def test_yes_writes_token(self):
        self.assertEqual(self.prompt_password("0"),
                         "machine api.github.com login alice password tok app github\n")

    def test_base_with_a_port_writes_it(self):
        self.assertEqual(self.prompt_password("0", "http://gh.corp:8080/api/v3"),
                         "machine gh.corp login alice password tok port 8080 "
                         "app github\n")

    def test_without_a_terminal_exits_instead_of_prompting(self):
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write("machine api.github.com login alice password tok app github\n")
        service = githost.Github(
            githost.Auth(user="claude", passwd=None, authinfo=authinfo))
        with mock.patch("sys.stdin.isatty", return_value=False), \
             mock.patch("getpass.getpass") as getpass:
            with self.assertRaises(githost.GithostError) as ctx:
                service.password()
        getpass.assert_not_called()
        self.assertIn("login claude at api.github.com", str(ctx.exception))

    def test_no_does_not_write_token(self):
        self.assertIsNone(self.prompt_password("1"))


class ReadAuthinfoTest(unittest.TestCase):
    """Check which authinfo line is used when several match the host."""

    contents = ("machine localhost login claude password claude-tok\n"
                "machine localhost login alice password alice-tok\n")

    def read(self, user):
        """Returns (user, passwd) read from an authinfo with two logins for the host."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write(self.contents)
        service = githost.Forgejo(
            githost.Auth(user=user, passwd=None, authinfo=authinfo))
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            service.read_authinfo()
        return service.auth.user, service.auth.passwd

    def test_without_username_uses_first_line(self):
        self.assertEqual(self.read(None), ("claude", "claude-tok"))

    def test_username_selects_its_line(self):
        self.assertEqual(self.read("alice"), ("alice", "alice-tok"))

    def test_username_without_a_line_is_not_replaced(self):
        self.assertEqual(self.read("bob"), ("bob", None))

    def test_keys_after_the_password_are_not_part_of_it(self):
        self.contents = "machine localhost login alice password alice-tok app forgejo\n"
        self.assertEqual(self.read(None), ("alice", "alice-tok"))


class AuthinfoPortTest(unittest.TestCase):
    """Check a token goes only to the server on its line's port."""

    def token(self, contents, base):
        """Returns the Authorization header sent to base with this authinfo.

        None if no line fits, so there's no token and no terminal to ask for one."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write(contents)
        svc = githost.Forgejo(
            githost.Auth(user="alice", passwd=None, authinfo=authinfo))
        svc.base = base
        resp = requests.Response()
        resp.status_code = 200
        resp._content = b"{}"
        with mock.patch("requests.Session.send", return_value=resp) as send, \
             mock.patch("sys.stdin.isatty", return_value=False), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            try:
                svc.req_send(requests.Request("GET", "/user"), print_json=False)
            except githost.GithostError:
                return None
        return send.call_args.args[0].headers["Authorization"]

    LOCALHOST = "machine localhost login alice password default-tok\n"

    def test_line_without_a_port_fits_the_default_instance(self):
        self.assertEqual(self.token(self.LOCALHOST, githost.Forgejo.base),
                         "token default-tok")

    def test_line_without_a_port_does_not_fit_another_port(self):
        self.assertIsNone(self.token(self.LOCALHOST, "http://localhost:3000/api/v1"))

    def test_each_port_gets_its_lines_token(self):
        contents = (self.LOCALHOST + "machine localhost login alice "
                    "password other-tok port 3000 app forgejo\n")
        self.assertEqual(self.token(contents, "http://localhost:3000/api/v1"),
                         "token other-tok")
        self.assertEqual(self.token(contents, githost.Forgejo.base),
                         "token default-tok")

    def test_line_with_a_port_fits_only_that_port(self):
        line = ("machine poweredge.lan login alice password lan-tok "
                "port 3000 app forgejo\n")
        self.assertEqual(self.token(line, "http://poweredge.lan:3000/api/v1"),
                         "token lan-tok")
        for base in ["http://poweredge.lan:8080/api/v1",
                     "https://poweredge.lan/api/v1"]:
            self.assertIsNone(self.token(line, base), base)

    def test_port_may_follow_other_keys(self):
        line = ("machine poweredge.lan login alice password lan-tok "
                "app forgejo port 3000\n")
        self.assertEqual(self.token(line, "http://poweredge.lan:3000/api/v1"),
                         "token lan-tok")
        self.assertIsNone(self.token(line, "http://poweredge.lan:8080/api/v1"))


class RejectedTokenTest(unittest.TestCase):
    """Check a rejected token can be replaced and the request retried."""

    def send(self, isatty, answer="0", token_works=False):
        """POST through a service whose stored token gets a 401 on it.

        With token_works, the token still works on /user. Returns
        ((url, Authorization header) of each request sent, authinfo contents)."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write("machine api.github.com login alice password old-tok\n")
        service = githost.Github(
            githost.Auth(user=None, passwd=None, authinfo=authinfo))
        sent = []

        def send(_session, prepared):
            sent.append((prepared.url, prepared.headers["Authorization"]))
            old_token = sent[0][1]
            resp = requests.Response()
            if prepared.headers["Authorization"] != old_token:
                resp.status_code = 200
            elif token_works and prepared.url.endswith("/user"):
                resp.status_code = 200
            else:
                resp.status_code = 401
            resp._content = b"{}"
            return resp

        with mock.patch("requests.Session.send", send), \
             mock.patch("sys.stdin.isatty", return_value=isatty), \
             mock.patch("getpass.getpass", return_value="new-tok"), \
             mock.patch("builtins.input", return_value=answer), \
             mock.patch("sys.stdout", new_callable=io.StringIO):
            try:
                service.req_send(requests.Request("POST", "/user/keys", json={}))
            except requests.HTTPError:
                pass
        with open(authinfo) as fh:
            return sent, fh.read()

    def test_new_token_is_saved_and_retried(self):
        sent, contents = self.send(isatty=True)
        self.assertEqual([url for url, _ in sent],
                         ["https://api.github.com/user/keys",
                          "https://api.github.com/user",
                          "https://api.github.com/user/keys"])
        self.assertNotEqual(sent[0][1], sent[2][1])
        self.assertEqual(contents, "machine api.github.com login alice "
                                   "password new-tok app github\n")

    def test_declining_keeps_the_token(self):
        sent, contents = self.send(isatty=True, answer="1")
        self.assertEqual(len(sent), 2)
        self.assertEqual(contents,
                         "machine api.github.com login alice password old-tok\n")

    def test_working_token_is_not_replaced(self):
        sent, contents = self.send(isatty=True, token_works=True)
        self.assertEqual(len(sent), 2)
        self.assertEqual(contents,
                         "machine api.github.com login alice password old-tok\n")

    def test_without_a_terminal_does_not_prompt(self):
        sent, _ = self.send(isatty=False)
        self.assertEqual(len(sent), 1)


class RemoveAuthinfoTest(unittest.TestCase):
    """Check only the rejected login's line is removed, and only if it's unambiguous."""

    def remove(self, contents, user, passwd):
        """Remove user's rejected token passwd at localhost; return authinfo."""
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        authinfo = os.path.join(tmpdir.name, "authinfo")
        with open(authinfo, "w") as fh:
            fh.write(contents)
        service = githost.Forgejo(
            githost.Auth(user=user, passwd=passwd, authinfo=authinfo))
        service.remove_authinfo()
        with open(authinfo) as fh:
            return fh.read()

    def test_keeps_other_logins_on_the_host(self):
        self.assertEqual(
            self.remove("machine localhost login ealfonso password e-tok\n"
                        "machine localhost login claude password c-tok\n",
                        "claude", "c-tok"),
            "machine localhost login ealfonso password e-tok\n")

    def test_login_without_a_line_is_left_alone(self):
        contents = "machine localhost login ealfonso password e-tok\n"
        with self.assertLogs(githost.logger, "WARNING"):
            self.assertEqual(self.remove(contents, "claude", "typed-tok"), contents)

    def test_several_lines_for_the_login_exit(self):
        with self.assertRaises(githost.GithostError):
            self.remove("machine localhost login claude password c-tok\n"
                        "machine localhost login claude password other-tok\n",
                        "claude", "c-tok")

    def test_line_with_keys_after_the_token_is_removed(self):
        self.assertEqual(
            self.remove("machine localhost login claude password c-tok app forgejo\n",
                        "claude", "c-tok"), "")

    def test_line_with_another_token_exits(self):
        with self.assertRaises(githost.GithostError):
            self.remove("machine localhost login claude password other-tok\n",
                        "claude", "c-tok")


if __name__ == "__main__":
    unittest.main()
