"""Tests for the GitHub service."""

import io
import unittest
from unittest import mock

import requests

from githost import githost


class ErrorHintTest(unittest.TestCase):
    """Check a 403 or 404 from a token lacking a scope explains what's missing."""

    def send(self, status, headers):
        """POST /user/keys getting status with headers; return what's on stderr."""
        service = githost.Github(
            githost.Auth(user="alice", passwd="tok", authinfo=None))
        resp = requests.Response()
        resp.status_code = status
        resp.headers.update(headers)
        resp._content = b'{"message": "Not Found"}'
        with mock.patch("requests.Session.send", return_value=resp), \
             mock.patch("sys.stdout", new_callable=io.StringIO), \
             mock.patch("sys.stderr", new_callable=io.StringIO) as err:
            with self.assertRaises(requests.HTTPError):
                service.req_send(requests.Request("POST", "/user/keys", json={}))
        return err.getvalue()

    def test_classic_token_without_an_accepted_scope(self):
        err = self.send(404, {"X-OAuth-Scopes": "repo, notifications",
                              "X-Accepted-OAuth-Scopes": "admin:public_key, "
                                                         "write:public_key"})
        self.assertEqual(err,
                         "the token lacks a scope this endpoint needs:\n"
                         "  token's scopes: repo, notifications\n"
                         "  endpoint accepts: admin:public_key, write:public_key\n"
                         "add one to the token at https://github.com/settings/tokens\n")

    def test_classic_token_without_any_scope(self):
        err = self.send(404, {"X-OAuth-Scopes": "",
                              "X-Accepted-OAuth-Scopes": "write:public_key"})
        self.assertIn("token's scopes: none\n", err)

    def test_classic_token_with_an_accepted_scope_gets_no_hint(self):
        err = self.send(404, {"X-OAuth-Scopes": "repo, write:public_key",
                              "X-Accepted-OAuth-Scopes": "admin:public_key, "
                                                         "write:public_key"})
        self.assertEqual(err, "")

    def test_fine_grained_token_names_the_permission(self):
        err = self.send(403, {"X-Accepted-GitHub-Permissions": "keys=write"})
        self.assertIn("fine-grained token permission keys=write", err)
        self.assertIn("https://github.com/settings/personal-access-tokens", err)

    def test_other_errors_get_no_hint(self):
        err = self.send(422, {"X-OAuth-Scopes": "repo",
                              "X-Accepted-OAuth-Scopes": "write:public_key"})
        self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()
