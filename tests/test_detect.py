import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from takeover.cli import main
from takeover.detect import Resolved, evaluate, match_service


class MatchServiceTest(unittest.TestCase):
    def test_matches_github(self):
        self.assertEqual(match_service(["user.github.io"]).service, "GitHub Pages")

    def test_matches_s3_variants(self):
        self.assertEqual(match_service(["bucket.s3-website-us-east-1.amazonaws.com"]).service,
                         "Amazon S3")

    def test_no_match(self):
        self.assertIsNone(match_service(["example.com", "edge.internal"]))


class EvaluateTest(unittest.TestCase):
    def test_vulnerable_github_unclaimed(self):
        r = Resolved("blog.x.com", ["blog.x.github.io"], resolves=True,
                     body="There isn't a GitHub Pages site here.")
        res = evaluate(r)
        self.assertEqual(res.verdict, "vulnerable")
        self.assertEqual(res.service, "GitHub Pages")
        self.assertEqual(res.severity, "high")

    def test_claimed_github_is_clean(self):
        r = Resolved("blog.x.com", ["blog.x.github.io"], resolves=True,
                     body="<html>my real blog</html>")
        self.assertEqual(evaluate(r).verdict, "clean")

    def test_dangling_cname_to_known_service(self):
        r = Resolved("old.x.com", ["old.herokuapp.com"], resolves=False, body="")
        res = evaluate(r)
        self.assertEqual(res.verdict, "vulnerable")
        self.assertEqual(res.service, "Heroku")

    def test_dangling_unknown_service(self):
        r = Resolved("old.x.com", ["old.internal.net"], resolves=False, body="")
        self.assertEqual(evaluate(r).verdict, "dangling")

    def test_edge_service_is_potential(self):
        r = Resolved("cdn.x.com", ["d123.cloudfront.net"], resolves=True,
                     body="ERROR: The request could not be satisfied")
        res = evaluate(r)
        self.assertEqual(res.verdict, "potential")
        self.assertEqual(res.severity, "medium")

    def test_no_known_service_clean(self):
        r = Resolved("x.com", ["x.com"], resolves=True, body="hello")
        self.assertEqual(evaluate(r).verdict, "clean")

    def test_dns_error(self):
        self.assertEqual(evaluate(Resolved("x", [], dns_error="boom")).verdict, "error")


class CliTest(unittest.TestCase):
    def test_json_and_fail(self):
        res = mock.Mock(host="blog.x.com", verdict="vulnerable", service="GitHub Pages",
                        severity="high", detail="d", cname_chain=["blog.x.github.io"],
                        recommendation="r")
        with mock.patch("takeover.cli.resolve"), mock.patch("takeover.cli.evaluate",
                                                            return_value=res):
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["blog.x.com", "-f", "json", "--fail-on-risky"])
        data = json.loads(out.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(data[0]["verdict"], "vulnerable")

    def test_only_risky_filters(self):
        clean = mock.Mock(host="a.x.com", verdict="clean", service="", severity="info",
                          detail="", cname_chain=[], recommendation="")
        with mock.patch("takeover.cli.resolve"), mock.patch("takeover.cli.evaluate",
                                                            return_value=clean):
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["a.x.com", "--only-risky"])
        self.assertEqual(code, 0)
        self.assertIn("No risky", out.getvalue())


if __name__ == "__main__":
    unittest.main()
