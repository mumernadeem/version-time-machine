#!/usr/bin/env python3
"""Look inside two contents of an image when somebody asks for it.

    python3 looker.py                    listens on http://127.0.0.1:8322

The website asks this program when a visitor or a robot wants to compare two
digests that are not saved yet. It answers one question after the other, so it
stays polite to the registries, and it remembers every answer.

It runs apart from the website. If it needs too much memory or a registry is
slow, the website goes on.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import signal
import sys
import threading
import time
import urllib.error
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

import describe
import fixes
import inside
import recorder

HERE = pathlib.Path(__file__).resolve().parent
MOST_WAITING = 40
MOST_KEPT = 4000  # answers, builds and layers, each of them
TRY_AGAIN = 600  # seconds after a failure
TOO_LONG = 900  # seconds for one question. Then something hangs, and Kubernetes starts this program again


class Missing(Exception):
    """The registry does not have one of the two contents. It can still arrive, so we remember this only for some minutes."""


class Looker:
    def __init__(self, folder, sources, builds, now=recorder.now, registry=inside.Registry):
        self.folder, self.sources, self.builds, self.now, self.registry = folder, sources, builds, now, registry
        self.waiting, self.failed = collections.OrderedDict(), {}
        self.lock, self.wake = threading.Lock(), threading.Event()
        self.counts, self.started = {"done": 0, "failed": 0, "refused": 0}, None

    def path(self, question):
        return self.folder / (hashlib.sha256(" ".join(question).encode()).hexdigest()[:32] + ".json")

    def ask(self, image, old, new):
        """Answer at once: "done" with the result, "working", "failed" with a reason, or "busy"."""
        question = (image, old, new)
        path = self.path(question)
        if path.exists():
            return {"state": "done", "result": json.loads(path.read_text(encoding="utf-8"))}
        with self.lock:
            reason, when = self.failed.get(question, ("", 0))
            if reason and time.monotonic() - when < TRY_AGAIN:
                return {"state": "failed", "reason": reason}
            if question not in self.waiting:
                if len(self.waiting) >= MOST_WAITING:
                    self.counts["refused"] += 1
                    return {"state": "busy"}
                self.waiting[question] = None
                self.wake.set()
            return {"state": "working", "before_you": list(self.waiting).index(question)}

    def build(self, registry, image, digest):
        """Return a function that reads what is inside, or remembers it.

        A content is remembered only together with the name of its image. Otherwise a stranger could ask about his own
        image first, and then show the same content under the name of another one.
        """
        name = "sha256:" + hashlib.sha256(f"{image}@{digest}".encode()).hexdigest()

        def read():
            try:
                return self.builds.get(name, lambda: inside.read_build(registry, digest, describe.PLATFORM, self.builds.layers))
            except urllib.error.HTTPError as err:
                if err.code != 404:
                    raise
                raise Missing(f"The registry does not have the content {digest[:19]}…") from err
        return read

    def work_once(self):
        """Answer the oldest question. Return False if nobody waits."""
        with self.lock:
            question = next(iter(self.waiting), None)
            if question is None:
                self.wake.clear()
                return False
        self.started = time.monotonic()
        image, old, new = question
        registry = self.registry(image + ":latest")  # the version name is not used
        try:
            result = describe.describe(
                {"image": image, "old_digest": old, "new_digest": new, "last_seen": None, "noticed": self.now(),
                 "source": "asked"}, self.build(registry, image, old), self.build(registry, image, new), self.sources, self.now())
            describe.write_json(self.path(question), result)
            reason = ""
        except urllib.error.HTTPError as err:
            private = "This image is private, or it does not exist."  # many registries do not tell which
            reason = {401: private, 403: private,
                      429: "The registry asks us to wait. Please try again later."}.get(err.code, f"The registry answered with error {err.code}.")
        except Missing as err:
            reason = str(err)
        except RuntimeError as err:
            reason = f"Please try again later: {err}."
        except Exception as err:  # whatever a strange image causes, the next question must get its answer
            print(f"Could not compare {image} {old} {new}: {type(err).__name__}: {err}", file=sys.stderr)
            reason = "Something went wrong while we looked inside. Please try again later."
        self.make_room()
        with self.lock:
            del self.waiting[question]
            self.failed.pop(question, None)
            if reason:
                self.failed[question] = (reason, time.monotonic())
                while len(self.failed) > 1000:
                    self.failed.pop(next(iter(self.failed)))
            self.counts["failed" if reason else "done"] += 1
        self.started = None
        return True

    def make_room(self):
        """Delete the oldest answers, so that strangers cannot fill the disk."""
        for folder in (self.folder, self.builds.folder, self.builds.layers):
            files = sorted(folder.glob("*.json"), key=lambda path: path.stat().st_mtime)
            for path in files[:-MOST_KEPT]:
                path.unlink(missing_ok=True)

    def work(self):
        while True:
            self.wake.wait()
            try:
                while self.work_once():
                    pass
            except Exception as err:  # the next question must still get an answer
                print(f"Looker: {type(err).__name__}: {err}", file=sys.stderr)
                time.sleep(5)

    def answer(self, environ, start_response):
        path, query = environ.get("PATH_INFO", ""), parse_qs(environ.get("QUERY_STRING", ""), max_num_fields=10)
        code, data = "404 Not Found", {"error": "unknown address"}
        if path == "/healthz":
            started = self.started
            hangs = started is not None and time.monotonic() - started > TOO_LONG
            code, data = "503 Service Unavailable" if hangs else "200 OK", {"waiting": len(self.waiting), **self.counts}
        elif path == "/look":
            image, old, new = (query.get(name, [""])[0] for name in ("image", "from", "to"))
            try:
                code, data = "200 OK", self.ask(inside.read_question(image, old, new), old, new)
            except ValueError as err:
                code, data = "400 Bad Request", {"state": "refused", "reason": str(err)}
        body = json.dumps(data).encode()
        start_response(code, [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
        return [body]


class Server(ThreadingMixIn, WSGIServer):
    daemon_threads = True


class Quiet(WSGIRequestHandler):
    timeout = 20

    def log_message(self, *arguments):
        pass


def main():
    parser = argparse.ArgumentParser(description="Look inside two contents of an image when somebody asks.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8322)
    # Apart from the files of describe.py: hourly.sh puts those on GitHub, and nobody else may add something to them.
    parser.add_argument("--cache", type=pathlib.Path, default=HERE / "data" / "cache" / "looker")
    args = parser.parse_args()
    looker = Looker(args.cache / "compare", fixes.Fixes(args.cache / "fixes"), describe.Builds(args.cache / "builds"),
                    describe.right_time())
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # in a container, nobody else would listen to Kubernetes
    threading.Thread(target=looker.work, daemon=True).start()
    print(f"Listening on http://{args.host}:{args.port} (stop with Ctrl+C)")
    with make_server(args.host, args.port, looker.answer, Server, Quiet) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
