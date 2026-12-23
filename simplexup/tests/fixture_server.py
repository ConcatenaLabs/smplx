#!/usr/bin/env python3
"""Serves a directory over HTTP for the simplexup tests.

    fixture_server.py <directory> <port file>

It listens on a free local port, writes the port to <port file>, and answers a
request for a file that is not there as GitHub does: 404, with the body
`Not Found`. A client that does not treat the status as a failure saves that
body as the file it asked for.
"""

import functools
import http.server
import os
import sys


class Handler(http.server.SimpleHTTPRequestHandler):
    def send_error(self, code, message=None, explain=None):
        body = b"Not Found" if code == 404 else str(message or code).encode()

        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main():
    directory, port_file = sys.argv[1], sys.argv[2]
    handler = functools.partial(Handler, directory=directory)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)

    # Written whole, so a reader never sees half a port number.
    with open(port_file + ".tmp", "w") as out:
        out.write(str(server.server_port))
    os.replace(port_file + ".tmp", port_file)

    server.serve_forever()


if __name__ == "__main__":
    main()
