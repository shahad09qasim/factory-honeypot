"""نشغل الموقع والتقرير من نافذة وحدة."""

from contextlib import ExitStack
from threading import Thread

from werkzeug.serving import make_server

import fingerprint
import report_app
from local_server import LocalRequestHandler
from plant_app import HOST, PORT, app


class DemoHandler(LocalRequestHandler):
    def log_request(self, code="-", size="-"):
        # نخفي سطور تحديث الحساسات حتى يبقى التقرير واضح.
        if self.path != "/api/sensors":
            super().log_request(code, size)


def main():
    with ExitStack() as stack:
        factory = stack.enter_context(
            make_server(HOST, PORT, app, threaded=True, request_handler=DemoHandler)
        )
        report = stack.enter_context(
            make_server(report_app.HOST, report_app.PORT, report_app.app, threaded=True)
        )
        for server in (factory, report):
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            stack.callback(worker.join)
            stack.callback(server.shutdown)

        print(f"Factory panel: http://{HOST}:{PORT}/")
        print(f"Detection report: http://{report_app.HOST}:{report_app.PORT}/")
        try:
            while True:
                choice = input("Enter = show terminal report | Q = stop both sites: ").strip().lower()
                if choice == "q":
                    break
                if not choice:
                    fingerprint.main()
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == "__main__":
    main()
