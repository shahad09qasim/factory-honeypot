"""نشغل الموقع والتقرير من نافذة وحدة."""

from threading import Thread

from werkzeug.serving import make_server

import fingerprint
from local_server import LocalRequestHandler
from plant_app import HOST, PORT, app


class DemoHandler(LocalRequestHandler):
    def log_request(self, code="-", size="-"):
        # نخفي سطور تحديث الحساسات حتى يبقى التقرير واضح.
        if self.path != "/api/sensors":
            super().log_request(code, size)


def main():
    with make_server(HOST, PORT, app, threaded=True, request_handler=DemoHandler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        print(f"Factory panel: http://{HOST}:{PORT}/")
        try:
            while True:
                choice = input("Enter = show report | Q = stop site: ").strip().lower()
                if choice == "q":
                    break
                if not choice:
                    fingerprint.main()
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
