"""نخفف حجز الذاكرة وقت تنظيف الاتصال المحلي."""

from werkzeug.serving import WSGIRequestHandler


class _RemainderReader:
    def __init__(self, stream):
        self.stream = stream

    def read(self, size):
        # هنا الرد انتهى. نحتاج نتخلص من الباقي على دفعات صغيرة فقط.
        return self.stream.read1(min(size, 64 * 1024))


class LocalRequestHandler(WSGIRequestHandler):
    def make_environ(self):
        # التطبيق يستلم القارئ الأصلي حتى يقرأ نموذج الدخول كاملاً.
        environ = super().make_environ()
        self.rfile = _RemainderReader(self.rfile)
        return environ

    def run_wsgi(self):
        original = self.rfile
        try:
            super().run_wsgi()
        finally:
            self.rfile = original
