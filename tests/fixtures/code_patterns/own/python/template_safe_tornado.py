"""Careful version (Tornado): the template is the app's own text, and the visitor's text is a
value it prints (escaped)."""
import tornado.template
import tornado.web

PAGE = tornado.template.Template("<h1>Hello {{ name }}</h1>")


class Greeting(tornado.web.RequestHandler):
    def get(self):
        name = self.get_argument("name", "")
        self.write(PAGE.generate(name=name))


class Footer(tornado.web.RequestHandler):
    def get(self):
        year = int(self.get_argument("year", "2026"))
        text = "<p>YEAR</p>".replace("YEAR", str(year))
        self.write(tornado.template.Template(text).generate())
