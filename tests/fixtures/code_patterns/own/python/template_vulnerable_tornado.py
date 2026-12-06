"""Sample for own-py-template (Tornado): the visitor's text is put into the page's template
text before the template is made of it."""
import tornado.template
import tornado.web

PAGE = "<h1>Hello NAME</h1>"


class Greeting(tornado.web.RequestHandler):
    def get(self):
        name = self.get_argument("name", "")
        text = PAGE.replace("NAME", name)
        page = tornado.template.Template(text)  # expect: own-py-template
        self.write(page.generate())
