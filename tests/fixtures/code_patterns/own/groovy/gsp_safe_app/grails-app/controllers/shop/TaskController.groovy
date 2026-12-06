// Sample controller for own-groovy-gsp-xss: must not be caught. The view prints the query
// escaped; the page's markup comes from the app's own Markdown renderer.
package shop

class TaskController {
    def search() {
        def tasks = Task.findAllByNameIlike("%" + params.q + "%")
        render(view: "list", model: [tasks: tasks, query: params.q, introHtml: Pages.intro()])
    }
}
