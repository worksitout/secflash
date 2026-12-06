// Sample controller for own-groovy-gsp-xss: the search action fills the list view's query from
// the request (the view prints it raw).
package shop

class TaskController {
    def list() {
        [tasks: Task.list()]
    }

    def search() {
        def tasks = Task.findAllByNameIlike("%" + params.q + "%")
        render(view: "list", model: [tasks: tasks, query: params.q])
    }
}
