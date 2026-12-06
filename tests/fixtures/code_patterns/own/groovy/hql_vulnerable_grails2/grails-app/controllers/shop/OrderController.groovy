// Sample for own-groovy-hql-gstring in a Grails 2 app (application.properties above): must be
// caught on the marked lines. A GString with request data handed to HQL, which GORM before 6
// takes as plain text.
package shop

class OrderController {
    def search() {
        def orders = Order.executeQuery("from Order o where o.note like '%${params.q}%'") // expect: own-groovy-hql-gstring
        render(view: "list", model: [orders: orders])
    }

    def byEmail() {
        def email = params.email
        def order = Order.find("from Order o where o.email = '${email}'") // expect: own-groovy-hql-gstring
        render(view: "show", model: [order: order])
    }

    def show() {
        if (params.id?.isInteger()) {
            // Only digits get here: the text is still joined (a note), not a path from the request.
            def order = Order.find("from Order o where o.id = ${params.id}") // expect: own-groovy-sql-built
            render(view: "show", model: [order: order])
        }
    }
}
