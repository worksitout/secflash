// Sample for own-groovy-hql-gstring in a Grails 4 app (gradle.properties above): must not be
// caught. GORM 6 and later turn a GString's values into query parameters.
package shop

class OrderController {
    def search() {
        def orders = Order.executeQuery("from Order o where o.note like ${'%' + params.q + '%'}")
        render(view: "list", model: [orders: orders])
    }

    def byEmail() {
        def order = Order.find("from Order o where o.email = ${params.email}")
        render(view: "show", model: [order: order])
    }
}
