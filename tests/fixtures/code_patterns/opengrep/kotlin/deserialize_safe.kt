// Sample for sf-kt-deserialize: must not be caught. Plain Jackson into a fixed class, and
// SnakeYAML with its safe constructor.
package shop.routes

import com.fasterxml.jackson.databind.ObjectMapper
import io.ktor.server.application.call
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

data class Order(val sku: String = "")

fun Route.safeImport(mapper: ObjectMapper) {
    post("/safe/json") {
        val order = mapper.readValue(call.receiveText(), Order::class.java)
        call.respondText(order.sku)
    }
    post("/safe/yaml") {
        val yaml = Yaml(SafeConstructor(LoaderOptions()))
        call.respondText(yaml.load<Any>(call.receiveText()).toString())
    }
}
