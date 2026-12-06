// Sample for sf-kt-deserialize: request data goes into a loader that builds any class it names.
// Each marked line must be caught.
package shop.routes

import com.thoughtworks.xstream.XStream
import io.ktor.server.application.call
import io.ktor.server.request.receiveStream
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import java.io.ObjectInputStream
import org.yaml.snakeyaml.Yaml

fun Route.importRoutes() {
    post("/import/java") {
        val obj = ObjectInputStream(call.receiveStream()).readObject() // expect: sf-kt-deserialize
        call.respondText(obj.toString())
    }
    post("/import/xml") {
        val body = call.receiveText()
        val xstream = XStream()
        call.respondText(xstream.fromXML(body).toString()) // expect: sf-kt-deserialize
    }
    post("/import/yaml") {
        val body = call.receiveText()
        val yaml = Yaml()
        call.respondText(yaml.load<Any>(body).toString()) // expect: sf-kt-deserialize
    }
}
