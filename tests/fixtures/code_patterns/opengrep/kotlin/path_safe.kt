// Sample for sf-kt-path: must not be caught. Only the file's own name is kept, the resolved path
// is checked to stay inside the folder, and a number picks the file.
package shop.routes

import io.ktor.server.application.call
import io.ktor.server.response.respondFile
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import java.io.File
import java.nio.file.Path
import java.nio.file.Paths

private val baseDir: Path = Paths.get("/srv/files").toAbsolutePath().normalize()

fun Route.safeFiles() {
    get("/safe/name") {
        val shown = File(call.request.queryParameters["name"] ?: "").name
        call.respondText(shown)
    }
    get("/safe/inside") {
        val wanted = baseDir.resolve(call.request.queryParameters["name"] ?: "").normalize()
        if (!wanted.startsWith(baseDir)) throw IllegalArgumentException("outside")
        call.respondFile(wanted.toFile())
    }
    get("/safe/page/{n}") {
        val n = call.parameters["n"]?.toInt() ?: 0
        call.respondFile(File("/srv/pages", "page-$n.html"))
    }
}
