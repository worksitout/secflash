// Sample for sf-kt-path: request data reaches a file path. Each marked line must be caught.
package shop.routes

import io.ktor.server.application.call
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondFile
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths

fun Route.fileRoutes(base: File) {
    get("/files/{name}") {
        val name = call.parameters["name"]!!
        call.respondFile(File(base, name)) // expect: sf-kt-path
    }
    get("/docs") {
        val doc = call.request.queryParameters["doc"] ?: "index"
        call.respondBytes(Files.readAllBytes(Paths.get("/srv/docs", doc))) // expect: sf-kt-path
    }
    get("/static/{path...}") {
        call.respondFile(base, call.parameters["path"] ?: "") // expect: sf-kt-path
    }
    get("/read") {
        // A fixed prefix is no check: "/tmp/files/../../etc/passwd" starts with it.
        val path = call.request.queryParameters["path"] ?: ""
        if (!path.startsWith("/tmp/files/")) throw IllegalArgumentException("not allowed")
        call.respondText(File(path).readText()) // expect: sf-kt-path
    }
}
