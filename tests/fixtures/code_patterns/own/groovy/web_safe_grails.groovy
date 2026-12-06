// Sample for the Grails rules: must not be caught. A typed number, a program given its arguments
// apart, only the file's own name kept, a redirect to an action, escaped HTML, a view and JSON.
package shop

import grails.converters.JSON
import org.apache.commons.io.FilenameUtils

class ToolsController {

    def ping() {
        def host = params.host
        def out = ["ping", "-c", "1", host].execute().text
        render(text: out, contentType: "text/plain")
    }

    def wait() {
        def seconds = params.int('seconds')
        def out = ["sh", "-c", "sleep ${seconds}"].execute().text
        render(text: out, contentType: "text/plain")
    }

    def download() {
        def name = FilenameUtils.getName(params.file)
        def file = new File("/var/shop/files/" + name)
        render(file: file, fileName: "download.bin")
    }

    def back() {
        redirect(action: "index", params: [page: params.page])
    }

    def hello() {
        render "<h1>Hello ${params.name.encodeAsHTML()}</h1>"
    }

    def show() {
        render(view: "show", model: [name: params.name])
    }

    def data() {
        render([name: params.name] as JSON)
    }
}
