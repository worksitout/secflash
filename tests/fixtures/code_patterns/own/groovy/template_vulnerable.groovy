// Sample for own-groovy-template: must be caught on the marked lines. An uploaded document's text
// and a request value compiled as templates (they run the code they hold).
import groovy.text.SimpleTemplateEngine

class LetterService {
    def groovyPagesTemplateEngine

    String render(Document document, Map model) {
        String content = new String(document.fileContents)
        def template = groovyPagesTemplateEngine.createTemplate(content, document.name) // expect: own-groovy-template
        template.make(model).toString()
    }
}

class PreviewController {
    def preview() {
        def engine = new SimpleTemplateEngine()
        def page = engine.createTemplate(params.body).make([:]).toString() // expect: own-groovy-template
        render(text: page, contentType: "text/plain")
    }
}
