// Sample for own-groovy-template: must not be caught. Templates from the app's own files and
// written here; the visitor's text goes in as a value.
import groovy.text.SimpleTemplateEngine

class SafeLetterService {
    String render(Map model) {
        def engine = new SimpleTemplateEngine()
        def text = new File('templates/letter.tpl').text
        engine.createTemplate(text).make(model).toString()
    }

    String greet(String name) {
        new SimpleTemplateEngine().createTemplate('Hello ${name}').make([name: name]).toString()
    }
}
