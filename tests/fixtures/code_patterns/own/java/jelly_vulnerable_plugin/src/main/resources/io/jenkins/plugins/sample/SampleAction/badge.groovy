// A Groovy view of the plugin: the badge text from the address is written into the page as HTML.
package io.jenkins.plugins.sample.SampleAction

def l = namespace(lib.LayoutTagLib)

l.layout {
    div(class: "badge") {
        raw(request2.getParameter("label"))  // expect: own-java-jelly-xss
    }
}
