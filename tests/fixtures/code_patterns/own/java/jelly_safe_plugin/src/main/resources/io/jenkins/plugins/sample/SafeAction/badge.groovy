// The Groovy view done carefully: text() escapes, and raw() only gets localised text.
package io.jenkins.plugins.sample.SafeAction

def l = namespace(lib.LayoutTagLib)

l.layout {
    div(class: "badge") {
        text(request2.getParameter("label"))
        raw(_("blurb"))
    }
}
