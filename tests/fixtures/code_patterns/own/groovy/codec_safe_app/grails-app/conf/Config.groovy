// Sample for own-groovy-codec-off: must not be caught. The legacy setting says none, but the
// codecs block (Grails 2.3 and later) escapes expressions and scriptlets.
grails.views.default.codec = "none"

grails {
    views {
        gsp {
            codecs {
                expression = 'html'
                scriptlet = 'html'
                taglib = 'none'
                staticparts = 'none'
            }
        }
    }
}
