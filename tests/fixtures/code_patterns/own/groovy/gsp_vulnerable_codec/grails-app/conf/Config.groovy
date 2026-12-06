// Sample for own-groovy-codec-off: must be caught on the marked line. GSP expressions printed
// without escaping.
grails {
    views {
        gsp {
            encoding = 'UTF-8'
            codecs {
                expression = 'none' // expect: own-groovy-codec-off
                scriptlet = 'html'
                taglib = 'none'
                staticparts = 'none'
            }
        }
    }
}
