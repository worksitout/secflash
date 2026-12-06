// Careful sample for sf-apex-redirect (Apex REST): the Location header is a fixed page of the
// app's own; the request value goes into another header.
@RestResource(urlMapping='/done/*')
global with sharing class DoneApi {
    @HttpGet
    global static void done() {
        String code = RestContext.request.params.get('code');
        RestContext.response.statusCode = 302;
        RestContext.response.addHeader('Location', '/apex/Done');
        RestContext.response.addHeader('X-Code', code);
    }
}
