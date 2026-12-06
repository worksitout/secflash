// Sample for sf-apex-redirect (Apex REST): must be caught on the marked lines. The address of
// the Location header comes from the request.
@RestResource(urlMapping='/go/*')
global with sharing class GoApi {
    @HttpGet
    global static void follow() {
        RestRequest req = RestContext.request;
        RestResponse res = RestContext.response;
        String target = req.params.get('to');
        res.statusCode = 302;
        res.addHeader('Location', target); // expect: sf-apex-redirect
    }

    @HttpPost
    global static void back(String next) {
        RestContext.response.statusCode = 303;
        RestContext.response.headers.put('Location', next); // expect: sf-apex-redirect
    }
}
