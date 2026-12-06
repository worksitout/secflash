// Sample for own-apex-secret: must be caught on the marked lines. A key and a token written into
// the class that calls another service.
public with sharing class ShippingClient {
    private static final String API_KEY = 'sk_live_51HxQ2bLkd93Jf02'; // expect: own-apex-secret

    public static HttpResponse quote(String body) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint('https://api.shipping.example.com/quotes');
        req.setHeader('Authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9abc'); // expect: own-apex-secret
        req.setBody(body);
        return new Http().send(req);
    }
}
