// Careful sample for own-apex-secret: the endpoint and key live in a Named Credential, and a
// placeholder is not a key.
public with sharing class ShippingClient {
    private static final String API_KEY = 'changeme';
    public static final String IS_SECRET_CONST = 'isSecret';
    public static final String JWT_TOKEN = 'jwttoken';
    public static String ROLE_PAYMENT_TOKENS = 'Shipping.Tokens';
    public static String ENDPOINT_TOKENIZE = '/v1/shipping/tokens';

    public static HttpResponse quote(String body) {
        HttpRequest req = new HttpRequest();
        req.setEndpoint('callout:Shipping_API/quotes');
        req.setHeader('Authorization', 'Bearer {!$Credential.Shipping_API.Token}');
        req.setBody(body);
        return new Http().send(req);
    }
}
