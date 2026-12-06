// Sample for sf-dart-ssrf: must not be caught. A fixed host with the value only as a number,
// a host checked against the app's own list first, and the value sent as data, not as address.
import 'package:http/http.dart' as http;
import 'package:shelf/shelf.dart';

const partners = ['api.partner.example', 'cdn.partner.example'];

Future<Response> product(Request request) async {
  final id = int.parse(request.url.queryParameters['id'] ?? '0');
  final page = await http.get(Uri.parse('https://api.shop.example/products/$id'));
  return Response.ok(page.body);
}

Future<Response> partner(Request request) async {
  final host = request.url.queryParameters['host'] ?? '';
  if (!partners.contains(host)) {
    return Response.forbidden('no');
  }
  final page = await http.get(Uri.https(host, '/feed'));
  return Response.ok(page.body);
}

Future<Response> report(Request request) async {
  final note = await request.readAsString();
  final sent = await http.post(Uri.parse('https://hooks.shop.example/notes'), body: note);
  return Response.ok('${sent.statusCode}');
}
