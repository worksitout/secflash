// Sample for sf-dart-redirect: must not be caught. A path on this site checked first, an
// address picked from the app's own list, and fixed addresses.
import 'package:shelf/shelf.dart';

const places = ['/home', '/account'];

Future<Response> afterLogin(Request request) async {
  final next = request.url.queryParameters['next'] ?? '/';
  if (!next.startsWith('/') || next.startsWith('//')) {
    return Response.found('/');
  }
  return Response.found(next);
}

Future<Response> menu(Request request) async {
  final to = request.url.queryParameters['to'] ?? '/home';
  if (!places.contains(to)) {
    return Response.found('/home');
  }
  return Response.seeOther(to);
}

Future<Response> logout(Request request) async {
  final id = int.parse(request.url.queryParameters['id'] ?? '0');
  return Response(302, headers: {'location': '/goodbye?id=$id'});
}
