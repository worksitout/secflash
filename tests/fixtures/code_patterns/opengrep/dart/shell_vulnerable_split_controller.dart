// Sample for sf-dart-shell, first half of a two-file case: the request is read here and handed
// on. The command is built in shell_vulnerable_split_service.dart, where the line must be caught.
import 'package:shelf/shelf.dart';

import 'shell_vulnerable_split_service.dart';

Future<Response> report(Request request) async {
  final title = request.url.queryParameters['title'] ?? 'report';
  final code = await renderReport(title);
  return Response.ok('$code');
}
