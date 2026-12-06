// Sample for sf-dart-path: must not be caught. Only the last part of the name kept, the full
// path checked to stay inside the folder before it is opened, and a fixed path.
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';

const uploads = '/srv/uploads';

Future<Response> download(Request request) async {
  final name = p.basename(request.url.queryParameters['file'] ?? '');
  final file = File(p.join(uploads, name));
  return Response.ok(await file.readAsBytes());
}

Future<Response> open(Request request) async {
  final wanted = request.url.queryParameters['file'] ?? '';
  final full = p.normalize(p.join(uploads, wanted));
  if (!p.isWithin(uploads, full)) {
    return Response.forbidden('no');
  }
  return Response.ok(await File(full).readAsBytes());
}

Future<Response> page(Request request) async {
  final number = int.parse(request.url.queryParameters['n'] ?? '1');
  final text = await File('$uploads/page$number.txt').readAsString();
  final terms = await File('$uploads/terms.txt').readAsString();
  return Response.ok(text + terms);
}
