// Sample for sf-dart-path (shelf, shelf_router, dart:io File): must be caught on the
// marked lines. A file name from the request joined to a folder, or used as the whole path.
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:shelf/shelf.dart';

const uploads = '/srv/uploads';

Future<Response> download(Request request) async {
  final name = request.url.queryParameters['file'] ?? '';
  final file = File(p.join(uploads, name)); // expect: sf-dart-path
  return Response.ok(await file.readAsBytes());
}

Future<Response> remove(Request request, String folder) async {
  await Directory('$uploads/$folder').delete(recursive: true); // expect: sf-dart-path
  return Response.ok('gone');
}

Future<Response> save(Request request) async {
  final target = request.headers['x-target'] ?? 'out.txt';
  await File(target).writeAsString(await request.readAsString()); // expect: sf-dart-path
  return Response.ok('saved');
}
