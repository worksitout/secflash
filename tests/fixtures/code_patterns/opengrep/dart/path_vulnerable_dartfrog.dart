// Sample for sf-dart-path (dart_frog): must be caught on the marked line. The dynamic part of
// a route file's path names the file that is read.
import 'dart:io';

import 'package:dart_frog/dart_frog.dart';

const uploads = '/srv/uploads';

Future<Response> onRequest(RequestContext context, String name) async {
  final text = await File(uploads + '/' + name).readAsString(); // expect: sf-dart-path
  return Response(body: text);
}
