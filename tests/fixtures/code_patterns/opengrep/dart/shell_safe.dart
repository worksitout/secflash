// Sample for sf-dart-shell: must not be caught. A fixed program with the value as one argument
// and no shell, a number, and a program checked against the app's own list first.
import 'dart:io';

import 'package:shelf/shelf.dart';

const tools = ['git', 'node'];

Future<Response> ping(Request request) async {
  final host = request.url.queryParameters['host'] ?? '';
  final out = await Process.run('ping', ['-c', '1', host]);
  return Response.ok(out.stdout as String);
}

Future<Response> wait(Request request) async {
  final seconds = int.parse(request.url.queryParameters['s'] ?? '1');
  final out = await Process.run('sh', ['-c', 'sleep $seconds']);
  return Response.ok('${out.exitCode}');
}

Future<Response> version(Request request) async {
  final program = request.url.queryParameters['tool'] ?? '';
  if (!tools.contains(program)) {
    return Response.forbidden('no');
  }
  final out = await Process.run(program, ['--version']);
  return Response.ok(out.stdout as String);
}

Future<Response> status(Request request) async {
  final out = await Process.run('git', ['status'], runInShell: true);
  return Response.ok(out.stdout as String);
}
