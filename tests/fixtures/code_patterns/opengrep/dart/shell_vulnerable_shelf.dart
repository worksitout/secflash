// Sample for sf-dart-shell (shelf, dart:io Process): must be caught on the marked lines. Text
// handed to a shell, any argument once runInShell is on, and a program picked by the request.
import 'dart:io';

import 'package:shelf/shelf.dart';

Future<Response> ping(Request request) async {
  final host = request.url.queryParameters['host'] ?? '';
  final out = await Process.run('sh', ['-c', 'ping -c 1 $host']); // expect: sf-dart-shell
  return Response.ok(out.stdout as String);
}

Future<Response> lookup(Request request) async {
  final domain = request.url.queryParameters['domain'] ?? '';
  final line = 'nslookup ' + domain;
  final out = Process.runSync('/bin/bash', ['-c', line]); // expect: sf-dart-shell
  return Response.ok(out.stdout as String);
}

Future<Response> archive(Request request) async {
  final name = await request.readAsString();
  final out = await Process.run('tar', ['-czf', 'backup.tgz', name], runInShell: true); // expect: sf-dart-shell
  return Response.ok('${out.exitCode}');
}

Future<Response> tool(Request request) async {
  final program = request.headers['x-tool'] ?? 'true';
  final proc = await Process.start(program, ['--version']); // expect: sf-dart-shell
  return Response.ok('${await proc.exitCode}');
}
