// Sample for sf-dart-shell, second half of a two-file case: nothing here reads what was sent. The
// title comes from shell_vulnerable_split_controller.dart, and the marked line must be caught.
import 'dart:io';

Future<int> renderReport(String title) async {
  final line = "make-report --title '$title'";
  final out = await Process.run('sh', ['-c', line]); // expect: sf-dart-shell
  return out.exitCode;
}
