// Sample for own-dart-shell: must not be caught. The value as one argument without a shell,
// a fixed shell line, and a number in it.
import 'dart:io';

Future<void> openFolder(String path) async {
  await Process.run('xdg-open', [path]);
}

Future<void> status() async {
  await Process.run('git', ['status', '--short'], runInShell: true);
  await Process.run('sh', ['-c', 'ls -la | wc -l']);
}

Future<void> wait(int seconds) async {
  await Process.run('sh', ['-c', 'sleep $seconds']);
}
