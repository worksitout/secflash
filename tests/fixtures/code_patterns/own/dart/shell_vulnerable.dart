// Sample for own-dart-shell (a desktop app or a Dart tool): must be caught on the marked lines.
// A command line built from a value and run through the system's shell.
import 'dart:io';
import 'dart:io' as io;

Future<void> openFolder(String path) async {
  await Process.run('xdg-open "$path"', [], runInShell: true); // expect: own-dart-shell
}

Future<void> zip(String name) async {
  await Process.run('sh', ['-c', 'zip -r backup.zip ' + name]); // expect: own-dart-shell
}

Future<void> convert(String file) async {
  final line = 'magick $file out.png';
  await Process.start('cmd', ['/c', line]); // expect: own-dart-shell
}

Future<void> iconOf(String exe) async {
  final script = '''
Add-Type -AssemblyName System.Drawing
Get-Icon "$exe"
''';
  await Process.run('powershell', ['-NoProfile', '-Command', script]); // expect: own-dart-shell
}

Future<void> openLink(String url) async {
  await io.Process.start('cmd', ['/c', 'start', '', url]); // expect: own-dart-shell
}
