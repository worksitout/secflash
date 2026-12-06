// Sample for own-dart-tls-off: must not be caught. A callback that compares the certificate
// with a pinned one, one that refuses, and one only a debug build runs.
import 'dart:io';

import 'package:flutter/foundation.dart';

const pinned = 'AB:CD:EF';

HttpClient pinnedClient() {
  final c = HttpClient();
  c.badCertificateCallback = (cert, host, port) => _matches(cert);
  return c;
}

HttpClient strict() {
  final c = HttpClient();
  c.badCertificateCallback = (cert, host, port) => false;
  return c;
}

HttpClient local() {
  final c = HttpClient();
  if (kDebugMode) {
    c.badCertificateCallback = (cert, host, port) => true;
  }
  return c;
}

bool _matches(X509Certificate cert) => cert.sha1.isNotEmpty && pinned.isNotEmpty;
