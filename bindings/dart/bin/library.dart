// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
// Copyright (c) 2026 Sipral
//
// `dart run sipral:library DIR` copies the native library this package
// carries for the machine into DIR, for a program compiled with
// `dart compile exe` or bundled by an installer: it is found there beside
// the executable. Without DIR it prints where the library is.

import 'dart:io';

import 'package:sipral/sipral_abi.dart';

void main(List<String> arguments) {
  final packaged = Sipral.packagedLibrary();
  if (packaged == null) {
    stderr.writeln(
      'sipral: this package carries no library for ${Platform.operatingSystem} on this processor',
    );
    exitCode = 1;
    return;
  }
  if (arguments.isEmpty) {
    stdout.writeln(packaged);
    return;
  }
  final directory = Directory(arguments.first)..createSync(recursive: true);
  final copy =
      '${directory.path}${Platform.pathSeparator}${Sipral.libraryName()}';
  File(packaged).copySync(copy);
  stdout.writeln(copy);
}
