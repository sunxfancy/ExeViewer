# Format test fixtures

These are small command-line programs committed for static inspection tests.
They are never executed by the test suite.

| File | Format | How it was produced |
| --- | --- | --- |
| `hello.exe` | PE32+ Windows console executable | `x86_64-w64-mingw32-gcc -O2 -s -o hello.exe hello.c` |
| `hello.dll` | PE32+ Windows DLL | `x86_64-w64-mingw32-gcc -O2 -s -shared -o hello.dll hello.c` |
| `hello-macos` | Mach-O 64-bit x86_64 executable | `zig cc -target x86_64-macos -O2 -s -o hello-macos hello.c` |
| `hello-macos-fat` | Universal Mach-O with x86_64 and arm64 slices | Build both thin images, then pack a big-endian fat header around them |

`hello.c` is the corresponding source. Rebuild only when the fixture contract changes.
