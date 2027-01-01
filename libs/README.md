# The closed libraries Security.framework loads

On macOS they are part of the dyld shared cache; on a system without Apple's cache these take their place, with Apple's install names and only
the names pearOS implements.  `sh libs/build.sh FWOUT OUT` (after `framework/build.sh`).

| library | what it does |
|---|---|
| libCoreEntitlements.dylib | DER entitlements: validate, query to CoreFoundation, XML; the same bytes and errors as macOS |
| libMobileGestalt.dylib | the questions Security asks (version, model, serial, device identifier), from the machine |
| libDiagnosticMessagesClient.dylib | msgtracer: an analytics event, as on macOS 26.7.2 |
| CoreAnalytics.framework | pearOS collects no telemetry: no event is in use |
| OSAnalytics.framework | no ReportCrash: a simulated crash is not written, and the call says so |
| AppleFSCompression.framework | no decmpfs: every file is uncompressed |
| AppleKeyStore.framework | the calls of libaks Security makes, to darwinator's AppleKeyStore service |

Test: `test/libs_test.c` asks the same questions of Apple's and of these; `test/run.sh output` compares a run with `test/libs.macos26.txt`
(recorded on macOS 26.7.2).  It runs under darwinator in a root without Apple's cache, or on macOS with `DYLD_LIBRARY_PATH`.
