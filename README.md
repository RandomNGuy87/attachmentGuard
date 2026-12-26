# Attachment Guard for OJS

A plugin for Open Journal Systems 3.5 that refuses uploads carrying executable code. It covers submissions, revised versions, review attachments and discussion attachments, for authors, reviewers and editors alike.

The uploader sees why the file was refused, how to fix it, and a code:

| Code | Refused |
| --- | --- |
| F1 | Programs and scripts, also when renamed or embedded in a document |
| F2 | Office macros, and formats that allow them (`.docm`, `.xlsm`) |
| F3 | Compressed files (`.zip`, `.rar`, `.7z`) and decompression bombs |
| F4 | Password-protected Office and OpenDocument files |
| F5 | PDF files with JavaScript or launch actions, RTF with auto-updating objects |
| F6 | Office files that load a remote template or object from the web |

Files are checked by content, not only by name. They are read in memory, never extracted to disk, never executed and never sent anywhere.

## Limits

This is not an antivirus. It does not recognise malware that exploits a flaw in Word or in a PDF reader. It does not look inside encrypted PDFs, into PDF, DOC or RTF files above 25 MB, or at files uploaded before it was installed. The publisher library, public images and plugin uploads are not checked. DDE fields, Excel 4 macros in old `.xls` files and templates on network shares are not detected.

If the check itself fails, the file is accepted and the failure is written to the PHP error log, so a bug here cannot stop a submission. Refusals are logged by reason only, without names.

## Requirements

OJS 3.5, PHP 8.2 or later with the `zip`, `xmlreader` and `zlib` extensions. Tested against the OJS 3.5.0.7 source.

## Installation

Pack the folder as `attachmentGuard.tar.gz`, with `attachmentGuard/` at the top level, and upload it in Website > Plugins > Upload a New Plugin. Then enable it in the list of generic plugins.

## Tests

In an empty folder: `php /path/to/attachmentGuard/tests/run.php /path/to/attachmentGuard`

## Licence

GNU GPL v3. See `LICENSE`.
