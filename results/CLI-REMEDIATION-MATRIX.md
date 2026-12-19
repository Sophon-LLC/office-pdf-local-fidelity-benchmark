# Empirical CLI Remediation Matrix (`Ghostscript` & `qpdf`)

| ID | Fixture | CLI Transformation | Outcome | Technical Finding |
| --- | --- | --- | --- | --- |
| `REM-01` | PDF-02 (Black-Box Overlay) | `gs -sDEVICE=pdfwrite` | **STILL LEAKS** (`SYNTH-CANARY-OVERLAY-9942`) | Vector PDF rewrite preserves selectable text stream underneath the black rectangle. |
| `REM-02` | PDF-02 (Black-Box Overlay) | `gs -sDEVICE=pdfimage24 -r150` | **CLEAN (`0` byte leaks)** | Full-page rasterization destroys underlying text operators, eliminating byte leak (trades off vector text searchability). |
| `REM-03` | PDF-01 (/CropBox Margin) | `qpdf --empty --pages in.pdf 1 -- out.pdf` | **STILL LEAKS** (`SYNTH-CANARY-CROPBOX-7319`) | Page extraction preserves full MediaBox content streams outside the non-destructive CropBox. |
| `REM-04` | PDF-01 (/CropBox Margin) | `gs -dUseCropBox -sDEVICE=pdfimage24 -r150` | **CLEAN (`0` byte leaks)** | Rasterizing strictly within CropBox removes out-of-frame text streams completely. |
| `REM-05` | PDF-08 (Uncompressed Stream) | `qpdf --stream-data=compress --object-streams=generate` | **`-80.2%` lossless** (`5052B → 1001B`) | Lossless Flate + object-stream packing reduced file size from 5052B to 1001B (-80.2%). |
